"""Shared helpers for the repo invariant tests.

Discovery is by `git ls-files`, so only TRACKED files are examined -- the same rule CI
uses. A new manifest that is not yet `git add`ed is invisible here; that is correct for
CI (it validates a commit) but is a trap when running locally.

⛔ Bundle markers are BOTH `fleet.yaml` and `fleet.yml`. Fleet reads either, and 32 of
this repo's bundles use `.yml`. Anything that looks at only one spelling silently skips a
fifth of the estate.
"""

from __future__ import annotations

import copy
import functools
import os
import subprocess
from pathlib import Path

import yaml

BUNDLE_MARKERS = ("fleet.yaml", "fleet.yml")

# A directory holding one of these is a VENDORED UPSTREAM TREE (gitlab/charts/ is
# the first — infra-h0xb). Its subtree is upstream content, not estate manifests:
# nothing under it is ours to Renovate, to schema-check as a manifest, or to treat
# as a bundle. lint.py and tools/ci/validate-manifests.py carry the same rule;
# lint.py has the full rationale.
VENDORED_MARKER = ".vendored"


@functools.lru_cache(maxsize=1)
def repo_root() -> Path:
    out = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, check=True)
    return Path(out.stdout.strip())


@functools.lru_cache(maxsize=1)
def tracked_files() -> tuple[str, ...]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=repo_root(),
                         capture_output=True, text=True, check=True)
    return tuple(f for f in out.stdout.split("\0") if f)


@functools.lru_cache(maxsize=1)
def vendored_dirs() -> tuple[str, ...]:
    """Repo-relative dirs carrying a `.vendored` marker (git ls-files, so tracked)."""
    return tuple(sorted({
        os.path.dirname(f) for f in tracked_files()
        if os.path.basename(f) == VENDORED_MARKER
    }))


def is_vendored(rel: str) -> bool:
    return any(rel == d or rel.startswith(d + "/") for d in vendored_dirs())


def is_test_fixture(rel: str) -> bool:
    """A file under tests/: input for a test (e.g. tests/kyverno/<policy>/resources.yaml,
    Pods with deliberately foreign or floating images), never deployed. renovate.json
    ignorePaths holds `tests/**` for the same reason (tests/test_kyverno_policies.py)."""
    return rel.startswith("tests/")


def tracked_yaml() -> list[str]:
    """The repo's own manifests and config: tracked YAML outside vendored trees and outside
    tests/, whose YAML is test input (Kyverno cases with fake Ingresses, Pods and images)
    that no scanner of deployed state may count."""
    return [f for f in tracked_files()
            if f.endswith((".yaml", ".yml")) and not is_vendored(f) and not is_test_fixture(f)]


def load_docs(rel: str) -> list[dict]:
    """Every mapping document in a tracked YAML file. Unparseable files yield nothing --
    schema validity is validate-manifests.py's job, not ours.

    Parsed once per process; each caller gets its own deep copy, so a test that edits a
    real document into a fixture cannot leak into the next one
    (test_fleetlib_load_docs_parses_once)."""
    return copy.deepcopy(_parsed_docs(rel))


@functools.lru_cache(maxsize=None)
def _parsed_docs(rel: str) -> list[dict]:
    try:
        raw = (repo_root() / rel).read_text(encoding="utf-8")
        return [d for d in yaml.safe_load_all(raw) if isinstance(d, dict) and d]
    except (OSError, yaml.YAMLError):
        return []


@functools.lru_cache(maxsize=1)
def bundles() -> tuple[tuple[str, str], ...]:
    """(bundle_dir, marker_path) for every Fleet bundle, recursively.

    fleet.yaml wins if a directory somehow carries both spellings, matching Fleet.
    """
    found: dict[str, str] = {}
    for f in tracked_files():
        if os.path.basename(f) in BUNDLE_MARKERS and not is_vendored(f):
            d = os.path.dirname(f)
            if d not in found or os.path.basename(f) == "fleet.yaml":
                found[d] = f
    return tuple(sorted(found.items()))


def bundle_spec(marker: str) -> dict:
    docs = load_docs(marker)
    return docs[0] if docs else {}


def files_under(bundle_dir: str) -> list[str]:
    """Tracked YAML inside a bundle, excluding the bundle marker itself."""
    prefix = bundle_dir + "/" if bundle_dir else ""
    out = []
    for f in tracked_yaml():
        if not f.startswith(prefix):
            continue
        if os.path.basename(f) in BUNDLE_MARKERS:
            continue
        # a nested bundle owns its own files
        rest = f[len(prefix):]
        if any(os.path.dirname(rest).startswith(os.path.relpath(d, bundle_dir))
               for d, _ in bundles() if d != bundle_dir and d.startswith(prefix)):
            continue
        out.append(f)
    return out


def chart_pins(bundle_dir: str) -> list[dict]:
    """The pinned HTTPRoute and Ingress a chart bundle renders for the Envoy edge
    (tests/edge_chart_hosts/<slug>.yaml, kept equal to `helm template` in CI by
    tools/ci/edge_chart_pins.py, infra-qwet.18). Empty for every other bundle."""
    return load_docs(f"tests/edge_chart_hosts/{bundle_dir.replace('/', '__')}.yaml")


# The global ModSecurity rule set (rke2-ingress-nginx-config/modsec-global-cm.yml). Found by
# ConfigMap identity, not by path, so a move or rename fails loudly instead of disarming the
# WAF tests that read it.
MODSEC_CONFIGMAP = "ingress-modsec-global"
MODSEC_DATA_KEY = "modsec-global.conf"


@functools.lru_cache(maxsize=1)
def modsec_global_conf() -> str:
    """The rule text. Cheap text prefilter first: only a file naming the ConfigMap can hold
    it, and `load_docs` then proves the identity by parsing."""
    for rel in tracked_yaml():
        try:
            raw = (repo_root() / rel).read_text(encoding="utf-8")
        except OSError:
            continue
        if MODSEC_CONFIGMAP not in raw:
            continue
        for doc in load_docs(rel):
            if doc.get("kind") != "ConfigMap":
                continue
            if (doc.get("metadata") or {}).get("name") != MODSEC_CONFIGMAP:
                continue
            body = (doc.get("data") or {}).get(MODSEC_DATA_KEY)
            if body:
                return body
    raise AssertionError(
        f"measured NOTHING: no ConfigMap named {MODSEC_CONFIGMAP!r} carrying "
        f"{MODSEC_DATA_KEY!r} was found in any tracked YAML. A rename or a move silently "
        f"disarms the WAF checks."
    )


def store_ref(namespace: str) -> dict[str, str]:
    """The SecretStore reference an ExternalSecret in `namespace` must carry.

    Every namespace reads Akeyless through its own SecretStore (infra-p6q07.16);
    the shared ClusterSecretStore is retired, so there is no other answer.
    """
    del namespace
    return {"kind": "SecretStore", "name": "akeyless"}
