#!/usr/bin/env python3
"""Every image digest a commit range ADDS must resolve to a linux/amd64 image (infra-r9mzd.23).

Incident: fleet 80788d98 automerged library/caddy:2.11.8-alpine@sha256:eb37f586..., which
Docker Hub serves as an OCI index with zero manifests; k8s-mcp had 0 ready replicas for
3.5 h. Nothing asked the registry. This step does, for every digest added since the base,
and fails unless it is (or indexes) linux/amd64.

  python3 tools/ci/image-platforms.py [BASE]   # default: the MR diff base, else HEAD~1

Two shapes are covered: an `image: <ref>@sha256:<hex>` line, and a Helm `tag: <tag>@sha256:<hex>`
whose `repository:` sits beside it (often unchanged, so the file at the new revision decides).

zot.mdapi.ch is a pull-through mirror of docker.io/ghcr.io/lscr.io/quay.io (see its config in
zot/zot-s3-config-es.yml, which this reads). A zot ref under a synced prefix is the SAME
digest as at that upstream, so it is verified there, anonymously. Only images zot publishes
itself (mdapi/**, outside every prefix) are skipped as "built by our amd64 CI". On
2026-12-04 zot served an empty index for library/redis and the skipped zot ref stalled a
roll for 11 h (infra-r9mzd.118). registry.mdapi.ch stays skipped: read-only, our own builds.

A registry that cannot be reached, and a missing pull-through map, are FAILURES: an
unverified digest is exactly what this gate refuses.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

PLATFORM = ("linux", "amd64")
IN_HOUSE = ("registry.mdapi.ch",)
ZOT = "zot.mdapi.ch"
SYNC_CONFIG = "zot/zot-s3-config-es.yml"
DOCKER_HUB = "registry-1.docker.io"
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join(INDEX_TYPES + ("application/vnd.oci.image.manifest.v1+json",
                                  "application/vnd.docker.distribution.manifest.v2+json"))

ADDED_IMAGE = re.compile(
    r"""^\+(?!\+\+)\s*(?:-\s*)?image:\s*["']?(?P<ref>[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64})""")

ADDED_TAG = re.compile(
    r"""^\+(?!\+\+)\s*(?:-\s*)?tag:\s*["']?(?P<tag>[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64})""")

DIGEST_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$")


def added_refs(diff: str) -> list[str]:
    """Image refs with a digest on lines the diff ADDS, sorted and unique."""
    return sorted({m["ref"] for m in map(ADDED_IMAGE.match, diff.splitlines()) if m})


def added_tag_refs(diff: str, read_file) -> list[str]:
    """Refs for Helm `tag:` pins the diff ADDS, via the file's own `repository:`.

    A `tag:` line names no registry, and its `repository:` sibling is usually not
    in the diff (Renovate changes only the tag), so the file at the new revision
    decides. Only tags on ADDED lines count: an unchanged pin is not this MR's.
    """
    added: dict[str, set[str]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line[len("+++ b/"):]
            continue
        m = ADDED_TAG.match(line)
        if m and path:
            added.setdefault(path, set()).add(m["tag"])
    refs = set()
    for path, tags in added.items():
        try:
            text = read_file(path)
        except (OSError, subprocess.CalledProcessError):
            continue          # deleted in this range: nothing to run
        for ref in yaml_tag_refs(text):
            if any(ref.endswith(":" + tag) for tag in tags):
                refs.add(ref)
    return sorted(refs)


def yaml_tag_refs(text: str) -> list[str]:
    """`repository:tag@sha256:...` for every mapping that sets both keys."""
    refs = set()

    def walk(node):
        if isinstance(node, dict):
            repo, tag, registry = node.get("repository"), node.get("tag"), node.get("registry")
            if isinstance(repo, str) and isinstance(tag, str) and DIGEST_TAG.match(tag):
                if isinstance(registry, str) and registry.strip():
                    # Helm's image.registry/repository/tag triple renders as one ref;
                    # treating the repository alone as Docker Hub would ask the
                    # wrong registry (horizon/values.yml pins zot.mdapi.ch this way).
                    host = registry.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
                    repo = f"{host}/{repo.lstrip('/')}"
                refs.add(f"{repo}:{tag}")
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return []
    for doc in docs:
        walk(doc)
    return sorted(refs)


def sync_upstreams(text: str) -> dict[str, list[str]]:
    """{upstream host: [synced repo prefixes]} from zot's ConfigMap.

    zot's sync extension keeps the upstream path (no destination), so a zot repo
    under one of these prefixes is the same image, at the same digest, upstream.
    """
    m = re.search(r"config\.json:\s*\|\s*\n(.*?)(?=\n\s*\w[\w.-]*:\s*\||\Z)", text, re.S)
    if not m:
        raise ValueError("no config.json block in the zot ConfigMap")
    lines = m.group(1).splitlines()
    indent = min(len(l) - len(l.lstrip()) for l in lines if l.strip())
    doc = "\n".join(l[indent:] for l in lines)
    start = doc.find("{")
    depth = 0
    for i, ch in enumerate(doc[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                doc = doc[start:i + 1]
                break
    else:
        raise ValueError("unbalanced config.json")
    cfg = json.loads(doc)
    out: dict[str, list[str]] = {}
    for reg in (((cfg.get("extensions") or {}).get("sync") or {})
                .get("registries") or []):
        urls = reg.get("urls") or []
        if not urls:
            continue
        host = urllib.parse.urlsplit(urls[0]).hostname or ""
        if host in ("docker.io", DOCKER_HUB):
            host = DOCKER_HUB
        for content in reg.get("content") or []:
            prefix = content.get("prefix")
            if prefix:
                out.setdefault(host, []).append(prefix)
    return out


def upstream_repo(repo: str, upstreams: dict[str, list[str]]) -> tuple[str, str] | None:
    """(host, repo) for a mirrored repo, matched on whole path components."""
    for host, prefixes in upstreams.items():
        for prefix in prefixes:
            if prefix.endswith("/**"):
                base = prefix[:-3]
                if repo == base or repo.startswith(base + "/"):
                    return host, repo
            elif repo == prefix:
                return host, repo
    return None


def split_ref(ref: str) -> tuple[str, str, str]:
    """(registry host, repository, 'sha256:...'), Docker Hub short names expanded."""
    name, _, digest = ref.partition("@")
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        host, repo = first, rest
    else:
        host, repo = DOCKER_HUB, name
    if host == "docker.io":
        host = DOCKER_HUB
    repo = repo.split(":", 1)[0]
    if host == DOCKER_HUB and "/" not in repo:
        repo = f"library/{repo}"
    return host, repo, digest


def _platforms(manifest: dict) -> list[str]:
    return [f"{p.get('os')}/{p.get('architecture')}"
            for p in (m.get("platform") or {} for m in manifest.get("manifests", []))]


def verdict(manifest: dict, config: dict | None) -> str | None:
    """None when the digest provides linux/amd64, else why not."""
    want = "/".join(PLATFORM)
    if manifest.get("mediaType") in INDEX_TYPES or "manifests" in manifest:
        found = _platforms(manifest)
        return None if want in found else f"no {want} in its index (has: {', '.join(found) or 'nothing'})"
    got = f"{(config or {}).get('os')}/{(config or {}).get('architecture')}"
    return None if got == want else f"single-platform image is {got}, not {want}"


def parse_bearer(header: str) -> tuple[str, dict] | None:
    """(realm, params) of a `WWW-Authenticate: Bearer ...` challenge, else None."""
    if not header.startswith("Bearer "):
        return None
    params = dict(re.findall(r'(\w+)="([^"]*)"', header))
    realm = params.pop("realm", None)
    return (realm, params) if realm else None


class Result:
    """What check() found. (No dataclass: tests load this file by path, outside sys.modules.)"""

    def __init__(self) -> None:
        self.passed = 0
        self.failures: list[str] = []
        self.skipped: list[str] = []


def check(refs, fetch_manifest, fetch_config, upstreams=None) -> Result:
    """Judge each ref; the two fetchers are the only I/O.

    `upstreams` is the zot pull-through map ({host: [prefix]}). None means it could
    not be read, which makes every zot ref fail closed rather than pass unchecked.
    """
    out = Result()
    for ref in refs:
        host, repo, digest = split_ref(ref)
        if host == ZOT:
            if upstreams is None:
                out.failures.append(f"{ref}: could not be verified: the zot pull-through map is unavailable")
                continue
            mapped = upstream_repo(repo, upstreams)
            if not mapped:
                out.skipped.append(f"{ref}: zot image published here, not mirrored from an upstream")
                continue
            host, repo = mapped
        elif host in IN_HOUSE:
            out.skipped.append(f"{ref}: in-house registry, built by our amd64 CI")
            continue
        try:
            manifest = fetch_manifest(host, repo, digest)
            config = None
            if "manifests" not in manifest:   # a single manifest: its config says the platform
                config = fetch_config(host, repo, manifest["config"]["digest"])
            why = verdict(manifest, config)
        except (OSError, ValueError, KeyError) as e:
            why = f"could not be verified: {e}"
        if why:
            out.failures.append(f"{ref}: {why}")
        else:
            out.passed += 1
    return out


# --- registry I/O (the boundary) ---------------------------------------------------------

def _get(url: str, accept: str, token: str | None = None):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "fleet-ci-image-platforms"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    return urllib.request.urlopen(req, timeout=30)


def _token(challenge: str) -> str:
    parsed = parse_bearer(challenge)
    if not parsed:
        raise ValueError(f"registry wants non-bearer auth: {challenge[:80]!r}")
    realm, params = parsed
    with urllib.request.urlopen(f"{realm}?{urllib.parse.urlencode(params)}", timeout=30) as r:
        body = json.load(r)
    return body.get("token") or body["access_token"]


def _fetch_json(host: str, repo: str, kind: str, digest: str, accept: str) -> dict:
    url = f"https://{host}/v2/{repo}/{kind}/{digest}"
    try:
        with _get(url, accept) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        with _get(url, accept, _token(e.headers.get("WWW-Authenticate", ""))) as r:
            return json.load(r)


def fetch_manifest(host: str, repo: str, digest: str) -> dict:
    return _fetch_json(host, repo, "manifests", digest, ACCEPT)


def fetch_config(host: str, repo: str, digest: str) -> dict:
    return _fetch_json(host, repo, "blobs", digest, "application/json")


def has_commit(sha: str) -> bool:
    """True when the clone holds this commit (a shallow clone may not)."""
    return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"],
                          capture_output=True).returncode == 0


def diff_base(env: dict, exists=has_commit) -> str:
    """The MR's diff base, else the previous pushed commit, else HEAD~1.

    A candidate the clone does not hold is skipped: after a force-push (Renovate
    rebasing its branch) CI_COMMIT_BEFORE_SHA is the old tip, and diffing against
    it made git exit 128 and failed the job.
    """
    for sha in (env.get("CI_MERGE_REQUEST_DIFF_BASE_SHA", ""), env.get("CI_COMMIT_BEFORE_SHA", "")):
        if sha.strip("0") and exists(sha):
            return sha
    return "HEAD~1"


def report(result: Result, n_refs: int, base: str) -> tuple[list[str], int]:
    """The job log and exit code: red only when a digest failed."""
    lines = [f"skip  {s}" for s in result.skipped] + [f"FAIL  {f}" for f in result.failures]
    lines.append(f"image-platforms: {n_refs} added digest(s) since {base[:12]}: {result.passed} ok, "
                 f"{len(result.skipped)} skipped, {len(result.failures)} failed")
    return lines, 1 if result.failures else 0


def _head_file(path: str) -> str:
    return subprocess.run(["git", "show", f"HEAD:{path}"],
                          capture_output=True, text=True, check=True).stdout


def main(argv: list[str]) -> int:
    base = argv[1] if len(argv) > 1 else diff_base(dict(os.environ))
    diff = subprocess.run(["git", "diff", "-U0", base, "HEAD", "--", "*.yml", "*.yaml"],
                          capture_output=True, text=True, check=True).stdout
    refs = set(added_refs(diff)) | set(added_tag_refs(diff, _head_file))
    try:
        with open(SYNC_CONFIG, encoding="utf-8") as f:
            upstreams = sync_upstreams(f.read())
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"image-platforms: zot pull-through map unreadable ({e}); zot refs cannot be verified")
        upstreams = None
    lines, rc = report(check(sorted(refs), fetch_manifest, fetch_config, upstreams),
                       len(refs), base)
    print("\n".join(lines))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
