#!/usr/bin/env python3
"""Fleet CI gate: retiring a bundle must also drop that namespace's row in mdapi/docs.

WHY (infra-r9mzd.40). Two namespace retirements in two days (gitlab-agent
c9b56703, keel 1db96843, both 2026-11-05) each fired
FactIntegrityCrossCheckFailed 13-24 h later plus an O2 RCA, and the triage
marked them fix-not-holding. The detector was right every time: the retirement
MR never touched mdapi/docs, so docs/namespaces.md kept a row for a namespace
that no longer exists. A checklist line depends on a session remembering; this
does not.

WHAT IT DOES. Diffs the MR's base against HEAD, collects the namespaces
declared by the manifests that are being DELETED, drops any namespace that
some other file still declares at HEAD (deleting one of several bundles is not
a retirement), and fails if the published namespaces page still lists one.

The docs repo (mdapi/docs) is private, so the page is read from its public
rendered form (https://docs.mdapi.ch/namespaces/). That is the same text a
reader sees -- which is the thing that must not go stale.

Exit codes: 0 nothing to report, 1 a retired namespace is still documented,
2 the gate could not reach the docs page (inconclusive, not a pass -- a silent
pass here would recreate exactly the drift it exists to stop).

Usage (CI):      python3 tools/ci/namespace-retirement.py
Usage (local):   python3 tools/ci/namespace-retirement.py --base origin/main
Offline tests:   python3 -m unittest test_namespace_retirement -v   (this dir)
"""

import argparse
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

import yaml

DOCS_URL = "https://docs.mdapi.ch/namespaces/"
PAGE = "mdapi/docs docs/namespaces.md"
YAML_SUFFIXES = (".yaml", ".yml")


def _nonempty_str(value):
    """`value` when it is a non-empty string, else None."""
    return value if isinstance(value, str) and value else None


def _metadata_namespaces(doc):
    """The namespaces a document's own metadata declares."""
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return set()
    out = set()
    if doc.get("kind") == "Namespace":
        name = _nonempty_str(meta.get("name"))
        if name:
            out.add(name)
    namespace = _nonempty_str(meta.get("namespace"))
    if namespace:
        out.add(namespace)
    return out


def _doc_namespaces(doc):
    """The namespaces one parsed document declares, as a set."""
    if not isinstance(doc, dict):
        return set()
    out = _metadata_namespaces(doc)
    default_ns = _nonempty_str(doc.get("defaultNamespace"))
    if default_ns:
        out.add(default_ns)
    return out


def namespaces_of(text):
    """Namespaces a manifest text declares, as a set.

    Reads the three shapes a bundle can use: Fleet's `defaultNamespace`, a
    `kind: Namespace` object's own name, and any resource's metadata.namespace.
    Malformed YAML yields the empty set: this gate is about docs drift, and a
    parse error is lint.py's finding, not a reason to fail here twice.
    """
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return set()
    out = set()
    for doc in documents:
        out |= _doc_namespaces(doc)
    return out


def still_documented(namespaces, docs_text):
    """Those of `namespaces` that still appear as a word in the docs text."""
    found = []
    for ns in sorted(namespaces):
        # Word boundaries that know about namespace-ish punctuation: `tv` must
        # not match inside `tv-v3`, and `v3` must not match inside it either.
        pattern = r"(?<![A-Za-z0-9_.-])" + re.escape(ns) + r"(?![A-Za-z0-9_.-])"
        if re.search(pattern, docs_text):
            found.append(ns)
    return found


def _git(*args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout


def deleted_yaml(base):
    out = _git("diff", "--name-only", "--diff-filter=D", base, "HEAD")
    return [p for p in out.splitlines() if p.endswith(YAML_SUFFIXES)]


def namespaces_deleted_in(base):
    """Namespaces declared only by files this change deletes."""
    retired = set()
    for path in deleted_yaml(base):
        try:
            text = _git("show", f"{base}:{path}")
        except subprocess.CalledProcessError:
            continue  # deleted before `base`, or unreadable: nothing to judge
        retired |= namespaces_of(text)
    if not retired:
        return set()
    # Keep only the ones nothing else in the tree still declares: a shared
    # namespace must not fail the gate just because one bundle left it.
    still_declared = set()
    for ns in retired:
        pattern = (
            r"^(defaultNamespace|namespace):[[:space:]]*[\"']?" + re.escape(ns) + r"[\"']?$"
            r"|^[[:space:]]+namespace:[[:space:]]*[\"']?" + re.escape(ns) + r"[\"']?$"
        )
        try:
            hits = _git("grep", "-l", "-E", "-e", pattern, "HEAD", "--", "*.yaml", "*.yml")
        except subprocess.CalledProcessError:
            hits = ""  # git grep exits 1 when nothing matches
        if hits.strip():
            still_declared.add(ns)
    return retired - still_declared


def read_docs(source):
    if os.path.exists(source):
        with open(source, encoding="utf-8") as handle:
            return handle.read()
    with urllib.request.urlopen(source, timeout=30) as response:
        return response.read().decode("utf-8", "replace")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--base",
        default=os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA", ""),
        help="git ref to diff against (default: CI_MERGE_REQUEST_DIFF_BASE_SHA)",
    )
    parser.add_argument(
        "--docs",
        default=os.environ.get("DOCS_NAMESPACES_URL", DOCS_URL),
        help=f"published namespaces page, or a local file (default: {DOCS_URL})",
    )
    args = parser.parse_args(argv)

    if not args.base:
        print("namespace-retirement: no base ref (not a merge request) — skipped")
        return 0

    retired = namespaces_deleted_in(args.base)
    if not retired:
        print("namespace-retirement: no namespace is retired by this change")
        return 0

    try:
        docs_text = read_docs(args.docs)
    except (urllib.error.URLError, OSError) as exc:
        print(f"namespace-retirement: INCONCLUSIVE — cannot read {args.docs}: {exc}")
        print("namespace-retirement: fix the fetch; do not read this as a pass")
        return 2

    violations = still_documented(retired, docs_text)
    if not violations:
        print(
            "namespace-retirement: ok — "
            f"retired {', '.join(sorted(retired))} is not listed in {PAGE}"
        )
        return 0

    print("namespace-retirement: FAIL — this change retires a namespace that is still documented")
    for ns in violations:
        print(f"  {ns}: still a row in {PAGE}")
    print(
        "  Add the docs change (drop the row) to this merge request, or keep the\n"
        "  bundle until the namespace is actually gone."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
