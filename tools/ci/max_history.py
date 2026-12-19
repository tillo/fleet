#!/usr/bin/env python3
"""The maxHistory cap for Helm bundles (infra-dghdy).

Every Helm revision is a Secret, and every cluster-wide Secret informer caches
all of them: 4331 Secrets / 282 MiB on 2026-12-15, enough to OOM the
rancher-logging operator at 1Gi (infra-r9mzd.114). A bundle keeps at most
CAP revisions. A missing maxHistory is rejected too, because Helm reads 0 as
unlimited.

A bundle that cannot be lowered yet is listed, with its reason, in
tools/ci/max_history_exempt.yaml. That list lives here and not as a comment in
the bundle: Fleet copies fleet.yaml content into some Bundles, so a comment
edit redeploys them and re-runs the hooks the exemption exists to avoid.
lint.py reports what this module returns; tests/test_max_history.py holds the shapes.
"""

import yaml

CAP = 5
EXEMPT_FILE = "tools/ci/max_history_exempt.yaml"


def _max_history_nodes(node, path=()):
    """Yield (path, value node) for every helm.maxHistory, including targetCustomizations."""
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if path and path[-1] == "helm" and key.value == "maxHistory":
                yield path, value
            yield from _max_history_nodes(value, path + (key.value,))
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from _max_history_nodes(item, path)


def problem(text: str, exempt: bool = False) -> str | None:
    """Return why this fleet.yaml breaks the cap, or None when it is fine."""
    root = yaml.compose(text)
    if not isinstance(root, yaml.MappingNode):
        return None
    if not any(k.value == "helm" for k, _ in root.value):
        return None
    found = list(_max_history_nodes(root))
    if not any(path == ("helm",) for path, _ in found):
        return (f"helm.maxHistory is missing, which Helm treats as unlimited; "
                f"set maxHistory: {CAP}")
    for path, node in found:
        if int(node.value) > CAP and not exempt:
            return (f"line {node.start_mark.line + 1}: {'.'.join(path)}.maxHistory: "
                    f"{node.value} is above {CAP}; lower it, or list the bundle with a "
                    f"reason in {EXEMPT_FILE}")
    return None


def load_exemptions(text: str) -> dict[str, str]:
    """Parse the exemption list: {fleet.yaml path: reason}. Every entry needs a reason."""
    entries = yaml.safe_load(text) or {}
    for path, reason in entries.items():
        if not str(reason or "").strip():
            raise ValueError(f"{EXEMPT_FILE}: {path} has no reason")
    return entries


def stale(exemptions: dict[str, str], bundles: set[str]) -> list[str]:
    """Exempted paths that no longer exist, so the list cannot rot."""
    return sorted(set(exemptions) - bundles)
