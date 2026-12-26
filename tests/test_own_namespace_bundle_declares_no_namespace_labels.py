#!/usr/bin/env python3
"""A bundle that ships its own Namespace object declares no namespaceLabels.

WHY THIS FILE EXISTS (2026-12-23, infra-wbq54)
Fleet stamps `namespaceLabels` by claiming the defaultNamespace. When the bundle also
ships that Namespace as a manifest, Fleet claims it a second time: the bundle parks on
Modified ("namespace.v1 rum-assets is not owned by us") and the namespace keeps only
the namespaceLabels list. Edge wave 3 (87659265, 2026-12-22) added the edge label to
rum-assets/fleet.yaml this way; the Pod Security labels declared on
rum-assets-ns.yml (enforce: baseline included) were stripped within the hour and
PsaLabelDrift fired. Labels of such a namespace belong on its manifest.
"""

from __future__ import annotations

import unittest
from pathlib import PurePosixPath

import yaml

import fleetlib


def own_namespace_bundles() -> dict[str, str]:
    """fleet.yaml path -> namespace, for bundles shipping a Namespace named like their defaultNamespace."""
    files = fleetlib.tracked_files()
    out = {}
    for path in files:
        if not path.endswith(("fleet.yaml", "fleet.yml")) or path.startswith("gitlab/charts/"):
            continue
        spec = yaml.safe_load((fleetlib.repo_root() / path).read_text(encoding="utf-8")) or {}
        ns = spec.get("namespace") or spec.get("defaultNamespace")
        if ns and "namespaceLabels" in spec and _ships_namespace(files, PurePosixPath(path).parent, ns):
            out[path] = ns
    return out


def _ships_namespace(files: list[str], bundle: PurePosixPath, ns: str) -> bool:
    for f in files:
        p = PurePosixPath(f)
        if p.parent != bundle or p.suffix not in (".yml", ".yaml") or p.name.startswith("fleet."):
            continue
        try:
            docs = list(yaml.safe_load_all((fleetlib.repo_root() / f).read_text(encoding="utf-8")))
        except yaml.YAMLError:  # Helm templates and the like are not plain manifests
            continue
        if any(isinstance(d, dict) and d.get("kind") == "Namespace"
               and (d.get("metadata") or {}).get("name") == ns for d in docs):
            return True
    return False


class OwnNamespaceBundles(unittest.TestCase):
    def test_none_declares_namespace_labels(self):
        self.assertEqual(own_namespace_bundles(), {},
                         "put these labels on the bundle's Namespace manifest, not in namespaceLabels")


if __name__ == "__main__":
    unittest.main()
