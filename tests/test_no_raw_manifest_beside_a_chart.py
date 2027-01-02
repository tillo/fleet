"""A raw manifest next to a Helm chart in a bundle directory never deploys.

Fleet renders a bundle whose fleet.yaml names `helm.chart` from that chart only; Kubernetes
manifests lying beside it are silently ignored (fleet_helm_bundle_ignores_loose_manifests,
2026-09-19). On 2026-12-07 ten learn.* Calico policies from the 12-03 database-fencing
batch (infra-92dar) were found to have never existed live for exactly this reason, Horizon's
PKI MongoDB among them, while tests/test_every_database_has_an_ingress_fence.py passed,
because it reads git and not what Fleet deploys. Put such a manifest in a nested sub-bundle
(for example <dir>/netpol/fleet.yaml); Fleet recurses into listed paths, so no GitRepo
path change is needed.
"""

import os
import subprocess
import unittest

import yaml

from tests.fleetlib import repo_root


def raw_manifests_beside_charts():
    root = repo_root()
    files = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True,
                           check=True).stdout.split()
    bundle_files = {os.path.dirname(f): f for f in files
                    if os.path.basename(f) in ("fleet.yaml", "fleet.yml")}
    found = []
    for d, fleet in sorted(bundle_files.items()):
        spec = yaml.safe_load((root / fleet).read_text()) or {}
        if not (spec.get("helm") or {}).get("chart"):
            continue
        for f in files:
            if os.path.dirname(f) != d or not f.endswith((".yml", ".yaml")) or f == fleet:
                continue
            try:
                docs = list(yaml.safe_load_all((root / f).read_text()))
            except yaml.YAMLError:
                continue
            if any(isinstance(x, dict) and "apiVersion" in x and "kind" in x for x in docs):
                found.append(f)
    return found


class NoRawManifestBesideAChart(unittest.TestCase):
    def test_no_raw_manifest_sits_next_to_a_chart(self):
        self.assertEqual(raw_manifests_beside_charts(), [])


if __name__ == "__main__":
    unittest.main()
