"""Horizon's Mongo PVC must survive a helm uninstall and declare its backup class.

2026-12-06 (infra-b2bz6): deleting the mdapi-prod-horizon Fleet BundleDeployment ran a
helm uninstall. The chart renders the Mongo PVC itself (extraObjects), so the uninstall
deleted it, and the StorageClass reclaim policy Delete took the Longhorn volume with it:
the estate's PKI database came back empty. `helm.sh/resource-policy: keep` makes helm
leave the PVC in place on uninstall. The re-created PVC also arrived without
`mdapi.ch/backup-class`; the user chose weekly for it on 2026-12-07.
"""

import unittest

import yaml

from tests.fleetlib import repo_root


def mongodb_pvc() -> dict:
    values = yaml.safe_load((repo_root() / "horizon" / "values.yml").read_text())
    for obj in values.get("extraObjects") or []:
        if obj.get("kind") == "PersistentVolumeClaim" and obj["metadata"]["name"] == "horizon-mongodb":
            return obj
    raise AssertionError("horizon-mongodb PVC not found in horizon/values.yml extraObjects")


class HorizonMongodbPvc(unittest.TestCase):
    def test_kept_on_helm_uninstall(self):
        annotations = mongodb_pvc()["metadata"].get("annotations") or {}
        self.assertEqual(annotations.get("helm.sh/resource-policy"), "keep")

    def test_declares_weekly_backups(self):
        labels = mongodb_pvc()["metadata"].get("labels") or {}
        self.assertEqual(labels.get("mdapi.ch/backup-class"), "weekly")


if __name__ == "__main__":
    unittest.main()
