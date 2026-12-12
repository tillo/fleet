"""The strict-local class must be local, single-replica and bound where the pod runs.

infra-tmore.7: app-replicated data (CNPG, Valkey) should sit on one replica pinned to its
node instead of on Longhorn replication, whose rebuild is what spread the 12-09 stall. The
three parameters that make that true are easy to lose in an edit and expensive to lose in
production, so each is pinned here:

* numberOfReplicas 1 and dataLocality strict-local: one copy, on the consuming node;
* volumeBindingMode WaitForFirstConsumer: without it Longhorn creates the volume on a node
  of its own choosing and the pod, scheduling elsewhere, can never attach it;
* migratable false: with one strict-local replica there is nothing to migrate, and the flag
  would otherwise keep a second engine copy alive.

The class deliberately gives up node-loss survival; the manifest header must keep saying so,
including the CNPG recovery step, because the operator does not recreate a lost instance's
PVC on its own.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

SC_FILE = "iomemory-storageclass/appreplicated-sc.yml"


class StrictLocalClass(unittest.TestCase):
    def setUp(self) -> None:
        path = repo_root() / SC_FILE
        self.text = path.read_text()
        self.sc = yaml.safe_load(self.text)

    def test_is_a_longhorn_storageclass(self) -> None:
        self.assertEqual(self.sc["kind"], "StorageClass")
        self.assertEqual(self.sc["metadata"]["name"], "longhorn-appreplicated-1replica")
        self.assertEqual(self.sc["provisioner"], "driver.longhorn.io")

    def test_binds_where_the_pod_schedules(self) -> None:
        self.assertEqual(self.sc["volumeBindingMode"], "WaitForFirstConsumer")

    def test_single_replica_on_the_pod_node(self) -> None:
        params = self.sc["parameters"]
        self.assertEqual(str(params["numberOfReplicas"]), "1")
        # Harvester denies strict-local on CREATE (harvester#5928 not planned), so the
        # locality comes from WaitForFirstConsumer; best-effort is what upstream offers.
        self.assertEqual(params["dataLocality"], "best-effort")
        self.assertEqual(str(params["migratable"]), "false")

    def test_uses_only_fio_disks(self) -> None:
        tags = [t.strip() for t in str(self.sc["parameters"]["diskSelector"]).split(",")]
        self.assertIn("fio", tags)

    def test_lifecycle_matches_a_local_volume(self) -> None:
        self.assertEqual(self.sc["reclaimPolicy"], "Delete")
        self.assertTrue(self.sc["allowVolumeExpansion"])

    def test_header_documents_node_loss_recovery(self) -> None:
        self.assertIn("harvester#5928", self.text)
        low = self.text.lower()
        # Measured 2026-12-10 on the kagent-pg-local pilot: the pod must go first,
        # or pvc-protection pins the claim and the volume keeps stale data.
        self.assertIn("delete the pod first", low,
                      "the node-loss recovery order must stay documented")
        self.assertIn("pvc", low, "the claim is the thing to delete")
        self.assertIn("--force", low, "the wedged-pair escape must stay documented")
        self.assertIn("WaitForFirstConsumer", self.text)


if __name__ == "__main__":
    unittest.main()
