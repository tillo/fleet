"""The class the jump seat home moves onto (infra-tmore.6).

Its parameters are the promise: two replicas, on the ioMemory disks specifically, created
where the pod schedules so the volume lands next to the seat rather than anywhere.
"""

import unittest

import fleetlib

SC_FILE = "iomemory-storageclass/iomemory-2replicas-sc.yml"


class Iomemory2ReplicasClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.docs = list(fleetlib.load_docs(SC_FILE))
        cls.sc = cls.docs[0]
        cls.params = cls.sc.get("parameters") or {}

    def test_single_storageclass_document(self) -> None:
        self.assertEqual(len(self.docs), 1)
        self.assertEqual(self.sc["kind"], "StorageClass")

    def test_name_and_provisioner(self) -> None:
        self.assertEqual(self.sc["metadata"]["name"], "longhorn-iomemory-2replicas")
        self.assertEqual(self.sc["provisioner"], "driver.longhorn.io")

    def test_two_replicas_on_iomemory(self) -> None:
        self.assertEqual(str(self.params["numberOfReplicas"]), "2")
        self.assertEqual(self.params["diskSelector"], "iomemory")

    def test_created_where_the_pod_schedules(self) -> None:
        self.assertEqual(self.sc["volumeBindingMode"], "WaitForFirstConsumer")
        self.assertEqual(str(self.params["migratable"]), "true")

    def test_expanding_and_reclaiming(self) -> None:
        self.assertTrue(self.sc["allowVolumeExpansion"])
        self.assertEqual(self.sc["reclaimPolicy"], "Delete")

    def test_name_is_not_duplicated_in_git(self) -> None:
        seen = []
        for rel in fleetlib.tracked_yaml():
            for doc in fleetlib.load_docs(rel):
                if (isinstance(doc, dict) and doc.get("kind") == "StorageClass"
                        and (doc.get("metadata") or {}).get("name") == "longhorn-iomemory-2replicas"):
                    seen.append(rel)
        self.assertEqual(seen, [SC_FILE])


if __name__ == "__main__":
    unittest.main()
