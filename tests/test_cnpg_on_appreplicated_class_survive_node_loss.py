"""A CNPG cluster on the one-replica class must be its own redundancy.

infra-tmore.13-.16: longhorn-appreplicated-1replica keeps ONE Longhorn replica, on the node
the pod runs on. A node loss takes that copy with it, so the cluster survives only through
its Postgres peers (iomemory-storageclass/appreplicated-sc.yml header). That holds only when

* there are at least 3 instances, so a lost instance still leaves a primary and a standby
  to re-clone from, and
* required hostname anti-affinity keeps two instances off one node, so one node takes one
  copy at most, and
* no instance runs on a node where Longhorn may not place a replica. quarto is a
  storage-less Longhorn worker (allowScheduling false, owner decision 2026-10-28): an
  instance scheduled there gets its one replica on ANOTHER node, so one node loss takes
  two instances. Measured 2026-12-15: kagent-pg-1 and guac-pg-3 on quarto, replicas on quo.

The migrations of these clusters move them in place: the class change only affects PVCs
CNPG creates afterwards, and each old instance is rebuilt (pod first, then PVC) onto it.
"""

from __future__ import annotations

import unittest

from test_cnpg_clusters_declare_backup_class import cnpg_clusters

CLASS = "longhorn-appreplicated-1replica"
# Clusters moved onto the class (infra-tmore.13-.16); the test fails if one drifts off.
# Nodes whose Longhorn node has allowScheduling false (longhorn-system nodes.longhorn.io).
LONGHORN_STORAGELESS = {"quarto"}
MOVED = {("openfga", "openfga-pg"), ("kagent", "kagent-pg"), ("jump", "guac-pg"),
         ("monitoring", "grafana-pg")}


def on_class(doc: dict) -> bool:
    spec = doc.get("spec") or {}
    classes = {(spec.get("storage") or {}).get("storageClass"),
               (spec.get("walStorage") or {}).get("storageClass")}
    return CLASS in classes


class CnpgOnAppReplicatedClass(unittest.TestCase):
    def setUp(self) -> None:
        self.clusters = {key: (rel, doc) for rel, key, doc in cnpg_clusters()
                         if on_class(doc)}

    def test_the_moved_clusters_are_on_the_class(self) -> None:
        self.assertEqual(set(), MOVED - set(self.clusters))

    def test_three_instances_or_more(self) -> None:
        for key, (rel, doc) in self.clusters.items():
            self.assertGreaterEqual(doc["spec"].get("instances", 1), 3,
                                    "%s (%s): one node loss would leave no standby" % (key, rel))

    def test_required_hostname_anti_affinity(self) -> None:
        for key, (rel, doc) in self.clusters.items():
            aff = doc["spec"].get("affinity") or {}
            self.assertIsNot(False, aff.get("enablePodAntiAffinity"), "%s (%s)" % (key, rel))
            self.assertEqual("required", aff.get("podAntiAffinityType"), "%s (%s)" % (key, rel))
            self.assertEqual("kubernetes.io/hostname",
                             aff.get("topologyKey", "kubernetes.io/hostname"),
                             "%s (%s)" % (key, rel))

    def test_kept_off_longhorn_storageless_nodes(self) -> None:
        for key, (rel, doc) in self.clusters.items():
            na = ((doc["spec"].get("affinity") or {}).get("nodeAffinity") or {})
            terms = ((na.get("requiredDuringSchedulingIgnoredDuringExecution") or {})
                     .get("nodeSelectorTerms") or [])
            self.assertTrue(terms, "%s (%s): no required nodeAffinity" % (key, rel))
            for term in terms:  # terms are ORed: every one must exclude the nodes
                excluded = set()
                for expr in term.get("matchExpressions") or []:
                    if expr.get("key") == "kubernetes.io/hostname" and expr.get("operator") == "NotIn":
                        excluded |= set(expr.get("values") or [])
                self.assertEqual(set(), LONGHORN_STORAGELESS - excluded,
                                 "%s (%s): a term lets instances onto a storage-less node"
                                 % (key, rel))


if __name__ == "__main__":
    unittest.main()
