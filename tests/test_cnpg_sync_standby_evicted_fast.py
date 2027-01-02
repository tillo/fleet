"""A synchronous CNPG cluster with no spare standby must drop a dark standby fast.

The incident this encodes (infra-0zhos / infra-tmore.23, 2026-12-31): with
synchronous {method: any, number: 1, dataDurability: preferred}, CNPG removes a
standby from synchronous_standby_names only once its pod is gone or being deleted.
When the standby's node dies unplanned, that is when the taint manager evicts the
pod, i.e. after the pod's not-ready/unreachable tolerationSeconds. The estate raised
the apiserver default to 1800 s (infra-nqfj, harvester-node-config/
apiserver-toleration-seconds.yml), so every commit on the primary waited 30 min
(keycloak-pg 19:23 -> 19:53:09, full SSO outage).

A cluster is exposed when it has exactly `number` standbys: losing one leaves too
few to confirm. Those clusters must carry explicit NoExecute tolerations for both
taints, at most MAX_SECONDS, in spec.affinity.tolerations. An evicted pod on a
dead node stays Terminating (CNPG does not replace it until it is gone), so the
short toleration costs none of the Pending churn infra-nqfj avoids.
"""

import unittest

import fleetlib

MAX_SECONDS = 60
TAINTS = ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")


def cnpg_clusters():
    for _rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(_rel):
            if (isinstance(doc, dict) and doc.get("kind") == "Cluster"
                    and str(doc.get("apiVersion", "")).startswith("postgresql.cnpg.io/")):
                yield _rel, doc


def exposed(spec):
    sync = (spec.get("postgresql") or {}).get("synchronous")
    if not sync:
        return False
    standbys = int(spec.get("instances", 1)) - 1
    return standbys <= int(sync.get("number", 1))


def slow_taints(spec):
    tols = (spec.get("affinity") or {}).get("tolerations") or []
    bounded = {t.get("key") for t in tols
               if t.get("effect") == "NoExecute" and t.get("operator") == "Exists"
               and t.get("tolerationSeconds") is not None
               and int(t["tolerationSeconds"]) <= MAX_SECONDS}
    return [k for k in TAINTS if k not in bounded]


class CnpgSyncStandbyEvictedFastTest(unittest.TestCase):
    def test_exposed_sync_clusters_bound_their_eviction(self):
        seen, bad = 0, []
        for rel, doc in cnpg_clusters():
            spec = doc.get("spec") or {}
            if not exposed(spec):
                continue
            seen += 1
            missing = slow_taints(spec)
            if missing:
                bad.append(f"{rel} {doc['metadata'].get('name')}: {missing}")
        self.assertGreater(seen, 0, "no synchronous cluster found: parser broken?")
        self.assertEqual(bad, [], f"commits stall up to the default toleration "
                                  f"(1800 s) when the standby's node dies")

    def test_exposed_predicate(self):
        sync = {"postgresql": {"synchronous": {"method": "any", "number": 1}}}
        self.assertTrue(exposed({**sync, "instances": 2}))
        self.assertFalse(exposed({**sync, "instances": 3}))
        self.assertFalse(exposed({"instances": 2}))

    def test_slow_taints_predicate(self):
        tol = [{"key": k, "operator": "Exists", "effect": "NoExecute",
                "tolerationSeconds": 60} for k in TAINTS]
        self.assertEqual(slow_taints({"affinity": {"tolerations": tol}}), [])
        tol[1]["tolerationSeconds"] = 1800
        self.assertEqual(slow_taints({"affinity": {"tolerations": tol}}), [TAINTS[1]])
        self.assertEqual(slow_taints({}), list(TAINTS))


if __name__ == "__main__":
    unittest.main()
