"""The heal worker may EVICT pods in eg-edge, and nowhere else (infra-bb8gl).

f/heal/eg_edge_heap_heal bounds the Coraza wasm heap on the eg-edge Envoys: Envoy
Gateway 1.10.1 has no FAIL_RELOAD, and on 2026-12-29 a pod at 1725 Mi lost a wasm VM to
a panic (infra-cavfq, 35 min of 503 wasm_fail_stream). The heal evicts the largest pod
over 1536 Mi through the Eviction API, so PDB edge-proxy holds. Without the grant every
run 403s and EgEdgeHeapHealFailing fires; with a wider one the heal could evict any
workload on the estate.

Grant shape: ClusterRole windmill-worker-heal-pod-evict = create on pods/eviction only
(not pods delete: an eviction is the one path that asks the PDB), bound per namespace,
and only in eg-edge, which holds nothing but the edge proxy Deployment.
"""

import unittest

import fleetlib

ROLE = "windmill-worker-heal-pod-evict"
SA = {"kind": "ServiceAccount", "name": "windmill-worker-heal", "namespace": "windmill"}


def _docs():
    for doc in fleetlib.load_docs("windmill/rbac/rbac.yml"):
        if isinstance(doc, dict):
            yield doc


def _named(docs, kind, name):
    return [d for d in docs if d.get("kind") == kind and d["metadata"]["name"] == name]


def _bindings_to(docs, role):
    return [d for d in docs if d.get("kind") in ("RoleBinding", "ClusterRoleBinding")
            and (d.get("roleRef") or {}).get("name") == role]


class HealEvictGrant(unittest.TestCase):
    def setUp(self):
        self.docs = list(_docs())

    def test_role_is_create_on_pods_eviction_only(self):
        roles = _named(self.docs, "ClusterRole", ROLE)
        self.assertEqual(len(roles), 1)
        self.assertEqual(roles[0]["rules"], [
            {"apiGroups": [""], "resources": ["pods/eviction"], "verbs": ["create"]}])

    def test_bound_in_eg_edge_only_never_cluster_wide(self):
        bindings = _bindings_to(self.docs, ROLE)
        self.assertEqual([(b["kind"], b["metadata"]["namespace"]) for b in bindings],
                         [("RoleBinding", "eg-edge")])

    def test_bound_to_the_heal_service_account_only(self):
        (binding,) = _bindings_to(self.docs, ROLE)
        self.assertEqual(binding["subjects"], [SA])


if __name__ == "__main__":
    unittest.main()
