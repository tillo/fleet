"""The heal worker may delete a stranded virt-launcher pod in every KubeVirt VM namespace.

infra-avlng (2026-12-01): f/heal/csi_stale_staging_heal clears a stale kubelet CSI block
staging entry, then deletes the launcher pod so the VM re-stages. Without pod delete in that
VM's namespace, the heal clears the node and then 403s, and the VM stays in Init. That is
the outcome it exists to prevent: the Akeyless gateway (ciphertrust/cm) was stranded this
way for 146 min on 11-29 and ~80 min on 12-01.

Grant shape, as for every other heal pod delete: a RoleBinding per namespace to the
existing ClusterRole windmill-worker-heal-pod-delete. Never cluster-wide.
"""

import unittest

import fleetlib

ROLE = "windmill-worker-heal-pod-delete"
SA = ("windmill", "windmill-worker-heal")
## VM namespaces that fleet does not declare a VirtualMachine for: rancher-mgmt (Harvester
## creates the Rancher HA VMs) and dsf-lab (hand-built lab VMs). Measured live 2026-12-01.
UNDECLARED_VM_NAMESPACES = {"rancher-mgmt", "dsf-lab"}


def _docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict):
                yield doc


def _vm_namespaces(docs):
    return {(d.get("metadata") or {}).get("namespace") for d in docs
            if d.get("kind") == "VirtualMachine"
            and str(d.get("apiVersion", "")).startswith("kubevirt.io/")}


def _bound_namespaces(docs, kind):
    out = set()
    for d in docs:
        ref = d.get("roleRef") or {}
        subjects = {(s.get("namespace"), s.get("name")) for s in d.get("subjects") or []}
        if d.get("kind") == kind and ref.get("name") == ROLE and SA in subjects:
            out.add((d.get("metadata") or {}).get("namespace"))
    return out


class HealCanRestartStrandedVmLaunchers(unittest.TestCase):
    def test_every_vm_namespace_is_bound(self):
        docs = list(_docs())
        want = _vm_namespaces(docs) | UNDECLARED_VM_NAMESPACES
        self.assertTrue(want >= {"ciphertrust", "rancher-mgmt"}, want)
        missing = want - _bound_namespaces(docs, "RoleBinding")
        self.assertEqual(missing, set(), f"no {ROLE} RoleBinding for the heal SA in {sorted(missing)}")

    def test_pod_delete_is_never_cluster_wide(self):
        self.assertEqual(_bound_namespaces(list(_docs()), "ClusterRoleBinding"), set())


if __name__ == "__main__":
    unittest.main()
