"""The .191 ingress VIP guard gets its kube-system writes NAMESPACED, never cluster-wide.

f/heal/ingress_vip_guard re-asserts the ingress VIP when Harvester/RKE2 bring back
Service kube-system/rke2-traefik (infra-cfpax). It needs to patch the rke2-traefik
HelmChartConfig and to create/patch the ingress-expose Service — nothing else. Those
grants live in a Role/RoleBinding in kube-system for windmill-worker-heal, so a
compromised or buggy guard cannot write Services or chart configs anywhere else, and
the cluster-wide heal ClusterRole must not grow the same verbs.

This is the invariant the guard's safety order depends on: the namespaced grant is the
only write surface it has beyond the already-cluster-wide job delete.
"""

import unittest

import fleetlib

ROLE = "windmill-worker-heal-ingress-vip-guard"
HEAL_CLUSTER_ROLE = "windmill-worker-heal"
NS = "kube-system"
SA = ("windmill", "windmill-worker-heal")


def _docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict):
                yield rel, doc


def _find(docs, kind, name):
    for _rel, doc in docs:
        if doc.get("kind") == kind and (doc.get("metadata") or {}).get("name") == name:
            return doc
    return None


def _rules(docs, kind, name):
    doc = _find(docs, kind, name)
    return None if doc is None else (doc.get("rules") or [])


def _writes_services_or_charts(rules):
    """True if any rule lets this identity write services or HelmChartConfigs."""
    write_verbs = {"create", "update", "patch", "delete", "deletecollection"}
    for rule in rules or []:
        verbs = set(rule.get("verbs") or [])
        if not (verbs & write_verbs):
            continue
        groups = rule.get("apiGroups") or [""]
        resources = rule.get("resources") or []
        if ("" in groups or "*" in groups) and ("services" in resources or "*" in resources):
            return True
        if ("helm.cattle.io" in groups or "*" in groups) and (
                "helmchartconfigs" in resources or "*" in resources):
            return True
    return False


class IngressVipGuardIsNamespaced(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = list(_docs())

    def test_role_exists_in_kube_system_with_exactly_the_two_grants(self):
        self.assertIsNotNone(_find(self.docs, "Role", ROLE), f"Role {ROLE} not found")
        self.assertEqual(
            [{"apiGroups": [""], "resources": ["services"], "verbs": ["create", "patch"]},
             {"apiGroups": ["helm.cattle.io"], "resources": ["helmchartconfigs"],
              "verbs": ["patch"]}],
            _rules(self.docs, "Role", ROLE))

    def test_role_binds_the_heal_service_account_in_kube_system(self):
        rbs = [d for _rel, d in self.docs
               if d.get("kind") == "RoleBinding"
               and (d.get("metadata") or {}).get("name") == ROLE]
        self.assertEqual(len(rbs), 1, f"expected one RoleBinding {ROLE}")
        rb = rbs[0]
        self.assertEqual((rb.get("metadata") or {}).get("namespace"), NS)
        self.assertEqual((rb.get("roleRef") or {}).get("kind"), "Role")
        self.assertEqual((rb.get("roleRef") or {}).get("name"), ROLE)
        self.assertTrue(any((s.get("namespace"), s.get("name")) == SA
                            for s in rb.get("subjects") or []))

    def test_the_guard_role_is_never_a_cluster_role(self):
        self.assertIsNone(_find(self.docs, "ClusterRole", ROLE))

    def test_the_cluster_wide_heal_role_has_no_service_or_chart_writes(self):
        rules = _rules(self.docs, "ClusterRole", HEAL_CLUSTER_ROLE)
        self.assertIsNotNone(rules, f"ClusterRole {HEAL_CLUSTER_ROLE} not found")
        self.assertFalse(_writes_services_or_charts(rules),
                         "services/helmchartconfigs writes belong in the kube-system Role")

    def test_detector_catches_a_cluster_wide_write(self):
        self.assertTrue(_writes_services_or_charts(
            [{"apiGroups": [""], "resources": ["services"], "verbs": ["patch"]}]))
        self.assertTrue(_writes_services_or_charts(
            [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["patch"]}]))
        self.assertFalse(_writes_services_or_charts(
            [{"apiGroups": [""], "resources": ["services"], "verbs": ["get"]}]))
        self.assertFalse(_writes_services_or_charts(
            [{"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["delete"]}]))


if __name__ == "__main__":
    unittest.main()
