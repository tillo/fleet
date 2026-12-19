"""Kyverno's controllers read every resource through a `view` role that holds no Secrets.

WHY THIS FILE EXISTS (2026-12-05, infra-p6q07.11 option B)
The chart binds the admission, background and reports controllers to the cluster's
`view` ClusterRole. On Harvester, harvesterhci.io:view aggregates secrets
get/list/watch into `view`, so each controller could list every Secret in the cluster.
The controllers instead bind kyverno-view-no-secrets (kyverno-mdapi/view-no-secrets.yml):
every aggregate-to-view role except Harvester's, plus a copy of Harvester's rules
without Secrets. The one policy that reads a Secret, require-referenced-config-exists,
runs in background scans only, so the reports controller alone gets secrets `get`,
never list or watch.

WHAT IS ASSERTED
- the three controllers' viewRoleName points at kyverno-view-no-secrets;
- no rule of that role (or the Harvester copy it aggregates) names secrets or *;
- the aggregation leaves Harvester's own view role out and pulls the copy in;
- the only Secret grant is `get`, bound to the reports controller alone.
"""
from __future__ import annotations

import unittest

import fleetlib

VIEW = "kyverno-view-no-secrets"
HARVESTER_COPY = "kyverno-view-harvester-no-secrets"
SECRETS_GET = "kyverno-reports-secrets-get"
CONTROLLERS = ("admissionController", "backgroundController", "reportsController")


def roles_file() -> dict[tuple[str, str], dict]:
    return {(d["kind"], d["metadata"]["name"]): d
            for d in fleetlib.load_docs("kyverno-mdapi/view-no-secrets.yml") if d}


def values() -> dict:
    return fleetlib.load_docs("kyverno/values.yml")[0]


class KyvernoCannotListSecrets(unittest.TestCase):
    def test_controllers_bind_the_view_role_without_secrets(self):
        for c in CONTROLLERS:
            with self.subTest(controller=c):
                self.assertEqual(values()[c]["rbac"]["viewRoleName"], VIEW)

    def test_view_roles_name_no_secrets(self):
        docs = roles_file()
        for name in (VIEW, HARVESTER_COPY):
            for rule in docs[("ClusterRole", name)].get("rules") or []:
                with self.subTest(role=name, rule=rule):
                    self.assertNotIn("secrets", rule.get("resources", []))
                    self.assertNotIn("*", rule.get("resources", []))
                    self.assertNotIn("*", rule.get("verbs", []))

    def test_aggregation_drops_harvester_view_and_adds_the_copy(self):
        docs = roles_file()
        selectors = docs[("ClusterRole", VIEW)]["aggregationRule"]["clusterRoleSelectors"]
        view_sel = [s for s in selectors
                    if s.get("matchLabels", {}).get("rbac.authorization.k8s.io/aggregate-to-view")]
        self.assertEqual(len(view_sel), 1)
        self.assertIn({"key": "app.kubernetes.io/name", "operator": "NotIn",
                       "values": ["harvester"]}, view_sel[0]["matchExpressions"])
        copy_labels = docs[("ClusterRole", HARVESTER_COPY)]["metadata"]["labels"]
        self.assertTrue(any(all(copy_labels.get(k) == v for k, v in s.get("matchLabels", {}).items())
                            and "matchExpressions" not in s for s in selectors if s is not view_sel[0]))
        self.assertNotIn("rbac.authorization.k8s.io/aggregate-to-view", copy_labels)

    def test_only_the_reports_controller_gets_secrets_and_only_get(self):
        docs = roles_file()
        rules = docs[("ClusterRole", SECRETS_GET)]["rules"]
        self.assertEqual(rules, [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])
        crb = docs[("ClusterRoleBinding", SECRETS_GET)]
        self.assertEqual(crb["roleRef"]["name"], SECRETS_GET)
        self.assertEqual(crb["subjects"], [{"kind": "ServiceAccount",
                                            "name": "kyverno-reports-controller",
                                            "namespace": "kyverno"}])


if __name__ == "__main__":
    unittest.main()
