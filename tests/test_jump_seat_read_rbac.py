"""The jump seat's default kube context must be read-only, never cluster-admin.

WHY (infra-qo96q.1, 2026-12-18): routine agent reads were ~80% of 11.6k kubectl
calls in 30 days and ran on `mdapi-prod-direct`, which authenticates as
jump/jump-seat-direct — cluster-admin. The seat now has a read-only default
context `mdapi-prod-read` backed by jump/jump-seat-read, bound here to the same
secret-free read roles the k8s-mcp server uses (k8s-mcp-read excludes
Harvester's aggregate-to-view role, which reads every Secret — infra-p6q07.3)
plus jump-seat-read-extra for the CRD groups those do not cover.

An empty selection is not a pass: every test asserts it found the role, the
bindings and at least one rule before asserting they are clean.
"""

from __future__ import annotations

import unittest

import fleetlib

SA = "jump-seat-read"
NS = "jump"
SA_FILE = "jump/jump-seat-read.yml"
RBAC_FILE = "jump-rbac/jump-seat-read.yml"
BASE_ROLES = {"k8s-mcp-read", "k8s-mcp-cluster-read", "jump-seat-read-extra"}
READ_VERBS = {"get", "list", "watch"}
FORBIDDEN_RESOURCES = {"secrets", "pods/exec", "nodes/proxy", "*"}
# Rendered bundle data, registration tokens: reading them hands out content or
# credentials rather than cluster state.
FORBIDDEN_EXTRA = {"contents", "clusterregistrationtokens"}


def role_rule_violations(rules):
    """Anything in `rules` that is not a plain, secret-free read."""
    out = []
    for rule in rules:
        if set(rule.get("verbs") or []) - READ_VERBS:
            out.append(f"verbs {sorted(rule['verbs'])} are more than read")
            continue
        for r in rule.get("resources") or []:
            base = r.split("/", 1)[0]
            if r in FORBIDDEN_RESOURCES or base == "secrets" or r in FORBIDDEN_EXTRA:
                out.append(f"resource {r} is not a safe routine read")
                break
    return out


def subject_violations(bindings):
    """Every binding must target only the seat's read account, in ns jump."""
    out = []
    for b in bindings:
        subjects = b.get("subjects") or []
        if not subjects:
            out.append(f"binding {b['metadata']['name']} has no subjects")
        for s in subjects:
            if (s.get("kind"), s.get("name"), s.get("namespace")) != ("ServiceAccount", SA, NS):
                out.append(f"binding {b['metadata']['name']} targets {s}")
    return out


def docs(rel):
    return [d for d in fleetlib.load_docs(rel) if d]


class TheAccount(unittest.TestCase):
    def test_the_service_account_is_declared_in_the_jump_bundle(self):
        accounts = [d for d in docs(SA_FILE)
                    if d.get("kind") == "ServiceAccount" and d["metadata"]["name"] == SA]
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["metadata"]["namespace"], NS)


class TheBindings(unittest.TestCase):
    def setUp(self):
        self.bindings = [d for d in docs(RBAC_FILE) if d.get("kind") == "ClusterRoleBinding"]

    def test_bindings_exist_and_target_only_the_read_account(self):
        self.assertTrue(self.bindings, "no ClusterRoleBinding in " + RBAC_FILE)
        self.assertEqual([], subject_violations(self.bindings))

    def test_they_grant_the_secret_free_read_roles(self):
        roles = {b["roleRef"]["name"] for b in self.bindings}
        self.assertLessEqual(BASE_ROLES, roles)

    def test_a_binding_to_another_subject_is_detected(self):
        bad = {"kind": "ClusterRoleBinding", "metadata": {"name": "b"},
               "roleRef": {"kind": "ClusterRole", "name": "k8s-mcp-read"},
               "subjects": [{"kind": "ServiceAccount", "name": "jump-seat-direct", "namespace": NS}]}
        self.assertEqual(1, len(subject_violations([bad])))


class TheExtraRole(unittest.TestCase):
    def setUp(self):
        roles = [d for d in docs(RBAC_FILE)
                 if d.get("kind") == "ClusterRole" and d["metadata"]["name"] == "jump-seat-read-extra"]
        self.assertEqual(len(roles), 1, "ClusterRole jump-seat-read-extra must exist once")
        self.rules = roles[0].get("rules") or []

    def test_it_has_rules(self):
        self.assertTrue(self.rules)
        for r in self.rules:
            self.assertTrue(r.get("resources"))
            self.assertTrue(r.get("apiGroups"))

    def test_every_rule_is_a_plain_secret_free_read(self):
        self.assertEqual([], role_rule_violations(self.rules))

    def test_it_covers_the_crds_the_seat_reads(self):
        granted = set()
        for r in self.rules:
            granted |= {(g, res) for g in r.get("apiGroups") or [] for res in r.get("resources") or []}
        for want in [("fleet.cattle.io", "gitrepos"), ("fleet.cattle.io", "bundles"),
                     ("longhorn.io", "volumes"), ("postgresql.cnpg.io", "clusters"),
                     ("volsync.backube", "replicationsources"),
                     ("crd.projectcalico.org", "networkpolicies"),
                     ("harvesterhci.io", "upgrades")]:
            self.assertIn(want, granted)

    def test_a_write_verb_is_detected(self):
        bad = [{"apiGroups": ["longhorn.io"], "resources": ["volumes"], "verbs": ["get", "delete"]}]
        self.assertEqual(1, len(role_rule_violations(bad)))

    def test_a_secret_read_is_detected(self):
        for res in ("secrets", "contents"):
            bad = [{"apiGroups": [""], "resources": [res], "verbs": ["get"]}]
            self.assertEqual(1, len(role_rule_violations(bad)), res)


if __name__ == "__main__":
    unittest.main()
