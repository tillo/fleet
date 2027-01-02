"""policy-reporter-ui admits only the edge proxies, and refuses everything else with a log row.

infra-ckjqo: the Kyverno Policy Reporter UI (policy-reporter.mdapi.ch) has no login of its
own; oauth2-proxy-admin at the edge is its only gate, so any pod could read every policy
violation on the cluster. learn.kyverno-isolation logged every caller of the namespace
from 2026-12-03, and the UI's current pod (2026-12-19 onwards) received ZERO connections
from anything that policy logs, while a probe from the jump pod on 2026-12-24 did leave a
row (so the capture was not blind). Its only legitimate caller is the edge.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

FILE = "kyverno-mdapi/policy-reporter-ui-netpol-enforce.yml"
SELECTOR = ('app.kubernetes.io/name == "policy-reporter-ui"'
            ' && app.kubernetes.io/instance == "policy-reporter"')
EDGE = [
    {"namespaceSelector": 'kubernetes.io/metadata.name == "kube-system"',
     "selector": 'app.kubernetes.io/name in {"rke2-ingress-nginx", "edge-pp-nginx", "rke2-traefik"}'},
    {"namespaceSelector": 'kubernetes.io/metadata.name == "eg-edge"',
     "selector": 'gateway.envoyproxy.io/owning-gateway-name == "edge"'},
]


def policy() -> dict:
    return yaml.safe_load((repo_root() / FILE).read_text())


class PolicyReporterUiEnforce(unittest.TestCase):
    def test_selects_the_ui_in_kyverno(self):
        doc = policy()
        self.assertEqual(doc["apiVersion"], "crd.projectcalico.org/v1")
        self.assertEqual(doc["kind"], "NetworkPolicy")
        self.assertEqual(doc["metadata"], {"name": "enforce.policy-reporter-ui",
                                           "namespace": "kyverno"})
        self.assertEqual(doc["spec"]["selector"], SELECTOR)

    def test_runs_before_the_namespace_learn_policy(self):
        # learn.kyverno-isolation (order 600) ends in Allow; a later enforce would never act
        self.assertLess(policy()["spec"]["order"], 600)

    def test_ingress_only(self):
        spec = policy()["spec"]
        self.assertEqual(spec["types"], ["Ingress"])
        self.assertNotIn("egress", spec)

    def test_only_the_edge_on_the_ui_port_then_log_and_deny(self):
        rules = policy()["spec"]["ingress"]
        self.assertEqual(rules[-2:], [{"action": "Log"}, {"action": "Deny"}])
        allows = rules[:-2]
        self.assertEqual([r.get("source") for r in allows], EDGE)
        for r in allows:
            self.assertEqual((r["action"], r["protocol"], r["destination"]),
                             ("Allow", "TCP", {"ports": [8080]}))

    def test_the_guard_points_at_this_fence(self):
        # FENCED since its chart render is pinned for the edge (infra-qwet.18).
        from tests.test_every_edge_auth_backend_is_fenced import FENCED
        self.assertEqual(FENCED[("kyverno", "policy-reporter-ui")],
                         "enforce.policy-reporter-ui")


if __name__ == "__main__":
    unittest.main()
