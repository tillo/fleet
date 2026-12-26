"""Learn-mode ingress policies for the SSO-gated apps must log unknown callers and block nothing.

infra-ckjqo (2026-12-04): these apps keep their login only at the edge (oauth2-proxy
auth-url, nginx basic auth or the eg-edge ext_authz), and an unauthenticated GET at the
Service returned the full UI. Before an enforcing allow-list can be written, a learn window
has to show who calls each one in-cluster. Each learn policy therefore:

* selects exactly the pods its Service selects (a wrong selector learns about nothing),
* allows the edge proxies unlogged first (they are known callers and the bulk of the
  traffic): rke2-ingress-nginx, its PROXY-speaking clone edge-pp-nginx behind the eg-edge
  passthrough, rke2-traefik while the 1.9 dual list lasts, and the eg-edge Envoy that
  serves the hosts already moved off nginx,
* then carries exactly one Log rule and ends in an unconditional Allow, so a row in
  netpol_flows means "a caller nobody expected" and nothing is ever refused.

policy-reporter-ui is not here: learn.kyverno-isolation already logs ns kyverno.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

# file -> (namespace, Calico selector equal to the Service's selector)
LEARN = {
    "jump/netpol/guacamole-netpol-learn.yml": ("jump", 'app == "guacamole"'),
    "backlog/beads-app-netpol-learn.yml": ("backlog", 'app == "beads-app"'),
    "esphome/esphome-netpol-learn.yml": ("esphome", 'app == "esphome"'),
    "frigate/frigate-netpol-learn.yml": ("frigate", 'app == "frigate"'),
    "tv/autobrr-netpol-learn.yml": ("tv", 'app == "autobrr"'),
    "appdaemon/appdaemon-netpol-learn.yml": ("appdaemon", 'app == "appdaemon"'),
    "portal/portal-netpol-learn.yml": ("portal", 'app == "portal"'),
    "openwebui/searxng-netpol-learn.yml": ("openwebui", 'app == "searxng"'),
    "openwebui/openwebui-netpol-learn.yml": ("openwebui", 'app == "openwebui"'),
    "monitoring-vm/vmalert-mdapi-netpol-learn.yml": (
        "monitoring",
        'app.kubernetes.io/name == "vmalert" && app.kubernetes.io/instance == "mdapi"',
    ),
    # infra-az8.19.6: not SSO-gated, but the same shape: windmill-app and windmill-extra are
    # published at the edge, and an in-cluster caller skips the edge WAF.
    "windmill/netpol/windmill-app-netpol-learn.yml": (
        "windmill",
        'app.kubernetes.io/name == "windmill-app"',
    ),
    "windmill/netpol/windmill-extra-netpol-learn.yml": (
        "windmill",
        'app.kubernetes.io/name == "windmill-extra"',
    ),
    "monitoring-vm/pushgateway-netpol-learn.yml": (
        "monitoring",
        'app.kubernetes.io/name == "prometheus-pushgateway"'
        ' && app.kubernetes.io/instance == "pushgateway"',
    ),
}

EDGE_SOURCES = [
    {
        "namespaceSelector": 'kubernetes.io/metadata.name == "kube-system"',
        "selector": 'app.kubernetes.io/name in {"rke2-ingress-nginx", "edge-pp-nginx", "rke2-traefik"}',
    },
    {
        "namespaceSelector": 'kubernetes.io/metadata.name == "eg-edge"',
        "selector": 'gateway.envoyproxy.io/owning-gateway-name == "edge"',
    },
]


def policy(rel: str) -> dict:
    return yaml.safe_load((repo_root() / rel).read_text())


class SsoAppLearnPolicies(unittest.TestCase):
    def test_each_policy_selects_its_app_in_its_namespace(self):
        for rel, (ns, selector) in LEARN.items():
            with self.subTest(rel=rel):
                doc = policy(rel)
                self.assertEqual(doc["kind"], "NetworkPolicy")
                self.assertEqual(doc["apiVersion"], "crd.projectcalico.org/v1")
                self.assertTrue(doc["metadata"]["name"].startswith("learn."))
                self.assertEqual(doc["metadata"]["namespace"], ns)
                self.assertEqual(doc["spec"]["selector"], selector)

    def test_ingress_only_so_egress_is_untouched(self):
        for rel in LEARN:
            with self.subTest(rel=rel):
                spec = policy(rel)["spec"]
                self.assertEqual(spec["types"], ["Ingress"])
                self.assertNotIn("egress", spec)

    def test_edge_proxies_first_then_one_log_then_allow_everything(self):
        for rel in LEARN:
            with self.subTest(rel=rel):
                rules = policy(rel)["spec"]["ingress"]
                self.assertEqual(rules[-2:], [{"action": "Log"}, {"action": "Allow"}])
                head = rules[:-2]
                self.assertEqual([r["action"] for r in head], ["Allow"] * len(EDGE_SOURCES))
                self.assertEqual([r.get("source") for r in head], EDGE_SOURCES)
                self.assertTrue(all(r.get("protocol") == "TCP" for r in head))

    def test_nothing_is_ever_denied(self):
        for rel in LEARN:
            with self.subTest(rel=rel):
                actions = {r["action"] for r in policy(rel)["spec"]["ingress"]}
                self.assertNotIn("Deny", actions)
                self.assertNotIn("Pass", actions)


if __name__ == "__main__":
    unittest.main()
