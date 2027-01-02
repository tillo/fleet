"""The SSO-gated apps admit only the edge and their named in-cluster callers, then Log + Deny.

infra-ckjqo (2026-12-04): these apps keep their login only at the edge (oauth2-proxy
auth-url, nginx basic auth or the eg-edge ext_authz), so an unauthenticated GET at the
Service returned the full UI and any pod in the cluster was their admin. learn.<app>
(fleet !4394, !4419) logged every non-edge caller from 2026-12-23 (openwebui 12-24); the
7-day window (journald suppression 0 on every node) named the callers each enforce.<app>
admits below. A caller the window never saw but the config names (openwebui and litellm
query searxng) is admitted by intent. Everything else is refused, and the Log rule just
before the Deny leaves a netpol_flows row for it.

What breaks the promise if it regresses:
  * a selector that differs from the Service's selector fences nothing;
  * an Allow without a port or without a source re-opens the app to every pod;
  * the learn file left beside the enforce file: same order, its trailing Allow wins ties;
  * an app enforced without its daily sso-fence-probe row (tests/test_sso_fence_probe.py).
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

EDGE = [
    {"namespaceSelector": 'kubernetes.io/metadata.name == "kube-system"',
     "selector": 'app.kubernetes.io/name in {"rke2-ingress-nginx", "edge-pp-nginx", "rke2-traefik"}'},
    {"namespaceSelector": 'kubernetes.io/metadata.name == "eg-edge"',
     "selector": 'gateway.envoyproxy.io/owning-gateway-name == "edge"'},
]


def ns(name: str) -> str:
    return f'kubernetes.io/metadata.name == "{name}"'


WINDMILL = (ns("windmill"), 'app == "windmill-workers"')
JUMP_SEAT = (ns("jump"), 'app == "jump-bastion"')
VMAGENT = (ns("monitoring"), 'app.kubernetes.io/name == "vmagent" && app.kubernetes.io/instance == "mdapi"')

# app -> (file, namespace, selector, edge ports, [(namespaceSelector, selector, ports)])
APPS = {
    "appdaemon": ("appdaemon/appdaemon-netpol-enforce.yml", "appdaemon", 'app == "appdaemon"', [5050], []),
    "beads-app": ("backlog/beads-app-netpol-enforce.yml", "backlog", 'app == "beads-app"', [3000],
                  [(*WINDMILL, [8090])]),
    "esphome": ("esphome/esphome-netpol-enforce.yml", "esphome", 'app == "esphome"', [6052], []),
    "frigate": ("frigate/frigate-netpol-enforce.yml", "frigate", 'app == "frigate"', [5000],
                [(ns("home-assistant"), 'app == "home-assistant"', [5000, 1984, 8554]),
                 (*WINDMILL, [5000, 1984, 8554]),
                 (*VMAGENT, [5000])]),
    "guacamole": ("jump/netpol/guacamole-netpol-enforce.yml", "jump", 'app == "guacamole"', [8080], []),
    "pushgateway": ("monitoring-vm/pushgateway-netpol-enforce.yml", "monitoring",
                    'app.kubernetes.io/name == "prometheus-pushgateway"'
                    ' && app.kubernetes.io/instance == "pushgateway"', [9091],
                    [(ns("monitoring"), 'app.kubernetes.io/name == "vmauth"'
                      ' && app.kubernetes.io/instance == "pushgateway"', [9091]),
                     (*VMAGENT, [9091]),
                     (*WINDMILL, [9091]),
                     (*JUMP_SEAT, [9091])]),
    "vmalert-mdapi": ("monitoring-vm/vmalert-mdapi-netpol-enforce.yml", "monitoring",
                      'app.kubernetes.io/name == "vmalert" && app.kubernetes.io/instance == "mdapi"', [8080],
                      [(*VMAGENT, [8080, 8435]),
                       (ns("ntfy"), 'app == "ntfy-relay"', [8080]),
                       (*WINDMILL, [8080]),
                       (*JUMP_SEAT, [8080])]),
    "openwebui": ("openwebui/openwebui-netpol-enforce.yml", "openwebui", 'app == "openwebui"', [8080], []),
    "searxng": ("openwebui/searxng-netpol-enforce.yml", "openwebui", 'app == "searxng"', [8080],
                [(ns("openwebui"), 'app == "openwebui"', [8080]),
                 (ns("litellm"), 'app == "litellm"', [8080])]),
    "portal": ("portal/portal-netpol-enforce.yml", "portal", 'app == "portal"', [80], []),
    "autobrr": ("tv/autobrr-netpol-enforce.yml", "tv", 'app == "autobrr"', [7474], []),
}

# the Service the edge routes to, as FENCED keys it
SERVICE = {
    "appdaemon": ("appdaemon", "appdaemon"), "beads-app": ("backlog", "backlog-ui"),
    "esphome": ("esphome", "esphome"), "frigate": ("frigate", "frigate"), "guacamole": ("jump", "guacamole"),
    "vmalert-mdapi": ("monitoring", "vmalert-mdapi"), "openwebui": ("openwebui", "openwebui"),
    "searxng": ("openwebui", "searxng"), "portal": ("portal", "portal"), "autobrr": ("tv", "autobrr"),
}


def policy(rel: str) -> dict:
    return yaml.safe_load((repo_root() / rel).read_text())


def allow(source: dict, ports: list[int]) -> dict:
    return {"action": "Allow", "protocol": "TCP", "source": source, "destination": {"ports": ports}}


def expected_rules(edge_ports, callers) -> list[dict]:
    rules = [allow(src, edge_ports) for src in EDGE]
    rules += [allow({"namespaceSelector": n, "selector": s}, p) for n, s, p in callers]
    return rules + [{"action": "Log"}, {"action": "Deny"}]


class SsoAppEnforcePolicies(unittest.TestCase):
    def test_each_policy_selects_its_app_in_its_namespace(self):
        for app, (rel, namespace, selector, _, _) in APPS.items():
            with self.subTest(app=app):
                doc = policy(rel)
                self.assertEqual((doc["apiVersion"], doc["kind"]), ("crd.projectcalico.org/v1", "NetworkPolicy"))
                self.assertEqual(doc["metadata"], {"name": f"enforce.{app}", "namespace": namespace})
                self.assertEqual(doc["spec"]["selector"], selector)

    def test_ingress_only_at_order_500(self):
        for app, (rel, *_rest) in APPS.items():
            with self.subTest(app=app):
                spec = policy(rel)["spec"]
                self.assertEqual(spec["types"], ["Ingress"])
                self.assertNotIn("egress", spec)
                self.assertEqual(spec["order"], 500)

    def test_edge_then_named_callers_on_named_ports_then_log_and_deny(self):
        for app, (rel, _, _, edge_ports, callers) in APPS.items():
            with self.subTest(app=app):
                self.assertEqual(policy(rel)["spec"]["ingress"], expected_rules(edge_ports, callers))

    def test_the_learn_policy_is_gone(self):
        for app, (rel, *_rest) in APPS.items():
            with self.subTest(app=app):
                learn = repo_root() / rel.replace("-netpol-enforce.yml", "-netpol-learn.yml")
                self.assertFalse(learn.exists(), learn)

    def test_the_edge_auth_guard_points_at_the_fence(self):
        from tests.test_every_edge_auth_backend_is_fenced import CHART_RENDERED, FENCED
        for app, key in SERVICE.items():
            with self.subTest(app=app):
                self.assertEqual(FENCED[key], f"enforce.{app}")
        self.assertEqual(CHART_RENDERED[("monitoring", "pushgateway")], "enforce.pushgateway")


if __name__ == "__main__":
    unittest.main()
