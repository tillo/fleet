"""Phase 2a: the jump seat sends its public traffic through the egress proxy (infra-qo96q.3).

Phase 2 is two steps, and this is the first: the seat's tools that honour
HTTP(S)_PROXY go through the proxy, whose log then names the hosts a real workload
uses. Nothing is denied yet — the jump learn policy still records every flow, and the
deny lands only after the host list has been read. Ordering matters: a deny before the
list exists cuts the seat of last resort off from the internet.

The bypass list is the part that must be right: cluster DNS and services, the LAN, the
BMCs, and the estate's own split-horizon names must never depend on the proxy, because
the proxy runs in the cluster the seat exists to survive.
"""

from __future__ import annotations

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASTION = ROOT / "jump" / "bastion.yml"
PROXY = ROOT / "egress-proxy" / "envoy.yml"
DRAFT = ROOT / "egress-proxy" / "ALLOWLIST-DRAFT.md"


def docs(path: pathlib.Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def bastion_env() -> dict[str, str]:
    (deploy,) = [d for d in docs(BASTION) if d["kind"] == "Deployment"]
    env = deploy["spec"]["template"]["spec"]["containers"][0]["env"]
    return {e["name"]: e.get("value") for e in env}


class TheSeatUsesTheProxy(unittest.TestCase):
    def setUp(self):
        self.env = bastion_env()

    def test_https_and_http_go_through_it(self):
        for name in ("HTTPS_PROXY", "HTTP_PROXY"):
            self.assertEqual(self.env[name],
                             "http://egress-proxy.egress-proxy.svc.cluster.local:3128")

    def test_the_cluster_lan_and_estate_names_bypass_it(self):
        bypass = self.env["NO_PROXY"].split(",")
        for needed in (".svc", ".cluster.local", "localhost", "127.0.0.1",
                       "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                       ".home.tillo.ch", ".mdapi.ch"):
            self.assertIn(needed, bypass, needed)

    def test_no_proxy_covers_everything_the_proxy_cannot_serve(self):
        # the proxy is in-cluster: if a bypass ever pointed AT the proxy's own
        # namespace it would loop
        self.assertNotIn("egress-proxy", self.env["NO_PROXY"])


class TheProxyAdmitsTheSeat(unittest.TestCase):
    def test_jump_namespace_is_admitted_on_3128(self):
        (np,) = [d for d in docs(PROXY) if d["kind"] == "NetworkPolicy"]
        clients = []
        for rule in np["spec"]["ingress"]:
            for f in rule["from"]:
                if rule["ports"][0]["port"] == 3128:
                    clients.append(f.get("namespaceSelector", {}).get("matchLabels", {}).get(
                        "kubernetes.io/metadata.name") or f.get("podSelector", {}).get(
                        "matchLabels", {}).get("app.kubernetes.io/name"))
        self.assertIn("jump", clients)


class NothingIsDeniedYet(unittest.TestCase):
    def test_the_allowlist_is_still_observe(self):
        allow = yaml.safe_load((ROOT / "egress-proxy" / "allowlist.yml").read_text())
        self.assertEqual(allow["mode"], "observe")

    def test_the_draft_names_the_flip_and_its_gate(self):
        text = DRAFT.read_text()
        self.assertIn("mode", text)
        self.assertIn("enforce", text)


if __name__ == "__main__":
    unittest.main()
