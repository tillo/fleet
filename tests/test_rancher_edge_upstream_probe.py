"""The rancher.mdapi.ch edge upstream is probed exactly as the edge dials it.

The Envoy edge verifies the mgmt cluster's certificate for rancher.mdapi.ch
(transit/edge-rancher.yml, BackendTLSPolicy), where nginx never checked it. If that
certificate lapses, the public path answers 503. The blackbox probe
rancher-edge-upstream must therefore dial the same address, with the same SNI, and
verify strictly, or it can stay green while the edge fails (infra-qwet.9, 2026-12-25).
"""
import unittest
from urllib.parse import urlparse

from tests import fleetlib

MODULE = "http_rancher_edge_upstream"


def _doc(rel: str, kind: str, name: str) -> dict:
    return next(d for d in fleetlib.load_docs(rel)
                if d.get("kind") == kind and d["metadata"]["name"] == name)


def _module() -> dict:
    values = fleetlib.load_docs("monitoring-blackbox/values.yml")[0]
    return values["config"]["modules"][MODULE]


class RancherEdgeUpstreamProbe(unittest.TestCase):
    def setUp(self):
        self.probe = _doc("monitoring-rules/10-blackbox-probes.yml", "Probe", "rancher-edge-upstream")
        self.tls = _doc("transit/edge-rancher.yml", "BackendTLSPolicy", "rancher")["spec"]["validation"]
        ep = _doc("transit/rancher-ep.yml", "Endpoints", "rancher")
        self.addresses = {(a["ip"], p["port"]) for s in ep["subsets"]
                          for a in s["addresses"] for p in s["ports"]}

    def test_dials_the_address_the_edge_dials(self):
        self.assertEqual(self.probe["spec"]["module"], MODULE)
        (target,) = self.probe["spec"]["targets"]["staticConfig"]["static"]
        url = urlparse(target)
        self.assertIn((url.hostname, url.port or 443), self.addresses)

    def test_verifies_the_name_the_edge_verifies(self):
        tls = _module()["http"]["tls_config"]
        self.assertEqual(tls["server_name"], self.tls["hostname"])
        self.assertFalse(tls.get("insecure_skip_verify", False))
        self.assertEqual(_module()["http"]["headers"]["Host"], self.tls["hostname"])

    def test_feeds_the_tls_expiry_alert(self):
        labels = self.probe["spec"]["targets"]["staticConfig"]["labels"]
        # SyntheticProbeTLSExpiringSoon selects component!="" and team="mdapi".
        self.assertTrue(labels.get("component"))
        self.assertEqual(labels.get("team"), "mdapi")


if __name__ == "__main__":
    unittest.main()
