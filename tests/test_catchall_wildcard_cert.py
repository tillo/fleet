"""The *.mdapi.ch catch-all carries a publicly trusted wildcard certificate.

User decision 2026-12-25 (infra-qwet.9, re-confirmed after the earlier "no wildcard key"
rationale was quoted): unknown *.mdapi.ch names get a valid certificate and a clean 404,
on nginx now and on the Envoy edge when the catch-all moves there. A wildcard needs
DNS-01, so its name must lie in a zone the ClusterIssuer solves by DNS-01, and the
Ingress must name the Certificate's own Secret.
"""
import unittest

from tests import fleetlib

DIR = "rke2-ingress-nginx-config/catchall-404"


def _one(kind, name=None):
    docs = [d for f in fleetlib.files_under(DIR) for d in fleetlib.load_docs(f)
            if d.get("kind") == kind and (name is None or d["metadata"]["name"] == name)]
    (doc,) = docs
    return doc


def _dns01_zones():
    issuer = next(d for f in fleetlib.tracked_yaml() for d in fleetlib.load_docs(f)
                  if d.get("kind") == "ClusterIssuer" and d["metadata"]["name"] == "letsencrypt-prod")
    return {z for s in issuer["spec"]["acme"]["solvers"] if "dns01" in s
            for z in (s.get("selector") or {}).get("dnsZones", [])}


class CatchallWildcard(unittest.TestCase):
    def setUp(self):
        self.cert = _one("Certificate")
        self.ing = _one("Ingress", "catchall-404")

    def test_wildcard_for_the_zone(self):
        self.assertEqual(self.cert["spec"]["dnsNames"], ["*.mdapi.ch"])
        self.assertEqual(self.cert["spec"]["issuerRef"]["name"], "letsencrypt-prod")

    def test_the_name_is_solved_by_dns01(self):
        self.assertIn("mdapi.ch", _dns01_zones())

    def test_the_ingress_serves_that_secret(self):
        (tls,) = self.ing["spec"]["tls"]
        self.assertEqual(tls["secretName"], self.cert["spec"]["secretName"])
        self.assertEqual(tls["hosts"], ["*.mdapi.ch"])


if __name__ == "__main__":
    unittest.main()
