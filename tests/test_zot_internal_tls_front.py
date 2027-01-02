"""A TLS front for zot, so the WAF image can be pulled without crossing the edge.

infra-qwet.8. Envoy Gateway fetches a wasm image over HTTPS only, and zot has
one plain-HTTP listener on :5000 that the ingress (and therefore every image
reference in the estate) depends on. Putting TLS on that listener would break
every pull, so the front is additive: a pinned ClusterIP Service, an nginx
terminating TLS, and an in-cluster name that resolves to it.

The controller must resolve zot.internal.mdapi.ch to the Service, not to the
public wildcard, hence the split-horizon record. The record and the pinned
address have to agree or the name silently falls back to the edge it replaces.
"""
import unittest

import yaml

from tests import fleetlib

FRONT = "zot/zot-internal-tls.yml"
UNBOUND = "split-horizon/unbound-cm.yml"
NAME = "zot.internal.mdapi.ch"
IP = "10.53.250.10"


def docs():
    return fleetlib.load_docs(FRONT)


def one(kind, name=None):
    for doc in docs():
        if doc.get("kind") == kind and (name is None or doc["metadata"]["name"] == name):
            return doc
    raise AssertionError(f"{kind}/{name} not found in {FRONT}")


def unbound_text() -> str:
    for doc in fleetlib.load_docs(UNBOUND):
        for value in (doc.get("data") or {}).values():
            if "local-data" in value:
                return value
    raise AssertionError(f"no local-data block in {UNBOUND}")


class Front(unittest.TestCase):
    def test_the_certificate_covers_the_internal_name(self):
        cert = one("Certificate", "zot-internal")["spec"]
        self.assertEqual(cert["dnsNames"], [NAME])
        self.assertEqual(cert["issuerRef"]["name"], "letsencrypt-prod")

    def test_the_service_pins_the_address_the_nameserver_answers(self):
        svc = one("Service", "zot-internal")["spec"]
        self.assertEqual(svc["clusterIP"], IP)
        self.assertEqual(svc["ports"][0]["port"], 443)
        self.assertIn(f'"{NAME}. 300 IN A {IP}"', unbound_text())

    def test_nginx_terminates_tls_and_forwards_to_the_plain_registry(self):
        deployment = one("Deployment", "zot-internal")["spec"]["template"]["spec"]
        config = one("ConfigMap", "zot-internal")["data"]["nginx.conf"]
        self.assertIn("listen 8443 ssl", config)
        self.assertIn("proxy_pass http://zot.zot.svc.cluster.local:5000", config)
        mounts = {m["mountPath"] for c in deployment["containers"] for m in c["volumeMounts"]}
        self.assertIn("/etc/nginx/tls", mounts)

    def test_the_front_survives_losing_one_pod(self):
        self.assertGreaterEqual(one("Deployment", "zot-internal")["spec"]["replicas"], 2)
        self.assertEqual(one("PodDisruptionBudget", "zot-internal")["spec"]["minAvailable"], 1)


if __name__ == "__main__":
    unittest.main()
