"""The jump DoH resolver: DoH for clients that browse through jump, backed by cluster CoreDNS.

User decision 2026-12-26: a DoH endpoint for jump-proxied clients only (Firefox on
vm-fivephon-mda, through the jump-rev SOCKS forward), so they see what jump sees —
cluster.local and the split-horizon answers — without touching the LAN resolvers
(Unbound/Technitium). Name: doh.jump.mdapi.ch, DNS-01 certificate.

Pinned here:
  - it forwards to cluster CoreDNS (the kube-dns Service), not to the LAN resolvers;
  - it serves DoH with the cert-manager certificate for doh.jump.mdapi.ch;
  - nothing exposes it outside the cluster (ClusterIP only, no Ingress/route);
  - its ingress fence admits only the jump-bastion pod, and ends in Log + Deny.
"""
from __future__ import annotations
import unittest
from tests.fleetlib import load_docs

FILE = "jump/doh-resolver.yml"
NAME = "doh.jump.mdapi.ch"
KUBE_DNS = "10.53.0.10"


def docs_of(kind: str) -> list[dict]:
    return [d for d in load_docs(FILE) if d.get("kind") == kind]


def one(kind: str) -> dict:
    found = docs_of(kind)
    assert len(found) == 1, f"expected one {kind} in {FILE}, found {len(found)}"
    return found[0]


class JumpDohResolver(unittest.TestCase):
    def test_corefile_serves_doh_and_forwards_only_to_cluster_coredns(self):
        corefile = one("ConfigMap")["data"]["Corefile"]
        self.assertRegex(corefile, r"(?m)^https://\.:8443 \{")  # non-root pod; Service maps 443
        self.assertIn("tls /tls/tls.crt /tls/tls.key", corefile)
        forwards = [l.split() for l in corefile.splitlines() if l.strip().startswith("forward ")]
        self.assertEqual(forwards, [["forward", ".", KUBE_DNS]])

    def test_certificate_is_dns01_letsencrypt_for_the_nested_name(self):
        cert = one("Certificate")["spec"]
        self.assertEqual(cert["dnsNames"], [NAME])
        self.assertEqual(cert["issuerRef"]["name"], "letsencrypt-prod")
        deploy = one("Deployment")
        vols = {v["name"]: v for v in deploy["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(vols["tls"]["secret"]["secretName"], cert["secretName"])

    def test_reachable_inside_the_cluster_only(self):
        svc = one("Service")["spec"]
        self.assertEqual(svc.get("type", "ClusterIP"), "ClusterIP")
        self.assertEqual([p["port"] for p in svc["ports"]], [443])
        for kind in ("Ingress", "HTTPRoute", "TLSRoute", "IngressRoute"):
            self.assertEqual(docs_of(kind), [], f"{kind} would expose the resolver")

    def test_ingress_fence_admits_only_the_bastion(self):
        pol = one("NetworkPolicy")["spec"]
        self.assertEqual(pol["types"], ["Ingress"])
        rules = pol["ingress"]
        self.assertEqual(rules[-2:], [{"action": "Log"}, {"action": "Deny"}])
        allows = rules[:-2]
        self.assertEqual(len(allows), 1)
        self.assertEqual(allows[0]["source"], {"selector": "app == \"jump-bastion\""})
        # Calico sees the post-DNAT port, so the fence must name the container port.
        ports = one("Deployment")["spec"]["template"]["spec"]["containers"][0]["ports"]
        self.assertEqual(allows[0]["destination"]["ports"], [c["containerPort"] for c in ports])

    def test_image_is_digest_pinned(self):
        c = one("Deployment")["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], r"^docker\.io/coredns/coredns:[0-9.]+@sha256:[0-9a-f]{64}$")
        self.assertEqual(c["imagePullPolicy"], "IfNotPresent")


if __name__ == "__main__":
    unittest.main()
