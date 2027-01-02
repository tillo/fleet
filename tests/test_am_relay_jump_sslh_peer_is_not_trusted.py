"""A block whose client is the jump-bastion pod is not a trusted-source false positive.

The jump pod is also the WAN fallback relay: sslh hands WAN TLS
(31.3.128.52:443/2443 -> jump .62 -> sslh -> ingress-expose) to
rke2-ingress-nginx, so nginx logs the jump pod's 10.52.x address as the
client for Internet scanners. 2026-12-16 19:06:54Z: GET /admin/config.php,
HTTP/1.0 with no Host, User-Agent xfa1, blocked by 949110 from 10.52.2.178
(the jump pod) - a scanner, not an internal caller. TRUSTED_IP_RE matched
10.x, so the relay raised ModSecBlockLikelyFalsePositive (infra-ro7ec).

The relay resolves the jump pod's addresses from the headless Service
jump-bastion-peers in namespace jump and treats them as untrusted, the same
way 192.168.164.2 (external NAT64 egress) is treated.
"""
from __future__ import annotations

import unittest
import unittest.mock

from tests.fleetlib import load_docs
from tests.test_am_relay_ingest_requires_the_fluentd_login import MODSEC_LINE, RELAY, doc, relay_module
from tests.test_am_relay_parses_coraza_denials import CORAZA_LINE

SCANNER_LINE = (
    '2026/12/16 19:06:54 [error] 193#193: *610324 [client 10.52.2.178] '
    'ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge\' '
    'with parameter `10\' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE\' '
    '(Value: `10\' ) [file "/etc/nginx/owasp-modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] '
    '[line "222"] [id "949110"] [rev ""] [msg "Inbound Anomaly Score Exceeded (Total Score: 10)"] '
    '[data ""] [severity "0"] [ver "OWASP_CRS/4.22.0"] [maturity "0"] [accuracy "0"] '
    '[tag "anomaly-evaluation"] [tag "OWASP_CRS"] [hostname "_"] [uri "/admin/config.php"] '
    '[unique_id "179744801423.558942"] [ref ""], client: 10.52.2.178, server: _, '
    'request: "GET /admin/config.php HTTP/1.0", host: "_"'
)

JUMP_PEERS_SVC = "jump-bastion-peers"


class JumpSslhPeerIsNotTrusted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = relay_module()

    def setUp(self):
        self._orig = self.relay.jump_peer_ips
        self.relay.jump_peer_ips = lambda: {"10.52.2.178"}

    def tearDown(self):
        self.relay.jump_peer_ips = self._orig

    def test_scanner_relayed_by_the_jump_pod_does_not_alert(self):
        self.assertIsNone(self.relay.detect_modsec({"log": SCANNER_LINE}))

    def test_a_coraza_denial_from_the_jump_pod_does_not_alert(self):
        line = CORAZA_LINE.replace('[client "10.52.0.13"]', '[client "10.52.2.178"]')
        self.assertIsNone(self.relay.detect_modsec({"log": line}))

    def test_a_trusted_cluster_client_still_alerts(self):
        alert = self.relay.detect_modsec({"log": MODSEC_LINE})
        self.assertIsNotNone(alert)
        self.assertEqual(alert["labels"]["client_ip"], "10.52.0.5")

    def test_resolver_reads_the_headless_service_addresses(self):
        calls = []

        def fake_getaddrinfo(host, *args, **kwargs):
            calls.append(host)
            return [(2, 1, 6, "", ("10.52.2.178", 0)), (2, 1, 6, "", ("10.52.2.179", 0))]

        self.relay.jump_peer_ips = self._orig
        self.relay._JUMP_PEERS.update(at=0.0, ips=set())
        try:
            # patch.object restores the stdlib socket.getaddrinfo other tests rely on
            with unittest.mock.patch.object(self.relay.socket, "getaddrinfo", fake_getaddrinfo):
                ips = self.relay.jump_peer_ips()
        finally:
            self.relay._JUMP_PEERS.update(at=0.0, ips=set())
        self.assertEqual(ips, {"10.52.2.178", "10.52.2.179"})
        self.assertEqual(calls[0], self.relay.JUMP_PEER_HOST)

    def test_the_headless_service_exists_in_the_jump_bundle(self):
        svcs = [d for d in load_docs("jump/bastion.yml")
                if d and d.get("kind") == "Service"
                and d.get("metadata", {}).get("name") == JUMP_PEERS_SVC]
        self.assertEqual(len(svcs), 1, "jump/bastion.yml must declare the headless Service")
        spec = svcs[0]["spec"]
        self.assertEqual(spec.get("clusterIP"), "None")
        self.assertEqual(spec.get("selector"), {"app": "jump-bastion"})
        self.assertEqual(svcs[0]["metadata"].get("namespace"), "jump")
        self.assertEqual(
            self.relay.JUMP_PEER_HOST,
            f"{JUMP_PEERS_SVC}.jump.svc.cluster.local",
        )


if __name__ == "__main__":
    unittest.main()
