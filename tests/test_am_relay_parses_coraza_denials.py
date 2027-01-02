"""ModSecBlockLikelyFalsePositive must see blocks on the Envoy Gateway edge too.

The relay's detector parses the nginx ModSecurity error-log line
("ModSecurity: Access denied ..."). The Envoy Gateway edge runs Coraza as a
wasm filter, which logs through Envoy's wasm logger in its own dialect
("Coraza: Access denied (phase 2). ..."), with no `request: "METHOD ..."` part.
Without this, a false positive on the new edge would never reach Alertmanager
(bead infra-qwet.7: observability parity before any real host moves).

The Coraza line below is the shape measured on eg-poc 2026-11-30 (Envoy
v1.40.2, coraza-wasm 4.31.0-mdapi.35), with the request data replaced.
"""
from __future__ import annotations

import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import MODSEC_LINE, relay_module

CORAZA_LINE = (
    "[2026-11-30 11:10:55.178][27][critical][wasm] [source/extensions/common/wasm/context.cc:1160] "
    "wasm log coraza coraza envoyextensionpolicy/eg-poc/waf/wasm/0: [client \"10.52.0.13\"] "
    "Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 20) "
    "[file \"@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf\"] [line \"12727\"] [id \"949110\"] "
    "[rev \"\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 20)\"] [severity \"emergency\"] "
    "[ver \"OWASP_CRS/4.31.0\"] [hostname \"waf.eg.mdapi.ch\"] [uri \"/x\"] "
    "[unique_id \"wENWTRMINbplsbUsIGW\"]"
)
CORAZA_WARNING = CORAZA_LINE.replace("Coraza: Access denied (phase 2).", "Coraza: Warning.")


class CorazaDenials(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = relay_module()

    def test_a_coraza_denial_is_parsed(self):
        f = self.relay.extract_modsec_fields(CORAZA_LINE)
        self.assertIsNotNone(f, "a Coraza 'Access denied' line must be recognised")
        self.assertEqual(f["client_ip"], "10.52.0.13")
        self.assertEqual(f["host"], "waf.eg.mdapi.ch")
        self.assertEqual(f["uri"], "/x")
        self.assertEqual(f["rule_id"], "949110")
        self.assertEqual(f["score"], "20")

    def test_a_coraza_warning_is_not_a_block(self):
        self.assertIsNone(self.relay.extract_modsec_fields(CORAZA_WARNING))

    def test_the_nginx_line_still_parses(self):
        f = self.relay.extract_modsec_fields(MODSEC_LINE)
        self.assertEqual((f["host"], f["rule_id"], f["method"]), ("mail.mdapi.ch", "942100", "GET"))

    def test_the_edge_canary_never_alerts(self):
        """EdgeWafNotEnforcing's probe blocks every 5 min on purpose; its line
        carries the canary marker in [uri] and must not become an FP alert."""
        line = CORAZA_LINE.replace('[uri "/x"]', '[uri "/?mdapi_waf_canary=$(cat/etc/passwd)"]')
        self.assertIsNone(self.relay.detect_modsec({"log": line}))

    def test_the_edge_is_named_in_the_alert(self):
        alert = self.relay.build_modsec_alert(self.relay.extract_modsec_fields(CORAZA_LINE))
        self.assertEqual(alert["labels"]["edge"], "envoy-gateway")
        nginx = self.relay.build_modsec_alert(self.relay.extract_modsec_fields(MODSEC_LINE))
        self.assertEqual(nginx["labels"]["edge"], "ingress-nginx")


if __name__ == "__main__":
    unittest.main()
