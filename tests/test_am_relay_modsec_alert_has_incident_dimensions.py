"""ModSecBlockLikelyFalsePositive must carry O2 incident dimensions (infra-ro7ec).

OpenObserve v1.2.0 correlates external alerts on the semantic dimensions
`service` and `k8s-namespace` (mapped from the alert labels `service` and
`namespace`). An alert with NEITHER opens an `AlertId` incident with EMPTY
dimensions. In `find_or_create_incident`, STEP 2 then tests every open incident
with `DimensionRelationship::check`, which answers `NewIsSuperset` when the
existing dimensions are empty: the next alert carrying ANY dimensions joins the
dimension-less incident and upgrades it to its own secondary key. The incident
keeps the ModSec title but from then on is fed by that unrelated alert forever
(e.g. FactIntegrityCrossCheckFailed, RbacOrphanedBindingGrowth, PsaLabelDrift),
so the ModSec row never goes quiet.

The ModSec alert was the estate's only external relay alert without a dimension:
PodIOError, PostfixDeliveryFailure, RedisBGSAVEFailure all carry `namespace`.
This test pins non-empty `service` + `namespace` on the ModSec alert for both
edges, with distinct per-edge identities.
"""
from __future__ import annotations

import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import MODSEC_LINE, relay_module
from tests.test_am_relay_parses_coraza_denials import CORAZA_LINE


class ModsecAlertIncidentDimensions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = relay_module()

    def _labels(self, line):
        return self.relay.build_modsec_alert(self.relay.extract_modsec_fields(line))["labels"]

    def test_coraza_alert_has_service_and_namespace(self):
        labels = self._labels(CORAZA_LINE)
        self.assertEqual(labels.get("namespace"), "edge")
        self.assertEqual(labels.get("service"), "envoy-gateway")

    def test_nginx_alert_has_service_and_namespace(self):
        labels = self._labels(MODSEC_LINE)
        self.assertEqual(labels.get("namespace"), "edge")
        self.assertEqual(labels.get("service"), "ingress-nginx")

    def test_the_two_edges_do_not_share_a_correlation_key(self):
        a = self._labels(CORAZA_LINE)
        b = self._labels(MODSEC_LINE)
        self.assertNotEqual((a["namespace"], a["service"]), (b["namespace"], b["service"]))


if __name__ == "__main__":
    unittest.main()
