"""Second OpenObserve ingestion trim, 2026-12-18 (bead infra-eoec1).

Follows the 04:17Z quo stall (infra-waegu): openobserve-0 on quo does a ~20-min
compaction burst whose size tracks the ingest volume. Three cuts, each measured
on 2026-12-18 00:00-06:50Z:

  * otel-collector filter/drop-polling: ingress-nginx span spans for polling
    and probe paths (GitLab runner /api/v4/jobs/request 24.8k of 112k ingress
    spans, plus the health/readiness paths and the honeypot's /xmlrpc.php).
  * o2-dbm-collector: top_n_query 200 -> 50 (the 2026-12-17 trim cut density;
    _o2_dbm_server is still 1.7 GB/day).
  * vmagent -> OpenObserve mirror: drop the four container_* / restarts series
    that no O2 alert reads (1.5-2 GB/day); the RFC evidence feed
    (kube_pod_container_resource_requests|limits + VPA lowerbound) and every
    alert-bearing family stay.
"""

from __future__ import annotations

import re
import unittest

import yaml

from tests.fleetlib import repo_root

ROOT = repo_root()
COLLECTOR = ROOT / "openobserve" / "o2-otel-collector.yml"
DBM = ROOT / "openobserve" / "o2-dbm-collector.yml"
VMAGENT = ROOT / "monitoring-vm" / "vmagent.yml"

DROPPED_VMAGENT_METRICS = (
    "container_cpu_usage_seconds_total",
    "container_memory_working_set_bytes",
    "container_cpu_cfs_throttled_periods_total",
    "kube_pod_container_status_restarts_total",
)


def _collector_config() -> dict:
    docs = [d for d in yaml.safe_load_all(COLLECTOR.read_text()) if d]
    cm = next(d for d in docs if d["kind"] == "ConfigMap")
    return yaml.safe_load(cm["data"]["config.yaml"])


def _o2_relabel_chain() -> list[dict]:
    spec = yaml.safe_load(VMAGENT.read_text())
    blocks = [rw for rw in spec["spec"]["remoteWrite"] if "openobserve" in rw["url"]]
    return blocks[0]["inlineUrlRelabelConfig"]


class CollectorDropsPollingSpans(unittest.TestCase):
    def test_polling_filter_exists_for_ingress_nginx(self):
        proc = _collector_config()["processors"]["filter/drop-polling"]
        rules = proc["traces"]["span"]
        self.assertEqual(len(rules), 1)
        self.assertIn('service.name"] == "ingress-nginx"', rules[0])
        for path in ("/api/v4/jobs/request", "xmlrpc", "status", "/-/readiness", "/v1/health", "/api/ping"):
            with self.subTest(path=path):
                self.assertIn(path, rules[0])

    def test_polling_filter_runs_before_batch(self):
        processors = _collector_config()["service"]["pipelines"]["traces"]["processors"]
        self.assertIn("filter/drop-polling", processors)
        self.assertLess(processors.index("filter/drop-polling"), processors.index("batch"))


class DbmTopQueriesAreTrimmed(unittest.TestCase):
    def test_every_receiver_uses_top_n_query_50(self):
        values = re.findall(r"^\s+top_n_query:\s*(\d+)\s*$", DBM.read_text(), re.M)
        self.assertEqual(len(values), 13)
        self.assertEqual(set(values), {"50"})


class VmagentO2MirrorDropsUnusedContainerSeries(unittest.TestCase):
    def _keep_regex(self) -> str:
        keep = next(r for r in _o2_relabel_chain() if r.get("action") == "keep")
        return keep["regex"]

    def test_unused_container_metrics_are_out(self):
        regex = self._keep_regex()
        for name in DROPPED_VMAGENT_METRICS:
            with self.subTest(name=name):
                self.assertIsNone(re.search(rf"\b{re.escape(name)}\b", regex))

    def test_alert_bearing_and_rca_metrics_stay(self):
        regex = self._keep_regex()
        for name in (
            "kube_pod_container_resource_requests",
            "kube_pod_container_resource_limits",
            "kube_verticalpodautoscaler_status_recommendation_containerrecommendations_lowerbound",
            "etcd_server_id",
            "ceph_pg_down",
            "kube_pod_status_reason",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(re.search(name, regex))


if __name__ == "__main__":
    unittest.main()
