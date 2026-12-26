"""Every CNPG cluster is scraped by an explicit scrape, not the operator's PodMonitor (infra-4zhz).

spec.monitoring.enablePodMonitor is deprecated ("will be removed in an upcoming release",
CNPG 1.31.0 CRD, no version named). It was the one switch that made a cluster publish
cnpg_collector_* at all: when it was false on three clusters, paperless-pg went months
without a base backup and no CNPG backup rule could see it (infra-g80u). When the operator
drops the field, every cluster would go dark for CnpgBackupStale and friends at once.

One cluster-wide VMPodScrape replaces the 18 operator PodMonitors. It selects the
operator-set label cnpg.io/podRole=instance, so a new cluster is covered without anyone
remembering a flag. It rewrites job to <namespace>/<cluster>, the value the operator's
PodMonitor produced: the label set stays byte-identical, so the series are the same series
and rules such as `count by (namespace, cluster) (cnpg_collector_up == 1)` do not double
while both scrapes overlap.
"""
from __future__ import annotations

import unittest

from tests.fleetlib import load_docs, tracked_yaml

SCRAPE_FILE = "monitoring-vm/cnpg-podscrape.yml"


def _scrape() -> dict:
    return [d for d in load_docs(SCRAPE_FILE) if d.get("kind") == "VMPodScrape"][0]


def _cnpg_clusters() -> list[tuple[str, dict]]:
    return [(f, d) for f in tracked_yaml() for d in load_docs(f)
            if d.get("kind") == "Cluster" and str(d.get("apiVersion", "")).startswith("postgresql.cnpg.io/")]


class CnpgMetricsAreScrapedExplicitly(unittest.TestCase):
    def test_the_scrape_covers_every_namespace(self):
        self.assertEqual(_scrape()["spec"]["namespaceSelector"], {"any": True})

    def test_it_selects_instance_pods_by_the_operator_label(self):
        self.assertEqual(_scrape()["spec"]["selector"], {"matchLabels": {"cnpg.io/podRole": "instance"}})

    def test_it_scrapes_the_named_metrics_port(self):
        endpoints = _scrape()["spec"]["podMetricsEndpoints"]
        self.assertEqual([e["port"] for e in endpoints], ["metrics"])

    def test_job_keeps_the_operator_podmonitor_value(self):
        relabel = _scrape()["spec"]["podMetricsEndpoints"][0]["relabelConfigs"]
        self.assertIn({
            "sourceLabels": ["__meta_kubernetes_namespace", "__meta_kubernetes_pod_label_cnpg_io_cluster"],
            "separator": "/",
            "targetLabel": "job",
        }, relabel)


    def test_there_are_cnpg_clusters_to_check(self):
        self.assertGreaterEqual(len(_cnpg_clusters()), 18)

    def test_no_cluster_relies_on_the_deprecated_podmonitor(self):
        for path, cluster in _cnpg_clusters():
            with self.subTest(cluster=f"{path}:{cluster['metadata']['name']}"):
                monitoring = cluster.get("spec", {}).get("monitoring", {}) or {}
                self.assertNotEqual(monitoring.get("enablePodMonitor"), True)
                self.assertNotIn("podMonitorRelabelings", monitoring)
                self.assertNotIn("podMonitorMetricRelabelings", monitoring)


if __name__ == "__main__":
    unittest.main()
