"""The cluster's core scrapes are native VMServiceScrapes, not converter copies.

infra-r9mzd.129 (2026-12-07): the VM operator converts Prometheus ServiceMonitors with
convertWithOwnerReferences: false, so a copy outlives its source. That is how deleted
probes and rules kept firing (the Formbricks probes, 5 days), and it is why owner
references could not simply be switched on: kubelet, apiserver, kube-state-metrics,
node-exporter, coredns and the operator were scraped ONLY through copies of
rancher-monitoring's ServiceMonitors, so removing one of those would have removed core
scraping with it. Now the scrapes live in git (rancher-monitoring-config/core-scrapes.yml)
and the chart's ServiceMonitors for them are off, so nothing core depends on conversion.
"""

import unittest

import yaml

from tests.fleetlib import repo_root

BUNDLE = repo_root() / "rancher-monitoring-config"
CORE = {  # native scrape -> the jobLabel that keeps today's `job` label values
    "core-apiserver": "component",
    "core-coredns": "jobLabel",
    "core-kube-state-metrics": "app.kubernetes.io/name",
    "core-kubelet": "k8s-app",
    "core-operator": None,
    "core-prometheus-node-exporter": "jobLabel",
}
## dotted path in the chart values -> must be False
MONITORS_OFF = [
    "kubeApiServer.serviceMonitor.enabled",
    "kubelet.serviceMonitor.enabled",
    "coreDns.serviceMonitor.enabled",
    "kube-state-metrics.prometheus.monitor.enabled",
    "prometheus-node-exporter.prometheus.monitor.enabled",
    "prometheusOperator.serviceMonitor.selfMonitor",
    "windowsExporter.prometheus.monitor.enabled",
]


def chart_values() -> dict:
    hcc = yaml.safe_load((BUNDLE / "rancher-monitoring-helmchartconfig.yml").read_text())
    return yaml.safe_load(hcc["spec"]["valuesContent"])


def lookup(values: dict, dotted: str):
    cur = values
    for key in dotted.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return "<absent>"
        cur = cur[key]
    return cur


class CoreScrapesAreNative(unittest.TestCase):
    def test_every_core_scrape_is_a_native_object_with_its_job_label(self):
        docs = [d for d in yaml.safe_load_all((BUNDLE / "core-scrapes.yml").read_text()) if d]
        found = {d["metadata"]["name"]: d for d in docs if d["kind"] == "VMServiceScrape"}
        self.assertEqual(set(found), set(CORE))
        for name, job_label in CORE.items():
            with self.subTest(name=name):
                self.assertEqual(found[name]["metadata"]["namespace"], "cattle-monitoring-system")
                self.assertEqual(found[name]["spec"].get("jobLabel"), job_label)
                self.assertTrue(found[name]["spec"]["endpoints"])

    def test_the_chart_no_longer_ships_those_service_monitors(self):
        values = chart_values()
        for path in MONITORS_OFF:
            with self.subTest(path=path):
                self.assertIs(lookup(values, path), False)

    def test_the_exporters_themselves_stay_on(self):
        values = chart_values()
        for path in ("prometheus.enabled",):
            self.assertIs(lookup(values, path), False)   # unchanged: embedded server retired
        for path in ("nodeExporter.enabled", "kubeStateMetrics.enabled", "kubelet.enabled",
                     "kubeApiServer.enabled", "coreDns.enabled"):
            with self.subTest(path=path):
                self.assertNotEqual(lookup(values, path), False)


if __name__ == "__main__":
    unittest.main()
