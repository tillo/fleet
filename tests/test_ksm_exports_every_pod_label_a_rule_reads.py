"""Every pod label a rule reads through kube_pod_labels is allowlisted in kube-state-metrics.

KSM drops every pod label not named in metricLabelsAllowlist, so a rule that matches
`label_<key>` on a key nobody allowlisted evaluates to nothing and never fires: it looks
like a healthy estate. StatefulSetPodRollPending (infra-wvd5t) reads the pod's
controller-revision-hash; ContainerCpuThrottling reads cpu-throttle-exempt. The
HelmChartConfig list REPLACES the chart's, so it is the one place to check.
"""

import re
import unittest

import yaml

from tests.fleetlib import repo_root

HCC = repo_root() / "rancher-monitoring-config" / "rancher-monitoring-helmchartconfig.yml"


def sanitize(key):
    """KSM's label name for a Kubernetes label key: label_ + every non-alnum as _."""
    return "label_" + re.sub(r"[^a-zA-Z0-9_]", "_", key)


def allowlisted_pod_labels(values):
    for entry in values["kube-state-metrics"]["metricLabelsAllowlist"]:
        kind, _, keys = entry.partition("=")
        if kind == "pods":
            return {sanitize(k.strip()) for k in keys.strip("[]").split(",")}
    return set()


def pod_labels_read_by_rules():
    found = set()
    for path in (repo_root() / "monitoring-rules").rglob("*.yml"):
        for m in re.finditer(r"kube_pod_labels\s*\{([^}]*)\}", path.read_text()):
            found |= set(re.findall(r"(label_[a-zA-Z0-9_]+)\s*[!=]~?", m.group(1)))
    return found


def helm_values():
    for doc in yaml.safe_load_all(HCC.read_text()):
        if doc and doc.get("kind") == "HelmChartConfig":
            return yaml.safe_load(doc["spec"]["valuesContent"])
    raise AssertionError("no HelmChartConfig in %s" % HCC)


class KsmExportsEveryPodLabelARuleReads(unittest.TestCase):
    def test_every_label_a_rule_reads_is_allowlisted(self):
        read = pod_labels_read_by_rules()
        self.assertIn("label_controller_revision_hash", read)
        self.assertEqual(read - allowlisted_pod_labels(helm_values()), set())

    def test_sanitize_matches_ksm(self):
        self.assertEqual(sanitize("monitoring.mdapi.ch/cpu-throttle-exempt"),
                         "label_monitoring_mdapi_ch_cpu_throttle_exempt")
        self.assertEqual(sanitize("controller-revision-hash"), "label_controller_revision_hash")

    def test_only_the_pods_entry_counts(self):
        values = {"kube-state-metrics": {"metricLabelsAllowlist": ["nodes=[*]", "pods=[a-b, c.d/e]"]}}
        self.assertEqual(allowlisted_pod_labels(values), {"label_a_b", "label_c_d_e"})
        self.assertEqual(allowlisted_pod_labels({"kube-state-metrics": {"metricLabelsAllowlist": ["nodes=[*]"]}}), set())


if __name__ == "__main__":
    unittest.main()
