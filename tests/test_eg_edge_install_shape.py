"""infra-qwet.8: the production Envoy Gateway install must survive a lost pod.

The bead records what "production-grade" means, measured on the v1.10 PoC:

* two or more data-plane replicas, a PDB and anti-affinity (one replica plus
  externalTrafficPolicy Local gave ~11 s of connection failures on pod loss);
* enough memory per Envoy (~500 Mi with the wasm CRS) that the WAF is not the
  thing that gets evicted;
* EnvoyPatchPolicy switched on in the controller;
* the chart never installs Gateway API CRDs (RKE2's rke2-traefik-crd owns them).

Each test reads the bundle Fleet will apply, not a local render.
"""
import re
import unittest

import yaml

from tests import fleetlib

CONTROLLER = "envoy-gateway/fleet.yaml"


def docs():
    """Every manifest in the bundle: it is a raw bundle, so one file is not the whole install."""
    found = []
    for path in sorted((fleetlib.repo_root() / "eg-edge").glob("*.y*ml")):
        found += fleetlib.load_docs(path.relative_to(fleetlib.repo_root()).as_posix())
    return found


def one(kind: str, name: str | None = None) -> dict:
    for doc in docs():
        if doc.get("kind") == kind and (name is None or doc["metadata"]["name"] == name):
            return doc
    raise AssertionError(f"{kind}/{name} not found in {BUNDLE}")


def memory(value: str) -> int:
    units = {"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30}
    m = re.fullmatch(r"(\d+)(Ki|Mi|Gi)", value)
    if not m:
        raise AssertionError(f"unparsable memory quantity {value!r}")
    return int(m.group(1)) * units[m.group(2)]


def proxy() -> dict:
    return one("EnvoyProxy", "edge-proxy")["spec"]


def controller_values() -> dict:
    return yaml.safe_load((fleetlib.repo_root() / CONTROLLER).read_text())["helm"]["values"]


class DataPlane(unittest.TestCase):
    def test_at_least_two_envoy_replicas(self):
        dep = proxy()["provider"]["kubernetes"]["envoyDeployment"]
        self.assertGreaterEqual(dep["replicas"], 2)

    def test_a_pdb_keeps_one_envoy_serving(self):
        pdb = one("PodDisruptionBudget", "edge-proxy")
        self.assertEqual(pdb["spec"]["minAvailable"], 1)
        self.assertEqual(pdb["spec"]["selector"]["matchLabels"],
                         {"gateway.envoyproxy.io/owning-gateway-name": "edge",
                          "gateway.envoyproxy.io/owning-gateway-namespace": "eg-edge"})

    def test_envoy_pods_avoid_the_same_node(self):
        pod = proxy()["provider"]["kubernetes"]["envoyDeployment"]["pod"]
        required = pod["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        self.assertTrue(required)
        terms = {t["topologyKey"] for t in required}
        self.assertIn("kubernetes.io/hostname", terms)

    def test_each_envoy_has_room_for_the_wasm_crs(self):
        res = proxy()["provider"]["kubernetes"]["envoyDeployment"]["container"]["resources"]
        self.assertGreaterEqual(memory(res["requests"]["memory"]), 500 * (1 << 20))
        self.assertGreaterEqual(memory(res["limits"]["memory"]), 1 << 30)

    def test_a_rolling_update_never_drops_to_zero(self):
        strategy = proxy()["provider"]["kubernetes"]["envoyDeployment"]["strategy"]
        self.assertEqual(strategy["rollingUpdate"]["maxUnavailable"], 0)


class Scraping(unittest.TestCase):
    """Nothing scraped the Envoy pods at all until this: VM held zero envoy_* series."""

    def test_envoy_pods_are_scraped_on_the_metrics_port(self):
        spec = one("VMPodScrape", "edge-proxy")["spec"]
        endpoint = spec["podMetricsEndpoints"][0]
        self.assertEqual(endpoint["port"], "metrics")
        self.assertEqual(endpoint["path"], "/stats/prometheus")
        self.assertEqual(spec["selector"]["matchLabels"],
                         {"gateway.envoyproxy.io/owning-gateway-name": "edge"})

    def test_the_scrape_keeps_a_bounded_series_set(self):
        endpoint = one("VMPodScrape", "edge-proxy")["spec"]["podMetricsEndpoints"][0]
        keep = [r for r in endpoint["metricRelabelConfigs"] if r["action"] == "keep"]
        self.assertEqual(len(keep), 1, "exactly one keep rule, or the scrape is unbounded")
        self.assertTrue(keep[0]["regex"].startswith("envoy_"))


class EncodedSlashes(unittest.TestCase):
    """Envoy Gateway defaults escapedSlashesAction to UnescapeAndRedirect: a %2F
    in the path gets a 307 to the unescaped path instead of reaching the app.
    GitLab's API names projects as group%2Fproject, so every such call would
    break after the move. The WAF shadow measured it on 2026-12-14: 88 of 88
    gitlab.mdapi.ch 307s had %2F. nginx passes the path through unchanged."""

    def test_the_edge_keeps_encoded_slashes(self):
        ctp = one("ClientTrafficPolicy", "edge-buffers")
        self.assertEqual(ctp["spec"]["path"]["escapedSlashesAction"], "KeepUnchanged")
        self.assertEqual([r["name"] for r in ctp["spec"]["targetRefs"]], ["edge"])


class InstallShape(unittest.TestCase):
    def test_the_edge_never_claims_191(self):
        """.191 belongs to ingress-expose (Harvester + ingress_vip_guard); Envoy's
        own VIP is tests/test_eg_edge_passthrough.py's (infra-qwet.12)."""
        text = yaml.safe_dump(proxy()["provider"]["kubernetes"]["envoyService"])
        self.assertNotIn("192.168.1.191", text)
        self.assertNotIn("kube-vip.io", text)

    def test_listener_sets_are_opted_in_by_label_not_by_namespace_list(self):
        allowed = one("Gateway", "edge")["spec"]["allowedListeners"]
        self.assertEqual(allowed["namespaces"]["from"], "Selector")

    def test_envoy_patch_policy_is_enabled(self):
        api = controller_values()["config"]["envoyGateway"]["extensionApis"]
        self.assertIs(api.get("enableEnvoyPatchPolicy"), True)

    def test_the_chart_never_installs_gateway_api_crds(self):
        self.assertIs(controller_values()["crds"]["enabled"], False)


if __name__ == "__main__":
    unittest.main()
