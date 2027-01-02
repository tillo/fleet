"""infra-qwet.8: the production Envoy Gateway install must survive a lost pod.

The bead records what "production-grade" means, measured on the v1.10 PoC:

* three or more data-plane replicas, a PDB and anti-affinity (one replica plus
  externalTrafficPolicy Local gave ~11 s of connection failures on pod loss);
* enough memory per Envoy (~500 Mi with the wasm CRS) that the WAF is not the
  thing that gets evicted; and room for a COLD start: with the Gateway-wide WAF
  every host filter chain loads its own Coraza plugin at boot, and on 2026-12-22
  with ~40 hosts the qua replica was OOMKilled at 1Gi 54 times in a row (peak seen
  805 Mi at 30 s scrape) while the warm replica sat at 410 Mi (infra-qwet.9);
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
    def test_a_two_node_event_leaves_an_envoy(self):
        # One Envoy per node (required anti-affinity). With 2 replicas, quo and quarto going
        # NotReady together at 12:00Z on 2026-12-25 took BOTH, and public HTTPS dropped
        # (infra-qwet.9). 3 replicas on 3 nodes leave one through any 2-node event.
        dep = proxy()["provider"]["kubernetes"]["envoyDeployment"]
        self.assertGreaterEqual(dep["replicas"], 3)

    def test_envoy_liveness_outlasts_a_node_stall_but_readiness_stays_strict(self):
        # infra-qwet.22: quo stalls for minutes (etcd page-cache refaults, the seat's RSS).
        # EG's default liveness (/ready, 1 s x 3) killed Envoy then, and the restart refetched
        # the wasm WAF and stayed out longer. Readiness must still drop a stalled Envoy from
        # traffic. Only liveness gives it 60 s+ before a restart.
        patch = proxy()["provider"]["kubernetes"]["envoyDeployment"]["patch"]
        self.assertEqual(patch["type"], "StrategicMerge")
        (envoy,) = [c for c in patch["value"]["spec"]["template"]["spec"]["containers"] if c["name"] == "envoy"]
        live = envoy["livenessProbe"]
        self.assertGreaterEqual(live["timeoutSeconds"], 5)
        self.assertGreaterEqual(live["failureThreshold"] * live.get("periodSeconds", 10), 60)
        self.assertNotIn("readinessProbe", envoy)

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
        # 2026-12-23: boot peak 1350 Mi at ~55 host chains (~30 Mi per chain, cause still open,
        # infra-qwet.9); 20-25 more hosts project ~2.1 GiB. Request = the measured warm peak.
        self.assertGreaterEqual(memory(res["requests"]["memory"]), 1536 * (1 << 20))
        self.assertGreaterEqual(memory(res["limits"]["memory"]), 3 << 30)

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
        kept = re.compile(keep[0]["regex"])
        ## per-cluster detail stays out: ~29,600 lines per proxy on 2026-12-29
        for name in ("envoy_cluster_http2_rx_reset", "envoy_cluster_bind_errors",
                     "envoy_wasm_remote_load_cache_hits"):
            self.assertIsNone(kept.fullmatch(name), name)

    def test_the_scrape_keeps_the_wasm_heap_signals(self):
        """infra-bb8gl: the Coraza heap grows per pod with no self-heal, and the
        stats that tell a VM reload, a VM count change and the WAF's own tx count
        apart from plain traffic were dropped. Names measured on :19001 2026-12-29."""
        endpoint = one("VMPodScrape", "edge-proxy")["spec"]["podMetricsEndpoints"][0]
        keep = [r for r in endpoint["metricRelabelConfigs"] if r["action"] == "keep"][0]
        kept = re.compile(keep["regex"])
        for name in ("envoy_wasm_envoy_wasm_runtime_v8_active", "envoy_wasm_envoy_wasm_runtime_v8_created",
                     "envoy_wasm_wasm_vm_count", "envoy_wasm_coraza_vm_reload",
                     "envoy_wasm_coraza_vm_reload_failure", "envoy_server_memory_allocated",
                     "envoy_server_memory_heap_size", "waf_filter_tx_total",
                     "waf_filter_tx_interruptions_ruleid_949110_phase_http_request_body"):
            self.assertIsNotNone(kept.fullmatch(name), name)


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


## Envoy Gateway's built-in access log (v1.10, read from the eg-edge config dump on
## 2026-12-22). Cribl's envoy_access parser reads these keys, so a custom format must
## keep them all, unchanged.
EG_DEFAULT_ACCESS_LOG = {
    ":authority": "%REQ(:AUTHORITY)%", "bytes_received": "%BYTES_RECEIVED%",
    "bytes_sent": "%BYTES_SENT%", "connection_termination_details": "%CONNECTION_TERMINATION_DETAILS%",
    "downstream_local_address": "%DOWNSTREAM_LOCAL_ADDRESS%",
    "downstream_remote_address": "%DOWNSTREAM_REMOTE_ADDRESS%", "duration": "%DURATION%",
    "method": "%REQ(:METHOD)%", "protocol": "%PROTOCOL%",
    "requested_server_name": "%REQUESTED_SERVER_NAME%", "response_code": "%RESPONSE_CODE%",
    "response_code_details": "%RESPONSE_CODE_DETAILS%", "response_flags": "%RESPONSE_FLAGS%",
    "route_name": "%ROUTE_NAME%", "start_time": "%START_TIME%", "upstream_cluster": "%UPSTREAM_CLUSTER%",
    "upstream_host": "%UPSTREAM_HOST%", "upstream_local_address": "%UPSTREAM_LOCAL_ADDRESS%",
    "upstream_transport_failure_reason": "%UPSTREAM_TRANSPORT_FAILURE_REASON%",
    "user-agent": "%REQ(USER-AGENT)%", "x-envoy-origin-path": "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%",
    "x-envoy-upstream-service-time": "%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%",
    "x-forwarded-for": "%REQ(X-FORWARDED-FOR)%", "x-request-id": "%REQ(X-REQUEST-ID)%",
}


def access_logs() -> list[dict]:
    return proxy()["telemetry"]["accessLog"]["settings"]


def redacted_host_regex() -> str:
    (redacted,) = [s for s in access_logs() if s.get("type") == "Route" and
                   s["format"]["json"]["x-envoy-origin-path"] != EG_DEFAULT_ACCESS_LOG["x-envoy-origin-path"]]
    (m,) = redacted["matches"]
    return re.fullmatch(r"request\.host\.matches\('(.+)'\)", m).group(1)


class AccessLogRedaction(unittest.TestCase):
    """Hosts whose PATH is a secret (rules.mdapi.ch: the URL is a bearer token, and
    nginx ran with access logs off for it) are logged without the path, nowhere else.

    Proven on the PoC gateway 2026-12-22: a Host regex redacted the host over HTTPS
    and :80, in any case and with a port; every other host, the no-route (NR) lines
    and TLS passthrough connections kept their lines. A route-name match was tried
    first and dropped lines, so the match is on the Host.
    """

    def test_listener_lines_keep_the_default_and_no_condition(self):
        # TCP passthrough lines carry no request host: a Host expression must not reach them.
        (listener,) = [s for s in access_logs() if s.get("type") == "Listener"]
        self.assertNotIn("matches", listener)
        self.assertEqual(listener["format"], {"type": "JSON", "json": EG_DEFAULT_ACCESS_LOG})

    def test_every_route_line_is_written_exactly_once(self):
        routes = [s for s in access_logs() if s.get("type") == "Route"]
        self.assertEqual(len(routes), 2)
        x = f"request.host.matches('{redacted_host_regex()}')"
        self.assertEqual(sorted(m for s in routes for m in s["matches"]), sorted([f"!{x}", x]))
        self.assertTrue(all(s.get("type") in ("Listener", "Route") for s in access_logs()))

    def test_unredacted_route_lines_keep_the_default_format(self):
        (plain,) = [s for s in access_logs() if s.get("type") == "Route" and s["matches"][0].startswith("!")]
        self.assertEqual(plain["format"], {"type": "JSON", "json": EG_DEFAULT_ACCESS_LOG})

    def test_redacted_lines_differ_only_by_a_constant_path(self):
        (red,) = [s for s in access_logs() if s.get("type") == "Route" and not s["matches"][0].startswith("!")]
        fields = dict(red["format"]["json"])
        path = fields.pop("x-envoy-origin-path")
        self.assertNotIn("%", path)
        self.assertEqual(fields, {k: v for k, v in EG_DEFAULT_ACCESS_LOG.items() if k != "x-envoy-origin-path"})

    def test_the_regex_catches_every_spelling_of_the_host_and_nothing_else(self):
        rx = re.compile(redacted_host_regex())
        for host in ("rules.mdapi.ch", "RULES.MDAPI.CH", "Rules.Mdapi.Ch:443", "rules.mdapi.ch:8443"):
            with self.subTest(host=host):
                self.assertTrue(rx.search(host))
        for host in ("xrules.mdapi.ch", "rules.mdapi.ch.evil.org", "rulesxmdapi.ch", "rules.mdapixch", "home.mdapi.ch"):
            with self.subTest(host=host):
                self.assertFalse(rx.search(host))

    def test_every_sink_is_stdout(self):
        for s in access_logs():
            self.assertEqual(s["sinks"], [{"type": "File", "file": {"path": "/dev/stdout"}}])
