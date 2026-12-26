"""The WAF shadow must judge mirrored production traffic with the PRODUCTION rules.

infra-qwet.4 (b), user decision 2026-12-13: ingress-nginx mirrors every request
(headers, URI, query; no body) to a dedicated Envoy Gateway in eg-poc. There the
ported config runs ENFORCING behind a route that answers 204 and never reaches a
backend, so the shadow's reply status IS Coraza's verdict (403 = would block)
and nginx throws that reply away.

What breaks the shadow silently, and is therefore pinned here:

* the generated file drifting from tools/waf_shadow.py;
* the test-copy hostname rewrite leaking in (mirrored requests carry the REAL
  Host header, so a rewritten rule set would judge every host as unknown);
* a backendRef on the sink route — the mirror would then replay every request,
  side effects included, against a real service;
* the Service name or port changing under the nginx mirror target.
"""
import sys
import unittest
import unittest.mock
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent  # not resolve(): see test_edge_host_tool.py
sys.path.insert(0, str(ROOT / "tools"))
import waf_port  # noqa: E402
import waf_shadow  # noqa: E402

SHADOW = ROOT / "eg-poc/waf-shadow.yml"


def docs():
    return {d["kind"]: d for d in yaml.safe_load_all(SHADOW.read_text()) if d}


def directives():
    pol = docs()["EnvoyExtensionPolicy"]
    return pol["spec"]["wasm"][0]["config"]["directives_map"]["default"]


class GeneratedFile(unittest.TestCase):
    def test_file_is_what_the_tool_renders(self):
        image = docs()["EnvoyExtensionPolicy"]["spec"]["wasm"][0]["code"]["image"]["url"]
        self.assertEqual(SHADOW.read_text(), waf_shadow.render(image))


class Main(unittest.TestCase):
    def test_main_writes_the_rendered_file_and_succeeds(self):
        import contextlib, io, os, tempfile
        image = docs()["EnvoyExtensionPolicy"]["spec"]["wasm"][0]["code"]["image"]["url"]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "eg-poc").mkdir()
            cwd = os.getcwd()
            os.chdir(ROOT)  ## waf_port reads its source relative to the repo
            try:
                out = Path(tmp) / waf_shadow.OUTPUT
                with unittest.mock.patch.object(waf_shadow, "OUTPUT", out), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(waf_shadow.main(["--image", image]), 0)
                self.assertEqual(out.read_text(), SHADOW.read_text())
            finally:
                os.chdir(cwd)

    def test_image_is_required(self):
        import contextlib, io, tempfile
        ## OUTPUT patched too: if the check ever regresses, main must not
        ## overwrite the committed file with an image-less policy.
        with tempfile.TemporaryDirectory() as tmp, \
                unittest.mock.patch.object(waf_shadow, "OUTPUT", Path(tmp) / "out.yml"), \
                self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            waf_shadow.main([])


class ProductionRules(unittest.TestCase):
    def test_directives_are_the_unrewritten_port(self):
        keep, _ = waf_port.ported(waf_port.source_conf())
        self.assertEqual(directives(), waf_port.wasm_directives(keep))

    def test_real_hostnames_not_the_test_copy(self):
        joined = "\n".join(directives())
        self.assertIn("cloud\\.mdapi\\.ch", joined)
        self.assertNotIn(".eg.mdapi.ch", joined.replace("\\", ""))

    def test_engine_enforces_so_the_status_is_the_verdict(self):
        self.assertIn("SecRuleEngine On", directives())
        self.assertNotIn("SecRuleEngine DetectionOnly", directives())

    def test_policy_fails_closed(self):
        self.assertIs(docs()["EnvoyExtensionPolicy"]["spec"]["wasm"][0]["failOpen"], False)


class Sink(unittest.TestCase):
    def test_route_never_reaches_a_backend(self):
        for rule in docs()["HTTPRoute"]["spec"]["rules"]:
            self.assertNotIn("backendRefs", rule)
            self.assertEqual([f["extensionRef"]["name"] for f in rule["filters"]],
                             [waf_shadow.SINK])

    def test_sink_answers_the_allow_status(self):
        sink = docs()["HTTPRouteFilter"]
        self.assertEqual(sink["metadata"]["name"], waf_shadow.SINK)
        self.assertEqual(sink["spec"]["directResponse"]["statusCode"], waf_shadow.ALLOW_STATUS)
        self.assertNotEqual(waf_shadow.ALLOW_STATUS, 403)

    def test_route_attaches_only_to_the_shadow_gateway(self):
        parents = docs()["HTTPRoute"]["spec"]["parentRefs"]
        self.assertEqual([p["name"] for p in parents], [waf_shadow.GATEWAY])

    def test_policy_targets_the_shadow_route(self):
        refs = docs()["EnvoyExtensionPolicy"]["spec"]["targetRefs"]
        self.assertEqual([(r["kind"], r["name"]) for r in refs],
                         [("HTTPRoute", docs()["HTTPRoute"]["metadata"]["name"])])


class MirrorTarget(unittest.TestCase):
    def test_gateway_is_cluster_internal(self):
        proxy = docs()["EnvoyProxy"]["spec"]["provider"]["kubernetes"]
        self.assertEqual(proxy["envoyService"]["type"], "ClusterIP")
        self.assertEqual(docs()["Gateway"]["spec"]["infrastructure"]["parametersRef"]["name"],
                         docs()["EnvoyProxy"]["metadata"]["name"])

    def test_listener_port_is_the_mirror_port(self):
        gw = docs()["Gateway"]
        self.assertEqual(gw["metadata"]["name"], waf_shadow.GATEWAY)
        self.assertEqual([(l["protocol"], l["port"]) for l in gw["spec"]["listeners"]],
                         [("HTTP", waf_shadow.PORT)])

    def test_access_log_carries_the_join_key_and_verdict_only(self):
        ## Envoy may regenerate X-Request-ID for a source it deems external, so
        ## nginx sends its $req_id in a header of our own and the shadow logs it.
        ## No path or query: the nginx side already holds them.
        logs = docs()["EnvoyProxy"]["spec"]["telemetry"]["accessLog"]["settings"]
        fields = logs[0]["format"]["json"]
        self.assertEqual(fields["shadow_id"], f"%REQ({waf_shadow.ID_HEADER})%")
        self.assertEqual(fields["status"], "%RESPONSE_CODE%")
        self.assertFalse({"path", "uri", "query"} & set(fields))
        self.assertFalse(any("PATH" in v for v in fields.values()))

    def test_shadow_judges_the_path_nginx_judges(self):
        ## Without this, every %2F request got a 307 from Envoy before the WAF ran.
        ctp = docs()["ClientTrafficPolicy"]
        self.assertEqual(ctp["spec"]["path"]["escapedSlashesAction"], "KeepUnchanged")
        self.assertEqual([r["name"] for r in ctp["spec"]["targetRefs"]], [waf_shadow.GATEWAY])

    def test_mirror_url_names_the_gateway_service(self):
        ## In GatewayNamespace mode the Envoy Service is named after the Gateway.
        self.assertEqual(waf_shadow.MIRROR_URL,
                         f"http://{waf_shadow.GATEWAY}.eg-poc.svc.cluster.local:{waf_shadow.PORT}")



class NginxMirror(unittest.TestCase):
    """The nginx half: every controller that mirrors carries the SAME snippets,
    rendered by tools/waf_shadow.py, so staging proves what production runs."""

    ## staging first (eg-pp-nginx), then production (rke2-ingress-nginx).
    MIRRORING = [ROOT / "eg-pp-nginx/fleet.yaml",
                 ROOT / "rke2-ingress-nginx-config/ingress-nginx-helmchartconfig.yml"]

    @staticmethod
    def config(path):
        doc = yaml.safe_load(path.read_text())
        if doc.get("kind") == "HelmChartConfig":
            values = yaml.safe_load(doc["spec"]["valuesContent"])
        else:
            values = doc["helm"]["values"]
        return values["controller"]["config"]

    def test_production_keeps_its_own_http_snippet(self):
        ## The shadow map is APPENDED: the RUM, HSTS and frame-guard maps that
        ## production already carries must survive the change.
        http = self.config(self.MIRRORING[1])["http-snippet"]
        for kept in ("$rum_accept_encoding", "$edge_hsts", "$edge_xfo"):
            self.assertIn(kept, http)

    def test_controllers_carry_the_rendered_snippets(self):
        for path in self.MIRRORING:
            cfg = self.config(path)
            for key, text in waf_shadow.nginx_config().items():
                self.assertIn(text, cfg[key], f"{path.name}: {key}")

    def test_modsecurity_is_loaded_where_the_snippet_turns_it_off(self):
        ## `modsecurity off;` is an unknown directive without the module, and a
        ## failed config test leaves nginx on its old config, silently.
        self.assertIn("modsecurity off;", waf_shadow.nginx_config()["server-snippet"])
        for path in self.MIRRORING:
            self.assertEqual(self.config(path).get("enable-modsecurity"), "true", path.name)

    def test_mirror_sends_no_body_and_a_consistent_length(self):
        cfg = waf_shadow.nginx_config()
        self.assertIn("mirror_request_body off;", cfg["location-snippet"])
        self.assertIn("proxy_pass_request_body off;", cfg["server-snippet"])
        ## Without a body the original Content-Length would leave Envoy waiting
        ## for bytes that never come; 0 when the client sent a length or chunks
        ## keeps CRS 920180 (POST without length) quiet, as it is in nginx.
        self.assertIn("proxy_set_header Content-Length $waf_shadow_cl;", cfg["server-snippet"])
        self.assertIn("$waf_shadow_cl", cfg["http-snippet"])

    def test_mirror_targets_the_shadow_with_the_join_key(self):
        server = waf_shadow.nginx_config()["server-snippet"]
        self.assertIn(f"proxy_pass {waf_shadow.MIRROR_URL}$request_uri;", server)
        self.assertIn(f"proxy_set_header {waf_shadow.ID_HEADER} $req_id;", server)
        self.assertIn("proxy_set_header Host $host;", server)

    def test_mirror_speaks_http11(self):
        ## nginx proxies HTTP/1.0 unless told otherwise (ingress-nginx sets 1.1
        ## only inside its own locations), and Envoy answers 1.0 with 426: every
        ## mirror was refused in staging, 2026-12-13.
        self.assertIn("proxy_http_version 1.1;", waf_shadow.nginx_config()["server-snippet"])

    def test_mirror_subrequests_stay_out_of_the_access_log(self):
        ## Without it every mirror wrote its own line under the real vhost
        ## (uri /_waf_shadow_mirror, status 204): ingress_access grew from 2 to
        ## ~3.6 rows per request on 2026-12-14, skewing every per-host count.
        self.assertIn("access_log off;", waf_shadow.nginx_config()["server-snippet"])

    def test_a_slow_shadow_cannot_hold_nginx(self):
        server = waf_shadow.nginx_config()["server-snippet"]
        for d in ("proxy_connect_timeout 100ms;", "proxy_send_timeout 500ms;",
                  "proxy_read_timeout 500ms;", "proxy_next_upstream off;"):
            self.assertIn(d, server)

    def test_the_mirror_location_is_internal(self):
        server = waf_shadow.nginx_config()["server-snippet"]
        self.assertIn(f"location = {waf_shadow.MIRROR_LOCATION} {{\n    internal;", server)
        self.assertIn(f"mirror {waf_shadow.MIRROR_LOCATION};",
                      waf_shadow.nginx_config()["location-snippet"])


if __name__ == "__main__":
    unittest.main()
