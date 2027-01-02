"""The production edge (eg-edge) enforces the WAF that the shadow measured.

infra-qwet.9, user decision 2026-12-20: the Coraza WAF attaches at GATEWAY level on
Gateway eg-edge/edge, so a route that moves off nginx is protected by default and a
forgotten route fails closed. Route-level 'wafoff' policies (they load nothing, and
a route-level policy replaces the Gateway-level one) exempt:

* the :80 pass-through to edge-pp-nginx, which runs its own ModSecurity, and
* the hosts whose Ingress carries enable-modsecurity=false (added per host as they
  move, in their own namespace).

What breaks this silently, and is therefore pinned here:

* the edge rules drifting from the unrewritten port the 6-day shadow judged (infra-qwet.4);
* the policy losing its pull secret (Envoy Gateway resolves pullSecretRef in the
  POLICY's namespace, so eg-edge needs its own zot-pull);
* a pass-through route in eg-edge without its opt-out: nginx would then sit behind
  two WAFs and Coraza would judge traffic the shadow never graded as its own.
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent  # not resolve(): see test_edge_host_tool.py
sys.path.insert(0, str(ROOT / "tools"))
import waf_edge  # noqa: E402
import waf_port  # noqa: E402

EDGE_WAF = ROOT / "eg-edge/waf.yml"


def _load(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def _policies(path: Path) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in _load(path) if d["kind"] == "EnvoyExtensionPolicy"}


def _wasm(policy: dict) -> dict:
    return policy["spec"]["wasm"][0]


def edge_policy() -> dict:
    return _policies(EDGE_WAF)[waf_edge.POLICY]


def image() -> str:
    return _wasm(edge_policy())["code"]["image"]["url"]


class GeneratedFile(unittest.TestCase):
    def test_file_is_what_the_tool_renders(self):
        self.assertEqual(EDGE_WAF.read_text(), waf_edge.render(image()))

    def test_main_writes_the_rendered_file_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "waf.yml"
            cwd = os.getcwd()
            os.chdir(ROOT)  ## waf_port reads its source relative to the repo
            try:
                with unittest.mock.patch.object(waf_edge, "OUTPUT", out), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(waf_edge.main(["--image", image()]), 0)
            finally:
                os.chdir(cwd)
            self.assertEqual(out.read_text(), EDGE_WAF.read_text())


class ProductionRules(unittest.TestCase):
    """The rules the 6-day shadow judged: the unrewritten, enforcing port of
    modsec-global.conf (the shadow itself was retired with eg-poc, 2026-12-28)."""

    @staticmethod
    def directives() -> list[str]:
        return _wasm(edge_policy())["config"]["directives_map"]["default"]

    def test_directives_are_the_unrewritten_port(self):
        keep, _ = waf_port.ported(waf_port.source_conf())
        self.assertEqual(self.directives(), waf_port.wasm_directives(keep))

    def test_real_hostnames_not_a_test_copy(self):
        joined = "\n".join(self.directives())
        self.assertIn("cloud\\.mdapi\\.ch", joined)
        self.assertNotIn(".eg.mdapi.ch", joined.replace("\\", ""))

    def test_engine_enforces(self):
        self.assertIn("SecRuleEngine On", self.directives())
        self.assertNotIn("SecRuleEngine DetectionOnly", self.directives())


class GatewayLevelFailClosed(unittest.TestCase):
    def test_policy_targets_the_edge_gateway(self):
        pol = edge_policy()
        self.assertEqual(pol["metadata"]["namespace"], "eg-edge")
        self.assertEqual(pol["spec"]["targetRefs"], [{
            "group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge"}])

    def test_policy_fails_closed(self):
        self.assertIs(_wasm(edge_policy())["failOpen"], False)

    def test_pull_secret_exists_in_the_policy_namespace(self):
        ref = _wasm(edge_policy())["code"]["image"]["pullSecretRef"]["name"]
        ess = [d for d in _load(ROOT / "zot-pull-secrets/zot-pull-es.yml")
               if d["kind"] == "ExternalSecret" and d["metadata"]["namespace"] == "eg-edge"]
        self.assertEqual([d["spec"]["target"]["name"] for d in ess], [ref])


class NginxPassThroughIsExempt(unittest.TestCase):
    def test_every_eg_edge_http_route_carries_a_wafoff(self):
        routes = {d["metadata"]["name"] for f in sorted((ROOT / "eg-edge").glob("*.yml"))
                  for d in _load(f) if d["kind"] == "HTTPRoute"}
        self.assertTrue(routes, "no HTTPRoute in eg-edge: the check below proves nothing")
        exempt = {t["name"] for p in _policies(EDGE_WAF).values() if "wasm" not in p["spec"]
                  for t in p["spec"]["targetRefs"] if t["kind"] == "HTTPRoute"}
        self.assertEqual(routes, exempt)


if __name__ == "__main__":
    unittest.main()
