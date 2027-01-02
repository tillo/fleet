"""An oauth2-proxy that Envoy calls as ext_authz must be able to say yes.

infra-qwet.14, measured on eg-poc 2026-12-20: Envoy's HTTP ext_authz allows a
request ONLY on a 200 (a 202 is passed to the client as a denial), and
oauth2-proxy's /<prefix>/oauth2/auth answers 202 on success. Envoy routes
therefore call the instance on the ORIGINAL path (no pathOverride): logged out,
a browser gets oauth2-proxy's 302 to Keycloak (nginx auth-signin parity), and
logged in, the request is proxied to the instance's upstream, which must be
static://200.

Pinned here, for every SecurityPolicy whose extAuth.http points at an
oauth2-proxy Service:
* the instance's config carries upstreams=["static://200"] (without it every
  logged-in user is refused);
* no pathOverride to .../oauth2/auth (202 = denied);
* Cookie is in headersToExtAuth (the HTTP default forwards none);
* the redirect Lua MERGES into the Gateway WAF, except on a route whose Ingress
  opts out of the WAF (enable-modsecurity: "false"): there the policy is the
  opt-out, named wafoff-<route>, and replacing the WAF is its job (chat and
  search, 2026-12-23).
"""
import re
import unittest
from pathlib import Path

from tests.fleetlib import load_docs, tracked_yaml

NS = "oauth2-proxy"
UPSTREAM_200 = re.compile(r'^\s*upstreams\s*=\s*\["static://200"\]\s*$', re.M)


def _waf_opt_outs(bundle: Path) -> set[str]:
    """Names of the bundle's Ingresses that opt out of the WAF on nginx."""
    out = set()
    for rel in tracked_yaml():
        if Path(rel).parent != bundle:
            continue
        for d in load_docs(rel):
            if isinstance(d, dict) and d.get("kind") == "Ingress":
                ann = d["metadata"].get("annotations") or {}
                if ann.get("nginx.ingress.kubernetes.io/enable-modsecurity") == "false":
                    out.add(d["metadata"]["name"])
    return out


def _policies():
    for rel in tracked_yaml():
        for d in load_docs(rel):
            if not isinstance(d, dict) or d.get("kind") != "SecurityPolicy":
                continue
            ext = (d.get("spec") or {}).get("extAuth") or {}
            http = ext.get("http") or {}
            for ref in http.get("backendRefs", []):
                if ref.get("namespace") == NS and ref["name"].startswith("oauth2-proxy-"):
                    yield rel, d, ext, http, ref["name"]


def _config_file(instance: str) -> str:
    rel = f"oauth2-proxy/{instance.removeprefix('oauth2-proxy-')}/values.yml"
    return load_docs(rel)[0]["config"]["configFile"]


class EnvoyCallsOauth2ProxyOnTheOriginalPath(unittest.TestCase):
    def test_there_is_such_a_policy(self):
        self.assertTrue(list(_policies()), "no SecurityPolicy calls oauth2-proxy: nothing proven")

    def test_instance_answers_200_when_logged_in(self):
        for rel, d, _, _, inst in _policies():
            with self.subTest(policy=f"{rel}:{d['metadata']['name']}", instance=inst):
                self.assertRegex(_config_file(inst), UPSTREAM_200)

    def test_every_instance_is_ready_for_envoy(self):
        # Hosts move to Envoy one at a time; the instance must answer 200 before
        # its first host moves, not after the first logged-in user is refused.
        instances = sorted(p.parent.name for p in Path("oauth2-proxy").glob("*/values.yml")
                           if "configFile" in (load_docs(str(p))[0].get("config") or {}))
        self.assertEqual(instances, ["admin", "bussola", "portal", "tv"])
        for inst in instances:
            with self.subTest(instance=inst):
                self.assertRegex(_config_file(inst), UPSTREAM_200)

    def test_no_override_to_the_202_auth_endpoint(self):
        for rel, d, _, http, inst in _policies():
            with self.subTest(policy=f"{rel}:{d['metadata']['name']}"):
                self.assertNotRegex(http.get("pathOverride") or "", r"/oauth2/auth$")

    def test_logged_out_browser_returns_to_the_full_url(self):
        # oauth2-proxy builds rd from the path alone unless X-Auth-Request-Redirect
        # carries the absolute URL; the Lua that sets it must MERGE into the
        # Gateway WAF, or it silently replaces it (measured on eg-poc 2026-12-20).
        lua = {}
        for rel in tracked_yaml():
            for p in load_docs(rel):
                if not isinstance(p, dict) or p.get("kind") != "EnvoyExtensionPolicy":
                    continue
                code = " ".join(l.get("inline", "") for l in p["spec"].get("lua") or [])
                if "x-auth-request-redirect" in code:
                    ns = p["metadata"].get("namespace")
                    for t in p["spec"]["targetRefs"]:
                        merge = p["spec"].get("mergeType")
                        if merge is None and p["metadata"]["name"] == f"wafoff-{t['name']}" \
                                and t["name"] in _waf_opt_outs(Path(rel).parent):
                            merge = "StrategicMerge"  # the deliberate WAF opt-out
                        lua[(ns, t["kind"], t["name"])] = merge
        for rel, d, _, _, _ in _policies():
            ns = d["metadata"].get("namespace")
            for t in d["spec"]["targetRefs"]:
                key = (ns, t["kind"], t["name"])
                with self.subTest(policy=f"{rel}:{d['metadata']['name']}", target=key):
                    self.assertIn(key, lua, "no redirect Lua on this route")
                    self.assertEqual(lua[key], "StrategicMerge")

    def test_cookie_reaches_oauth2_proxy(self):
        for rel, d, ext, _, inst in _policies():
            with self.subTest(policy=f"{rel}:{d['metadata']['name']}"):
                self.assertIn("cookie", [h.lower() for h in ext.get("headersToExtAuth") or []])


if __name__ == "__main__":
    unittest.main()
