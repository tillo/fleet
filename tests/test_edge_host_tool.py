"""tools/edge_host.py writes what a host needs on the Envoy edge, from its Ingress.

infra-qwet.9 wave 4 moves ~30 oauth2-proxy hosts. Two hosts were moved by hand
first (horizon-mcp, since retired, infra-az8.20; kustodyan-mcp has the same shape: WAF off, long streams; backlog: SSO, WAF on); the tool must
reproduce both exactly, then map the annotations the wave needs:

* auth-url/auth-signin of an oauth2-proxy instance -> SecurityPolicy on the
  original path, ReferenceGrant, and the redirect Lua (infra-qwet.14 design);
* auth-response-headers X-Auth-Request-* -> headersToBackend;
* auth-response-headers Authorization -> the client's Authorization is
  REMOVED before the backend, as nginx did (oauth2-proxy sets none, memory
  ingress_auth_response_headers_authorization_strips_client_basic);
* anything it cannot map is refused by name, never dropped.
"""
import contextlib
import copy
import io
import shutil
import sys
import re
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import yaml

# absolute(), not resolve(): the mutator links tests/ into worker copies of the repo, and
# resolve() would follow that link back to the unmutated tools/edge_host.py.
ROOT = Path(__file__).absolute().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import edge_host  # noqa: E402

A = "nginx.ingress.kubernetes.io/"


def _docs(rel: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((ROOT / rel).read_text()) if d]


def _docs_at(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def _ingress(rel: str, name: str) -> dict:
    return next(d for d in _docs(rel) if d.get("kind") == "Ingress" and d["metadata"]["name"] == name)


def _sso(ing: dict, inst: str = "admin", response_headers: str | None = None) -> dict:
    ann = ing["metadata"]["annotations"]
    for k in ("auth-type", "auth-secret", "auth-realm"):
        ann.pop(A + k, None)
    ann[A + "auth-url"] = f"http://oauth2-proxy-{inst}.oauth2-proxy.svc.cluster.local/{inst}/oauth2/auth"
    ann[A + "auth-signin"] = f"https://auth.mdapi.ch/{inst}/oauth2/start?rd=https://$host$escaped_request_uri"
    if response_headers:
        ann[A + "auth-response-headers"] = response_headers
    return ing


def _kind(docs: list[dict], kind: str) -> list[dict]:
    return [d for d in docs if d["kind"] == kind]


class ReproducesTheHandMovedHosts(unittest.TestCase):
    def test_kustodyan_mcp(self):
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        own = [d for d in _docs("kustodyan-mcp/edge.yml")
               if d["metadata"]["name"].endswith("kustodyan-mcp")]
        self.assertEqual(edge_host.render_ingress(ing, "kustodyan-mcp"), own)

    def test_backlog_with_sso(self):
        ing = _sso(_ingress("backlog/ui-ing.yml", "backlog-ui"))
        self.assertEqual(edge_host.render_ingress(ing, "backlog"), _docs("backlog/edge.yml"))


class MapsTheWave4Annotations(unittest.TestCase):
    def _render(self, **kw) -> list[dict]:
        return edge_host.render_ingress(_sso(_ingress("backlog/ui-ing.yml", "backlog-ui"), **kw), "backlog")

    def test_identity_headers_reach_the_backend(self):
        sp = _kind(self._render(response_headers="X-Auth-Request-Email, X-Auth-Request-User"),
                   "SecurityPolicy")[0]
        self.assertEqual(sp["spec"]["extAuth"]["http"]["headersToBackend"],
                         ["x-auth-request-email", "x-auth-request-user"])

    def test_client_authorization_is_removed_like_nginx_did(self):
        docs = self._render(response_headers="Authorization")
        rule = _kind(docs, "HTTPRoute")[0]["spec"]["rules"][0]
        self.assertIn({"type": "RequestHeaderModifier",
                       "requestHeaderModifier": {"remove": ["Authorization"]}}, rule["filters"])
        self.assertNotIn("headersToBackend", _kind(docs, "SecurityPolicy")[0]["spec"]["extAuth"]["http"])

    def test_instance_comes_from_the_auth_url(self):
        docs = edge_host.render_ingress(_sso(_ingress("backlog/ui-ing.yml", "backlog-ui"), inst="tv"), "backlog")
        ref = _kind(docs, "SecurityPolicy")[0]["spec"]["extAuth"]["http"]["backendRefs"][0]
        self.assertEqual(ref["name"], "oauth2-proxy-tv")

    def test_sso_with_waf_off_keeps_the_lua_and_drops_the_waf(self):
        ing = _sso(_ingress("backlog/ui-ing.yml", "backlog-ui"))
        ing["metadata"]["annotations"][A + "enable-modsecurity"] = "false"
        eeps = _kind(edge_host.render_ingress(ing, "backlog"), "EnvoyExtensionPolicy")
        self.assertEqual(len(eeps), 1)
        self.assertIn("lua", eeps[0]["spec"])
        self.assertNotIn("mergeType", eeps[0]["spec"])

    def test_short_nginx_timeouts_get_no_listener_policy(self):
        ing = _ingress("backlog/ui-ing.yml", "backlog-ui")
        for k in ("proxy-read-timeout", "proxy-send-timeout"):
            ing["metadata"]["annotations"].pop(A + k)
        docs = edge_host.render_ingress(_sso(ing), "backlog")
        self.assertEqual(_kind(docs, "ClientTrafficPolicy"), [])
        self.assertEqual(_kind(docs, "HTTPRoute")[0]["spec"]["rules"][0]["timeouts"], {"request": "0s"})

    def test_grant_covers_every_instance_the_namespace_uses(self):
        g = edge_host.grants("tv", {"tv", "admin"})[0]
        self.assertEqual(g["metadata"], {"name": "edge-tv", "namespace": "oauth2-proxy"})
        self.assertEqual([t["name"] for t in g["spec"]["to"]], ["oauth2-proxy-admin", "oauth2-proxy-tv"])


class EveryRouteGetsTheFrameGuard(unittest.TestCase):
    """nginx adds X-Frame-Options: SAMEORIGIN unless the app sends its own XFO or a CSP
    frame-ancestors (tests/test_edge_security_headers.py). Hosts moved 2026-12-20..22
    lost it; the Lua puts it back per route (proven on eg-poc 2026-12-22)."""

    def _eeps(self, ing: dict) -> list[dict]:
        return _kind(edge_host.render_ingress(ing, "backlog"), "EnvoyExtensionPolicy")

    def _lua(self, eep: dict) -> list[str]:
        return [x["inline"] for x in eep["spec"]["lua"]]

    def _plain(self) -> dict:
        ing = _ingress("backlog/ui-ing.yml", "backlog-ui")
        ann = ing["metadata"]["annotations"]
        for k in [k for k in ann if k.startswith(A + "auth-")]:
            ann.pop(k)
        return ing

    def test_a_plain_route_gets_a_merged_frame_guard(self):
        (eep,) = self._eeps(self._plain())
        self.assertEqual(eep["metadata"]["name"], "backlog-frame-guard")
        self.assertEqual(eep["spec"]["mergeType"], "StrategicMerge")
        self.assertEqual(self._lua(eep), [edge_host.FRAME_GUARD])

    def test_sso_keeps_its_policy_and_adds_the_guard(self):
        (eep,) = self._eeps(_sso(_ingress("backlog/ui-ing.yml", "backlog-ui")))
        self.assertTrue(eep["metadata"]["name"].endswith("-sso-redirect"))
        self.assertEqual(self._lua(eep), [edge_host.LUA, edge_host.FRAME_GUARD])

    def test_waf_off_replaces_the_waf_and_keeps_the_guard(self):
        ing = self._plain()
        ing["metadata"]["annotations"][A + "enable-modsecurity"] = "false"
        (eep,) = self._eeps(ing)
        self.assertNotIn("mergeType", eep["spec"])
        self.assertEqual(self._lua(eep), [edge_host.FRAME_GUARD])

    def test_the_guard_never_overrides_the_app(self):
        lua = edge_host.FRAME_GUARD
        self.assertIn('h:get("x-frame-options") ~= nil then return end', lua)
        self.assertIn('string.find(string.lower(csp), "frame-ancestors", 1, true)', lua)
        self.assertIn('h:add("x-frame-options", "SAMEORIGIN")', lua)

    def test_every_listed_route_carries_it_unless_its_ingress_turns_it_off(self):
        # set $edge_frame_guard "off"; (Keycloak, grafana-embed): the app owns its framing.
        for bundle in edge_host.load_hosts():
            docs = _docs(f"{bundle}/edge.yml")
            found = edge_host._bundle_ingresses(bundle)
            guarded = {r["name"] for d in _kind(docs, "EnvoyExtensionPolicy")
                       if edge_host.FRAME_GUARD in [x.get("inline") for x in d["spec"].get("lua", [])]
                       for r in d["spec"]["targetRefs"]}
            for route in _kind(docs, "HTTPRoute"):
                n = route["metadata"]["name"]
                snippet = (found[n]["metadata"].get("annotations") or {}).get(A + "configuration-snippet", "")
                with self.subTest(bundle=bundle, route=n):
                    if edge_host.FRAME_GUARD_OFF in snippet:
                        self.assertNotIn(n, guarded)
                    else:
                        self.assertIn(n, guarded)


class ListenerSetsTheApiServerAccepts(unittest.TestCase):
    """The API server refuses a ListenerSet whose listener names, or port+hostname pairs,
    repeat (coiffuredreams 2026-12-23, bundle ErrApplied); no unit test saw it."""

    def test_listener_names_and_hostnames_are_unique(self):
        for bundle in edge_host.load_hosts():
            for ls in _kind(_docs(f"{bundle}/edge.yml"), "ListenerSet"):
                ls_l = ls["spec"]["listeners"]
                with self.subTest(bundle=bundle, listenerset=ls["metadata"]["name"]):
                    names = [l["name"] for l in ls_l]
                    pairs = [(l["port"], l["hostname"]) for l in ls_l]
                    self.assertEqual(len(names), len(set(names)), names)
                    self.assertEqual(len(pairs), len(set(pairs)), pairs)


class ConfigurationSnippetsMapLineByLine(unittest.TestCase):
    """wave 5: a configuration-snippet moves only if every line is a shape the edge
    reproduces; anything else stops the move and names the line."""

    def _ing(self, snippet: str, **ann) -> dict:
        ing = _ingress("backlog/ui-ing.yml", "backlog-ui")
        a = ing["metadata"]["annotations"]
        for k in [k for k in a if k.startswith(A + "auth-")]:
            a.pop(k)
        a[A + "configuration-snippet"] = snippet
        a.update({A + k: v for k, v in ann.items()})
        return ing

    def _luas(self, ing: dict) -> list[str]:
        (eep,) = _kind(edge_host.render_ingress(ing, "backlog"), "EnvoyExtensionPolicy")
        return [x["inline"] for x in eep["spec"]["lua"]]

    def test_secure_cookie_flag_becomes_the_cookie_lua(self):
        # proxy_cookie_flags ~ secure; (infra-7rog.31.12): proven on eg-poc 2026-12-23,
        # a cookie without Secure gets it, an already-Secure one is not doubled.
        luas = self._luas(self._ing("proxy_cookie_flags ~ secure;\n"))
        self.assertEqual(luas, [edge_host.FRAME_GUARD, edge_host.SECURE_COOKIES])

    def test_comments_and_blank_lines_are_ignored(self):
        snippet = "# Roundcube sees plain http (edge-dast)\n\n  proxy_cookie_flags ~ secure;  \n"
        self.assertIn(edge_host.SECURE_COOKIES, self._luas(self._ing(snippet)))

    def test_an_unknown_line_is_refused_by_name(self):
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(self._ing("proxy_cookie_flags ~ secure;\nproxy_pass http://x;\n"),
                                     "backlog")
        self.assertIn("proxy_pass http://x;", str(cm.exception))

    def test_the_waf_opt_out_keeps_the_cookie_lua(self):
        ing = self._ing("proxy_cookie_flags ~ secure;", **{"enable-modsecurity": "false"})
        self.assertIn(edge_host.SECURE_COOKIES, self._luas(ing))

    def test_the_cookie_lua_never_doubles_secure(self):
        lua = edge_host.SECURE_COOKIES
        self.assertIn('string.find(l, ";%s*secure%s*;")', lua)
        self.assertIn('string.find(l, ";%s*secure%s*$")', lua)
        self.assertIn('h:remove("set-cookie")', lua)
        self.assertIn('getAtIndex("set-cookie", i)', lua)

    def test_every_moved_route_whose_ingress_flags_cookies_carries_the_lua(self):
        for bundle in edge_host.load_hosts():
            docs = _docs(f"{bundle}/edge.yml")
            found = edge_host._bundle_ingresses(bundle)
            luas = {r["name"]: [x.get("inline") for x in d["spec"].get("lua", [])]
                    for d in _kind(docs, "EnvoyExtensionPolicy") for r in d["spec"]["targetRefs"]}
            for route in _kind(docs, "HTTPRoute"):
                n = route["metadata"]["name"]
                snippet = (found.get(n, {}).get("metadata", {}).get("annotations") or {}).get(
                    A + "configuration-snippet", "")
                if "proxy_cookie_flags ~ secure;" in snippet:
                    with self.subTest(bundle=bundle, route=n):
                        self.assertIn(edge_host.SECURE_COOKIES, luas.get(n, []))


class HostsSharingAFirstLabel(unittest.TestCase):
    """spider3.ch and spider3.files.mdapi.ch live in one bundle; both labelled "spider3",
    their ListenerSet and frame-guard policy collided (one would overwrite the other)."""

    def test_labels_are_unique_and_the_shorter_host_keeps_the_plain_one(self):
        self.assertEqual(edge_host.labels(["spider3.ch", "spider3.files.mdapi.ch", "go.mdapi.ch"]),
                         {"spider3.ch": "spider3", "spider3.files.mdapi.ch": "spider3-files-mdapi-ch",
                          "go.mdapi.ch": "go"})

    def test_a_wildcard_host_gets_a_valid_object_name(self):
        # *.mdapi.ch (the catch-all): "*" is not a valid Kubernetes object name.
        self.assertEqual(edge_host.labels(["*.mdapi.ch"]), {"*.mdapi.ch": "wildcard-mdapi-ch"})

    def test_a_label_without_collision_is_unchanged(self):
        self.assertEqual(edge_host.labels(["radarr.mdapi.ch", "sonarr.mdapi.ch"]),
                         {"radarr.mdapi.ch": "radarr", "sonarr.mdapi.ch": "sonarr"})

    def test_no_bundle_renders_two_objects_of_one_kind_and_name(self):
        for bundle in edge_host.load_hosts():
            seen = [(d["kind"], d["metadata"]["name"]) for d in _docs(f"{bundle}/edge.yml")]
            with self.subTest(bundle=bundle):
                self.assertEqual(len(seen), len(set(seen)), sorted(seen))


class GrantsLiveInTheOauth2ProxyNamespace(unittest.TestCase):
    """2026-12-20: bundles with `namespace:` forced their grants into their own
    namespace, where they grant nothing; four hosts answered 500."""

    def test_no_host_bundle_carries_a_grant(self):
        for bundle in edge_host.load_hosts():
            with self.subTest(bundle=bundle):
                self.assertNotIn("ReferenceGrant", [d["kind"] for d in _docs(f"{bundle}/edge.yml")])

    def test_the_grants_bundle_is_not_forced_elsewhere(self):
        spec = yaml.safe_load((ROOT / edge_host.GRANTS.parent / "fleet.yml").read_text())
        self.assertEqual(spec["defaultNamespace"], "oauth2-proxy")
        self.assertNotIn("namespace", spec)

    def test_every_sso_namespace_has_its_grant(self):
        grants = {d["spec"]["from"][0]["namespace"]: {t["name"] for t in d["spec"]["to"]}
                  for d in _docs(str(edge_host.GRANTS.relative_to(ROOT)))}
        for bundle in edge_host.load_hosts():
            for sp in _kind(_docs(f"{bundle}/edge.yml"), "SecurityPolicy"):
                if "extAuth" not in sp["spec"]:  # a source allowlist reaches no other namespace
                    continue
                ns = edge_host._bundle_namespace(bundle)
                svc = sp["spec"]["extAuth"]["http"]["backendRefs"][0]["name"]
                with self.subTest(bundle=bundle, service=svc):
                    self.assertIn(svc, grants.get(ns, set()))


class GrantsAreStagedAheadOfTheirRoute(unittest.TestCase):
    """infra-qwet.17: grant and route in one commit = 5 min of 500s (tools/ci/edge_grant_order.py)."""

    def _plan(self, hosts, ahead):
        with unittest.mock.patch.object(edge_host, "load_hosts", return_value=hosts), \
             unittest.mock.patch.object(edge_host, "load_ahead", return_value=ahead):
            return edge_host.plan()

    def _unmoved(self, bundle):
        return {b: n for b, n in edge_host.load_hosts().items() if b != bundle}

    def test_a_staged_host_keeps_its_grant_and_gets_no_route(self):
        """nameserver (2026-12-24 01:06Z, the second 500 window) as if not moved yet."""
        self.assertIn(edge_host.GRANTS, self._plan(self._unmoved("nameserver"), {}))  # its grant would go
        staged = self._plan(self._unmoved("nameserver"), {"nameserver": edge_host.load_hosts()["nameserver"]})
        self.assertEqual(staged, {})  # the grant on disk stays, and nothing writes nameserver/edge.yml

    def test_a_staged_host_alone_renders_its_grant(self):
        hosts = edge_host.load_hosts()
        staged = edge_host.render_grants(edge_host._granted_hosts({}, {"nameserver": hosts["nameserver"]}))
        grant = yaml.safe_load(staged.split("---\n", 1)[1])
        self.assertEqual(grant["metadata"], {"name": "edge-nameserver", "namespace": "oauth2-proxy"})
        self.assertEqual(edge_host._granted_hosts({"a": ["x"]}, {"a": ["x", "y"], "b": ["z"]}),
                         {"a": ["x", "y"], "b": ["z"]})

    def test_nothing_is_staged_and_moved_at_once(self):
        hosts = edge_host.load_hosts()
        for bundle, names in edge_host.load_ahead().items():
            with self.subTest(bundle=bundle):
                self.assertFalse(set(names) & set(hosts.get(bundle, [])), "moved: drop it from the ahead file")


class BodySizeAndNamedPorts(unittest.TestCase):
    def _ing(self, **ann) -> dict:
        ing = _sso(_ingress("backlog/ui-ing.yml", "backlog-ui"))
        ing["metadata"]["annotations"].update({A + k: v for k, v in ann.items()})
        return ing

    def _buffer(self, docs: list[dict]) -> dict | None:
        btps = [d for d in _kind(docs, "BackendTrafficPolicy") if "requestBuffer" in d["spec"]]
        return btps[0]["spec"]["requestBuffer"] if btps else None

    def test_the_nginx_default_needs_nothing(self):
        base = edge_host.render_ingress(self._ing(), "backlog")
        self.assertEqual(edge_host.render_ingress(self._ing(**{"proxy-body-size": "1m"}), "backlog"), base)
        self.assertIsNone(self._buffer(base))

    def test_a_larger_body_behind_the_waf_gets_a_route_buffer(self):
        # 2026-12-23: Coraza holds the WHOLE body in Envoy's 1 MiB buffer, so a WAF-on route
        # 413s above it; nginx passed up to proxy-body-size. A listener bufferLimit (!4354)
        # is dropped: every host shares one :443 Envoy listener. requestBuffer LimitOnly on
        # the route works (go.mdapi.ch: 5 MB 413 -> app). User: buffer = the nginx size.
        for size, want in (("16m", "16Mi"), ("2048k", "2Mi"), ("1500k", "1500Ki")):
            with self.subTest(size=size):
                docs = edge_host.render_ingress(self._ing(**{"proxy-body-size": size}), "backlog")
                self.assertEqual(self._buffer(docs), {"limit": want, "mode": "LimitOnly"})
                (btp,) = _kind(docs, "BackendTrafficPolicy")
                self.assertEqual(btp["spec"]["targetRefs"], [{"group": edge_host.GW, "kind": "HTTPRoute",
                                                              "name": "backlog-ui"}])
                self.assertEqual(btp["spec"]["mergeType"], "StrategicMerge")
                for ctp in _kind(docs, "ClientTrafficPolicy"):
                    self.assertEqual(ctp["spec"]["connection"], edge_host.EDGE_BUFFERS["connection"])

    def test_buffer_and_rate_limit_share_one_route_policy(self):
        # EG accepts ONE BackendTrafficPolicy per route (a second is refused, eg-poc 12-23)
        docs = edge_host.render_ingress(self._ing(**{"proxy-body-size": "10m", "limit-rpm": "20"}), "backlog")
        (btp,) = _kind(docs, "BackendTrafficPolicy")
        self.assertEqual(btp["spec"]["requestBuffer"]["limit"], "10Mi")
        self.assertEqual(btp["spec"]["rateLimit"]["local"]["rules"][0]["limit"]["requests"], 20)

    def test_an_unlimited_body_behind_the_waf_gets_the_fixed_cap(self):
        # The WAF buffers the whole body, so "unlimited" cannot be honoured. User decision
        # 2026-12-23 (SFTPGo WebDAV/HTTP uploads): a fixed 256 MiB route buffer; larger
        # public uploads get 413 (the LAN keeps nginx).
        docs = edge_host.render_ingress(self._ing(**{"proxy-body-size": "0"}), "backlog")
        self.assertEqual(self._buffer(docs), {"limit": "256Mi", "mode": "LimitOnly"})
        self.assertEqual(edge_host.MAX_BODY_BUFFER, 256 << 20)

    def test_a_body_larger_than_the_cap_gets_the_cap(self):
        # User decision 2026-12-23 (help.mdapi.ch, nginx 500m): 256 MiB is the ceiling for
        # every WAF route buffer, as for "unlimited"; 220m (webmail) stays as it is.
        for size, want in (("500m", "256Mi"), ("17g", "256Mi"), ("256m", "256Mi"), ("220m", "220Mi")):
            with self.subTest(size=size):
                docs = edge_host.render_ingress(self._ing(**{"proxy-body-size": size}), "backlog")
                self.assertEqual(self._buffer(docs), {"limit": want, "mode": "LimitOnly"})

    def test_no_waf_means_no_buffer(self):
        # WAF opt-out route, or a host whose WAF engine is off (rule 1900): bodies stream.
        off = self._ing(**{"proxy-body-size": "0", "enable-modsecurity": "false"})
        self.assertIsNone(self._buffer(edge_host.render_ingress(off, "backlog")))
        with unittest.mock.patch.object(edge_host, "waf_engine_off", return_value=frozenset({"backlog.mdapi.ch"})):
            for size in ("0", "64m"):
                with self.subTest(size=size):
                    self.assertIsNone(self._buffer(edge_host.render_ingress(self._ing(**{"proxy-body-size": size}),
                                                                            "backlog")))

    def test_the_engine_off_hosts_come_from_the_edge_waf(self):
        off = edge_host.waf_engine_off()
        self.assertIn("zot.mdapi.ch", off)
        self.assertIn("shop.mdapi.ch", off)
        self.assertNotIn("go.mdapi.ch", off)

    def test_a_body_size_below_one_mebibyte_gets_the_edge_default(self):
        # A route requestBuffer below the 1 MiB connection buffer does not cap the body
        # (eg-poc 2026-12-23: 256Ki limit, 300 KB POST 200, 2 MB 413). User decision
        # 2026-12-23 (o2-rum, nginx 256k): accept Envoy's 1 MiB there.
        base = edge_host.render_ingress(self._ing(), "backlog")
        for size in ("256k", "1000k", "512"):
            with self.subTest(size=size):
                self.assertEqual(edge_host.render_ingress(self._ing(**{"proxy-body-size": size}), "backlog"), base)

    def test_a_named_service_port_becomes_its_number(self):
        ing = self._ing()
        ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["port"] = {"name": "http"}
        docs = edge_host.render_ingress(ing, "backlog", ports={("backlog-ui", "http"): 3000})
        self.assertEqual(_kind(docs, "HTTPRoute")[0]["spec"]["rules"][0]["backendRefs"],
                         [{"name": "backlog-ui", "port": 3000}])

    def test_an_unknown_named_port_is_refused(self):
        ing = self._ing()
        ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["port"] = {"name": "web"}
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "backlog", ports={})
        self.assertIn("web", str(cm.exception))

    def test_backstage_resolves_from_its_bundle(self):
        text = edge_host.render_bundle("backstage", ["backstage"])
        route = _kind([d for d in yaml.safe_load_all(text) if d], "HTTPRoute")[0]
        self.assertEqual(route["spec"]["rules"][0]["backendRefs"], [{"name": "backstage", "port": 7007}])


class OneHostSeveralIngresses(unittest.TestCase):
    """zot.mdapi.ch: /v2 (registry, no auth) and / (UI, SSO) in one bundle."""

    def setUp(self):
        self.docs = [d for d in yaml.safe_load_all(edge_host.render_bundle("zot", ["zot", "zot-ui"])) if d]

    def test_one_listener_for_the_host(self):
        sets = _kind(self.docs, "ListenerSet")
        self.assertEqual([s["spec"]["listeners"][0]["hostname"] for s in sets], ["zot.mdapi.ch"])

    def test_one_route_per_ingress_on_that_listener(self):
        routes = {r["metadata"]["name"]: r for r in _kind(self.docs, "HTTPRoute")}
        self.assertEqual(sorted(routes), ["zot", "zot-ui"])
        for r in routes.values():
            self.assertEqual(r["spec"]["parentRefs"], [edge_host._ref("ListenerSet", "zot")])
        self.assertEqual(routes["zot"]["spec"]["rules"][0]["matches"],
                         [{"path": {"type": "PathPrefix", "value": "/v2"}}])

    def test_only_the_ui_is_behind_sso(self):
        self.assertEqual([p["spec"]["targetRefs"][0]["name"] for p in _kind(self.docs, "SecurityPolicy")],
                         ["zot-ui"])

    def test_an_alias_both_ingresses_carry_is_one_listener(self):
        # 2026-12-23: coiffuredreams (site + wp-login) both list www.coiffuredreams.ch;
        # the listener was emitted twice and the API server refused the ListenerSet
        # (ErrApplied: Duplicate value "www-coiffuredreams-ch").
        docs = [d for d in yaml.safe_load_all(edge_host.render_bundle(
            "coiffuredreams", ["coiffuredreams", "coiffuredreams-wp-login"])) if d]
        (ls,) = _kind(docs, "ListenerSet")
        names = [l["name"] for l in ls["spec"]["listeners"]]
        self.assertEqual(len(names), len(set(names)), names)
        self.assertEqual(sorted(l["hostname"] for l in ls["spec"]["listeners"]),
                         ["coiffuredreams.ch", "www.coiffuredreams.ch"])

    def test_listener_idle_is_the_longest_nginx_timeout(self):
        ctp = _kind(self.docs, "ClientTrafficPolicy")
        self.assertEqual([c["spec"]["timeout"]["http"]["streamIdleTimeout"] for c in ctp], ["600s"])

    def test_listing_only_part_of_the_host_is_still_refused(self):
        with self.assertRaises(edge_host.Unmappable):
            edge_host.render_bundle("zot", ["zot-ui"])


class RefusesWhatItCannotMap(unittest.TestCase):
    def _refused(self, mutate) -> str:
        ing = _sso(_ingress("backlog/ui-ing.yml", "backlog-ui"))
        mutate(ing)
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "backlog")
        return str(cm.exception)

    def test_unknown_annotation(self):
        msg = self._refused(lambda i: i["metadata"]["annotations"].update(
            {A + "configuration-snippet": "more_set_headers x;"}))
        self.assertIn("configuration-snippet", msg)

    def test_basic_auth(self):
        msg = self._refused(lambda i: i["metadata"]["annotations"].update({A + "auth-type": "basic"}))
        self.assertIn("auth-type", msg)

    def test_foreign_auth_url(self):
        msg = self._refused(lambda i: i["metadata"]["annotations"].update(
            {A + "auth-url": "http://elsewhere/auth"}))
        self.assertIn("auth-url", msg)

    def test_second_host(self):
        def two(i):  # a second host with DIFFERENT rules (identical ones map, see PermanentRedirects)
            other = copy.deepcopy(i["spec"]["rules"][0])
            other["host"] = "other.mdapi.ch"
            other["http"]["paths"][0]["path"] = "/elsewhere"
            i["spec"]["rules"].append(other)
        self.assertIn("host", self._refused(two))

    def test_unknown_response_header(self):
        msg = self._refused(lambda i: i["metadata"]["annotations"].update(
            {A + "auth-response-headers": "X-Secret"}))
        self.assertIn("X-Secret", msg)


class SourceAllowlists(unittest.TestCase):
    """whitelist-source-range -> a SecurityPolicy that denies every other peer (403, as nginx).

    eg-edge's Service is externalTrafficPolicy Local, so the peer Envoy sees is the
    client nginx's allowlist judged through the PROXY clone; no XFF is trusted.
    """

    def _k8s_mcp(self) -> dict:
        return _ingress("k8s-mcp/k8s-mcp-ing.yml", "k8s-mcp")

    def test_the_route_denies_all_but_the_listed_cidrs(self):
        sps = _kind(edge_host.render_ingress(self._k8s_mcp(), "k8s-mcp"), "SecurityPolicy")
        self.assertEqual(sps, [{
            "apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "SecurityPolicy",
            "metadata": {"name": "k8s-mcp"},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute",
                                     "name": "k8s-mcp"}],
                     "authorization": {"defaultAction": "Deny", "rules": [{
                         "name": "whitelist-source-range", "action": "Allow",
                         "principal": {"clientCIDRs": ["192.168.1.0/24", "192.168.164.3/32",
                                                       "10.8.0.5/32"]}}]}}}])

    def test_spaces_and_empty_items_are_ignored(self):
        ing = self._k8s_mcp()
        ing["metadata"]["annotations"][A + "whitelist-source-range"] = " 10.0.0.0/8 , ,192.0.2.1/32"
        sp = _kind(edge_host.render_ingress(ing, "k8s-mcp"), "SecurityPolicy")[0]
        self.assertEqual(sp["spec"]["authorization"]["rules"][0]["principal"]["clientCIDRs"],
                         ["10.0.0.0/8", "192.0.2.1/32"])

    def test_a_bad_cidr_is_refused(self):
        ing = self._k8s_mcp()
        ing["metadata"]["annotations"][A + "whitelist-source-range"] = "192.168.1.0/24,lan"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "k8s-mcp")
        self.assertIn("lan", str(cm.exception))

    def test_an_allowlist_with_sso_is_refused(self):
        ing = _sso(_ingress("backlog/ui-ing.yml", "backlog-ui"))
        ing["metadata"]["annotations"][A + "whitelist-source-range"] = "192.168.1.0/24"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "backlog")
        self.assertIn("whitelist-source-range", str(cm.exception))

    def test_no_allowlist_no_policy(self):
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        self.assertEqual(_kind(edge_host.render_ingress(ing, "kustodyan-mcp"), "SecurityPolicy"), [])


class ServerAliases(unittest.TestCase):
    """server-alias: one Ingress, one multi-SAN cert, several hostnames (mta-sts, autoconfig)."""

    def _mta_sts(self) -> list[dict]:
        return edge_host.render_ingress(_ingress("mail/mta-sts-ing.yml", "mta-sts"), "mail")

    def test_one_listener_per_name_all_on_the_ingress_cert(self):
        (ls,) = _kind(self._mta_sts(), "ListenerSet")
        names = [lst["hostname"] for lst in ls["spec"]["listeners"]]
        self.assertEqual(names, ["mta-sts.mdapi.ch", "mta-sts.tillo.ch", "mta-sts.coders.ch",
                                 "mta-sts.coiffuredreams.ch", "mta-sts.dellambrogio.ch",
                                 "mta-sts.lithia.eu", "mta-sts.envuassu.ch"])
        self.assertEqual({c["name"] for lst in ls["spec"]["listeners"]
                          for c in lst["tls"]["certificateRefs"]}, {"mta-sts-cert"})
        self.assertEqual(len({lst["name"] for lst in ls["spec"]["listeners"]}), 7)

    def test_the_route_serves_every_name(self):
        (route,) = _kind(self._mta_sts(), "HTTPRoute")
        self.assertEqual(route["spec"]["hostnames"][0], "mta-sts.mdapi.ch")
        self.assertEqual(len(route["spec"]["hostnames"]), 7)

    def test_the_main_listener_keeps_its_name(self):
        (ls,) = _kind(self._mta_sts(), "ListenerSet")
        self.assertEqual(ls["metadata"]["name"], "mta-sts")
        self.assertEqual(ls["spec"]["listeners"][0]["name"], "mta-sts")

    def test_an_alias_the_cert_does_not_cover_is_refused(self):
        ing = _ingress("mail/mta-sts-ing.yml", "mta-sts")
        ing["metadata"]["annotations"][A + "server-alias"] += ",mta-sts.example.org"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "mail")
        self.assertIn("mta-sts.example.org", str(cm.exception))

    def test_spaces_around_aliases_are_ignored(self):
        ing = _ingress("mail/mta-sts-ing.yml", "mta-sts")
        ing["metadata"]["annotations"][A + "server-alias"] = " mta-sts.tillo.ch , ,mta-sts.coders.ch "
        (route,) = _kind(edge_host.render_ingress(ing, "mail"), "HTTPRoute")
        self.assertEqual(route["spec"]["hostnames"],
                         ["mta-sts.mdapi.ch", "mta-sts.tillo.ch", "mta-sts.coders.ch"])

    def test_a_wildcard_alias_is_refused(self):
        ing = _ingress("mail/mta-sts-ing.yml", "mta-sts")
        ing["metadata"]["annotations"][A + "server-alias"] = "*.tillo.ch"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "mail")
        self.assertIn("*.tillo.ch", str(cm.exception))


class UpstreamConnectionAnnotations(unittest.TestCase):
    """meshcentral: proxy-http-version 1.1 is Envoy's upstream default (anything else is
    refused); upstream-keepalive-timeout -> the route's connectionIdleTimeout."""

    def _ing(self, **ann) -> dict:
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        ing["metadata"]["annotations"].update({A + k: v for k, v in ann.items()})
        return ing

    def _btps(self, ing: dict) -> list[dict]:
        return _kind(edge_host.render_ingress(ing, "kustodyan-mcp"), "BackendTrafficPolicy")

    def test_http_version_1_1_changes_nothing(self):
        self.assertEqual(edge_host.render_ingress(self._ing(**{"proxy-http-version": "1.1"}), "kustodyan-mcp"),
                         edge_host.render_ingress(self._ing(), "kustodyan-mcp"))

    def test_http_version_1_0_is_refused(self):
        with self.assertRaises(edge_host.Unmappable) as cm:
            self._btps(self._ing(**{"proxy-http-version": "1.0"}))
        self.assertIn("proxy-http-version", str(cm.exception))

    def test_backend_protocol_http_changes_nothing(self):
        # nameserver (nsadmin) spells out nginx's default; Envoy's upstream is plain HTTP too.
        for v in ("HTTP", "http"):
            with self.subTest(value=v):
                self.assertEqual(edge_host.render_ingress(self._ing(**{"backend-protocol": v}), "kustodyan-mcp"),
                                 edge_host.render_ingress(self._ing(), "kustodyan-mcp"))

    def test_backend_protocol_https_is_refused(self):
        # An HTTPS upstream needs a BackendTLSPolicy the tool does not write (rancher, harvester).
        with self.assertRaises(edge_host.Unmappable) as cm:
            self._btps(self._ing(**{"backend-protocol": "HTTPS"}))
        self.assertIn("backend-protocol", str(cm.exception))

    def test_keepalive_timeout_becomes_the_connection_idle_timeout(self):
        (btp,) = self._btps(self._ing(**{"upstream-keepalive-timeout": "600"}))
        self.assertEqual(btp["spec"]["timeout"], {"http": {"connectionIdleTimeout": "600s"}})
        self.assertEqual(btp["spec"]["mergeType"], "StrategicMerge")

    def test_keepalive_timeout_shares_the_one_policy_with_a_rate_limit(self):
        ing = _ingress("plex-auth/plex-auth-ing.yml", "plex-oidc-bridge")
        ing["metadata"]["annotations"][A + "upstream-keepalive-timeout"] = "30"
        (btp,) = _kind(edge_host.render_ingress(ing, "plex-auth"), "BackendTrafficPolicy")
        self.assertIn("rateLimit", btp["spec"])
        self.assertEqual(btp["spec"]["timeout"], {"http": {"connectionIdleTimeout": "30s"}})

    def test_a_keepalive_timeout_that_is_not_seconds_is_refused(self):
        for bad in ("0", "10m", "-1", "x"):
            with self.subTest(bad=bad), self.assertRaises(edge_host.Unmappable) as cm:
                self._btps(self._ing(**{"upstream-keepalive-timeout": bad}))
            self.assertIn("upstream-keepalive-timeout", str(cm.exception))


class SnippetPathDenies(unittest.TestCase):
    """logs.mdapi.ch: `if ($uri ~* "^/metrics(/|$)") { return 404; }` and
    `if ($request_uri ~* "^/rum/v[0-9]+/[^/]+/replay") { return 403; }` become a rule
    ahead of the backend that answers the status itself (HTTPRouteFilter directResponse).
    Proven on eg-poc 2026-12-23: Envoy decodes %6d, drops dot segments, merges slashes and
    the query before it matches; eg-edge keeps %2F (KeepUnchanged), so the $uri form also
    treats %2f as a slash, as nginx's decoded $uri does."""

    def _route(self, snippet: str) -> list[dict]:
        return edge_host.render_ingress(ConfigurationSnippetsMapLineByLine._ing(None, snippet), "backlog")

    def test_uri_segment_deny_becomes_a_first_rule_with_a_direct_response(self):
        docs = self._route('if ($uri ~* "^/metrics(/|$)") {\n  return 404;\n}\n')
        (route,) = _kind(docs, "HTTPRoute")
        first = route["spec"]["rules"][0]
        self.assertEqual(first["matches"], [{"path": {"type": "RegularExpression",
                                                      "value": "(?i)(/|%2f)+metrics((/|%2f).*)?"}}])
        self.assertEqual(first["filters"], [{"type": "ExtensionRef", "extensionRef": {
            "group": "gateway.envoyproxy.io", "kind": "HTTPRouteFilter", "name": "backlog-ui-404"}}])
        self.assertNotIn("backendRefs", first)
        self.assertIn("backendRefs", route["spec"]["rules"][1])
        (f,) = _kind(docs, "HTTPRouteFilter")
        self.assertEqual(f, {"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "HTTPRouteFilter",
                             "metadata": {"name": "backlog-ui-404"}, "spec": {"directResponse": {"statusCode": 404}}})

    def test_the_uri_regex_matches_what_nginx_denied(self):
        rx = re.compile(edge_host._deny_regex("uri", "/metrics(/|$)", "t").removeprefix("(?i)"), re.I)
        for path in ("/metrics", "/METRICS", "/metrics/", "/metrics/x", "/metrics%2F", "/%2fmetrics", "//metrics"):
            self.assertTrue(rx.fullmatch(path), path)
        for path in ("/metricsx", "/x/metrics", "/metrics;x", "/"):
            self.assertFalse(rx.fullmatch(path), path)

    def test_request_uri_prefix_deny_keeps_the_pattern_as_a_prefix(self):
        docs = self._route('if ($request_uri ~* "^/rum/v[0-9]+/[^/]+/replay") {\n  return 403;\n}\n')
        (route,) = _kind(docs, "HTTPRoute")
        self.assertEqual(route["spec"]["rules"][0]["matches"][0]["path"]["value"],
                         "(?i)/rum/v[0-9]+/[^/]+/replay.*")
        (f,) = _kind(docs, "HTTPRouteFilter")
        self.assertEqual(f["spec"], {"directResponse": {"statusCode": 403}})

    def test_patterns_outside_the_safe_shape_are_refused(self):
        for snippet in ('if ($uri ~* "^/a.b(/|$)") { return 404; }',
                        'if ($uri ~ "^/metrics(/|$)") { return 404; }',
                        'if ($request_uri ~* "^/a(b|c)") { return 403; }',
                        'if ($request_uri ~* "^/a$") { return 403; }',
                        'if ($uri ~* "^/metrics(/|$)") { return 301 /x; }',
                        'if ($host ~* "^x") { return 404; }'):
            with self.subTest(snippet=snippet), self.assertRaises(edge_host.Unmappable):
                self._route(snippet)


class ServerSnippetRedirects(unittest.TestCase):
    """cloud.mdapi.ch / cloud.envuassu.ch (infra-qwet.18): the server-snippet
    `location = /.well-known/caldav { return 301 https://$host/remote.php/dav/; }`
    (and carddav) becomes an Exact-path rule ahead of the backend that redirects on the
    same host. Any other server-snippet line is refused. Envoy keeps the query where
    nginx drops it, as for permanent-redirect (Gateway API cannot strip it)."""

    SNIPPET = ("location = /.well-known/caldav  { return 301 https://$host/remote.php/dav/; }\n"
               "location = /.well-known/carddav { return 301 https://$host/remote.php/dav/; }\n")

    def _ing(self, snippet: str) -> dict:
        ing = ConfigurationSnippetsMapLineByLine._ing(None, "")
        ing["metadata"]["annotations"].pop(edge_host.A + "configuration-snippet", None)
        ing["metadata"]["annotations"][edge_host.A + "server-snippet"] = snippet
        return ing

    def test_exact_location_returns_become_redirect_rules_before_the_backend(self):
        (route,) = _kind(edge_host.render_ingress(self._ing(self.SNIPPET), "backlog"), "HTTPRoute")
        rules = route["spec"]["rules"]
        for rule, path in zip(rules, ("/.well-known/caldav", "/.well-known/carddav")):
            self.assertEqual(rule["matches"], [{"path": {"type": "Exact", "value": path}}])
            self.assertEqual(rule["filters"], [{"type": "RequestRedirect", "requestRedirect": {
                "scheme": "https", "path": {"type": "ReplaceFullPath", "replaceFullPath": "/remote.php/dav/"},
                "statusCode": 301}}])
            self.assertNotIn("backendRefs", rule)
        self.assertIn("backendRefs", rules[2])

    def test_the_ingress_host_spelled_out_is_the_same_host(self):
        # cloud.envuassu.ch writes its own name instead of $host.
        ing = self._ing("location = /a { return 301 https://HOST/b; }")
        host = ing["spec"]["rules"][0]["host"]
        ing["metadata"]["annotations"][edge_host.A + "server-snippet"] = (
            f"location = /a {{ return 301 https://{host}/b; }}")
        (route,) = _kind(edge_host.render_ingress(ing, "backlog"), "HTTPRoute")
        self.assertNotIn("hostname", route["spec"]["rules"][0]["filters"][0]["requestRedirect"])

    def test_a_302_keeps_its_status(self):
        (route,) = _kind(edge_host.render_ingress(
            self._ing("location = /a { return 302 https://$host/b; }"), "backlog"), "HTTPRoute")
        self.assertEqual(route["spec"]["rules"][0]["filters"][0]["requestRedirect"]["statusCode"], 302)

    def test_anything_else_is_refused(self):
        for snippet in ("location /a { return 301 https://$host/b; }",
                        "location = /a { return 301 https://example.com/b; }",
                        "location = /a { return 301 /b; }",
                        "location = /a { return 404; }",
                        "location = /a { proxy_pass http://x; }",
                        "client_max_body_size 1m;",
                        "location = /a { return 301 https://$host/b?x=1; }"):
            with self.subTest(snippet=snippet), self.assertRaises(edge_host.Unmappable):
                edge_host.render_ingress(self._ing(snippet), "backlog")


class RateLimits(unittest.TestCase):
    """limit-rpm -> a per-client-IP local rate limit, merged into the Gateway's edge-buffers.

    nginx keys limit_req on the client address; EG's sourceCIDR Distinct does the
    same (checked 2026-12-22 on the PoC gateway: one client got 429 after its bucket,
    another kept 200). Envoy has no separate burst: the bucket holds limit-rpm, so
    limit-burst-multiplier only ever makes nginx looser, never Envoy.
    """

    def _plex(self) -> list[dict]:
        return edge_host.render_ingress(_ingress("plex-auth/plex-auth-ing.yml", "plex-oidc-bridge"), "plex-auth")

    def test_per_client_bucket_of_limit_rpm(self):
        (btp,) = _kind(self._plex(), "BackendTrafficPolicy")
        self.assertEqual(btp, {
            "apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "BackendTrafficPolicy",
            "metadata": {"name": "plex-oidc-bridge"},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute",
                                     "name": "plex-oidc-bridge"}],
                     "mergeType": "StrategicMerge",
                     "rateLimit": {"type": "Local", "local": {"rules": [{
                         "clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": "0.0.0.0/0"}}],
                         "limit": {"requests": 20, "unit": "Minute"}}]}}}})

    def test_no_limit_no_policy(self):
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        self.assertEqual(_kind(edge_host.render_ingress(ing, "kustodyan-mcp"), "BackendTrafficPolicy"), [])

    def test_a_limit_that_is_not_a_positive_number_is_refused(self):
        ing = _ingress("plex-auth/plex-auth-ing.yml", "plex-oidc-bridge")
        ing["metadata"]["annotations"][A + "limit-rpm"] = "0"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "plex-auth")
        self.assertIn("limit-rpm", str(cm.exception))

    def test_a_limit_with_a_unit_suffix_is_refused(self):
        # nginx takes a bare number; "20r" would otherwise crash int() unnamed.
        ing = _ingress("plex-auth/plex-auth-ing.yml", "plex-oidc-bridge")
        ing["metadata"]["annotations"][A + "limit-rpm"] = "20r"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "plex-auth")
        self.assertIn("20r", str(cm.exception))

    def test_other_limits_are_still_refused(self):
        ing = _ingress("plex-auth/plex-auth-ing.yml", "plex-oidc-bridge")
        ing["metadata"]["annotations"][A + "limit-rps"] = "5"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "plex-auth")
        self.assertIn("limit-rps", str(cm.exception))


class AccessLogOff(unittest.TestCase):
    """enable-access-log "false": nginx logs nothing for the host (rules.mdapi.ch: the
    URL is a bearer token). Envoy logs every request, so the host may move only if
    eg-edge's EnvoyProxy writes its lines with the path redacted."""

    def _rules(self) -> dict:
        return _ingress("mac-rules/lsrules-ing.yml", "lsrules")

    def test_a_host_the_edge_redacts_moves(self):
        docs = edge_host.render_ingress(self._rules(), "mac-rules")
        self.assertEqual([d["kind"] for d in docs], ["ListenerSet", "HTTPRoute", "EnvoyExtensionPolicy"])

    def test_a_host_the_edge_does_not_redact_is_refused(self):
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        ing["metadata"]["annotations"][A + "enable-access-log"] = "false"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "kustodyan-mcp")
        self.assertIn("kustodyan-mcp.mdapi.ch", str(cm.exception))

    def test_access_log_on_needs_nothing(self):
        ing = _ingress("kustodyan-mcp/kustodyan-mcp.yml", "kustodyan-mcp")
        plain = edge_host.render_ingress(ing, "kustodyan-mcp")
        ing["metadata"]["annotations"][A + "enable-access-log"] = "true"
        self.assertEqual(edge_host.render_ingress(ing, "kustodyan-mcp"), plain)

    def test_a_positive_match_that_keeps_the_path_is_not_redaction(self):
        # e.g. a future per-host format for home.mdapi.ch that still logs the path.
        # The full-path Route setting gets a POSITIVE home match; the redacted one stays rules.
        text = (ROOT / "eg-edge/edge.yml").read_text().replace(
            "\"!request.host.matches('(?i)^rules[.]mdapi[.]ch(:[0-9]+)?$')\"",
            "\"request.host.matches('(?i)^home[.]mdapi[.]ch(:[0-9]+)?$')\"", 1)
        self.assertIn("^home[.]", text)
        tmp = Path(tempfile.mkdtemp()) / "edge.yml"
        self.addCleanup(shutil.rmtree, tmp.parent)
        tmp.write_text(text)
        with unittest.mock.patch.object(edge_host, "EDGE_INSTALL", tmp):
            edge_host._redacted_host_patterns.cache_clear()
            self.addCleanup(edge_host._redacted_host_patterns.cache_clear)
            self.assertFalse(edge_host.path_redacted("home.mdapi.ch"))

    def test_the_redaction_is_read_from_the_edge_install(self):
        self.assertTrue(edge_host.path_redacted("rules.mdapi.ch"))
        self.assertTrue(edge_host.path_redacted("RULES.mdapi.ch"))
        self.assertFalse(edge_host.path_redacted("home.mdapi.ch"))


class SnippetHeaderStrips(unittest.TestCase):
    """wave 5: header lines in a configuration-snippet become Gateway API header
    filters (one RequestHeaderModifier / ResponseHeaderModifier per rule, as the API
    allows only one of each)."""

    def _rule(self, snippet: str, response_headers: str | None = None) -> dict:
        ing = ConfigurationSnippetsMapLineByLine._ing(None, snippet)
        if response_headers:
            _sso(ing, response_headers=response_headers)
        (route,) = _kind(edge_host.render_ingress(ing, "backlog"), "HTTPRoute")
        return route["spec"]["rules"][0]

    def test_more_clear_input_headers_removes_the_request_header(self):
        rule = self._rule('more_clear_input_headers "x-litellm-customer-id";\n'
                          'more_clear_input_headers "X-OpenWebUI-User-Email";\n')
        self.assertEqual(rule["filters"], [{"type": "RequestHeaderModifier", "requestHeaderModifier": {
            "remove": ["x-litellm-customer-id", "X-OpenWebUI-User-Email"]}}])
        self.assertIn("backendRefs", rule)

    def test_proxy_hide_header_removes_the_response_header(self):
        rule = self._rule("proxy_hide_header X-Powered-By;\n")
        self.assertEqual(rule["filters"], [{"type": "ResponseHeaderModifier", "responseHeaderModifier": {
            "remove": ["X-Powered-By"]}}])

    def test_an_authorization_strip_shares_the_one_request_modifier(self):
        rule = self._rule('more_clear_input_headers "x-a";', response_headers="Authorization")
        mods = [f for f in rule["filters"] if f["type"] == "RequestHeaderModifier"]
        self.assertEqual(mods, [{"type": "RequestHeaderModifier",
                                 "requestHeaderModifier": {"remove": ["Authorization", "x-a"]}}])

    def test_header_lines_add_no_lua(self):
        ing = ConfigurationSnippetsMapLineByLine._ing(None, "proxy_hide_header X-Powered-By;")
        (eep,) = _kind(edge_host.render_ingress(ing, "backlog"), "EnvoyExtensionPolicy")
        self.assertEqual([x["inline"] for x in eep["spec"]["lua"]], [edge_host.FRAME_GUARD])

    def test_a_malformed_header_line_is_refused(self):
        for line in ('more_clear_input_headers "x-a" "x-b";', "more_clear_input_headers x-*;",
                     "proxy_hide_header;", 'proxy_hide_header "X-Powered-By"'):
            with self.subTest(line=line), self.assertRaises(edge_host.Unmappable) as cm:
                self._rule(line)
            self.assertIn(line.strip(), str(cm.exception))

    def test_the_moved_litellm_and_seerr_routes_strip_what_their_ingress_strips(self):
        for bundle, name, kind, key in (("litellm", "litellm", "RequestHeaderModifier", "requestHeaderModifier"),
                                        ("tv", "seerr", "ResponseHeaderModifier", "responseHeaderModifier")):
            ing = edge_host._bundle_ingresses(bundle)[name]
            (route,) = [r for r in _kind(edge_host.render_ingress(ing, bundle), "HTTPRoute")]
            snippet = ing["metadata"]["annotations"][A + "configuration-snippet"]
            want = re.findall(r'(?:more_clear_input_headers "|proxy_hide_header )([A-Za-z0-9-]+)', snippet)
            for rule in route["spec"]["rules"]:
                with self.subTest(route=name):
                    (mod,) = [f for f in rule["filters"] if f["type"] == kind]
                    self.assertEqual(mod[key]["remove"], want)


RUM_BLOCK = """proxy_set_header Accept-Encoding $rum_accept_encoding;
sub_filter_types text/html;
sub_filter_once on;
sub_filter '</head>' '<script defer src="https://rum.mdapi.ch/rum.js"></script></head>';
"""


class RumInjectionAndFrameGuardOptOut(unittest.TestCase):
    """wave 5: nginx's RUM block (the four lines, together) becomes the RUM Lua, and
    set $edge_frame_guard "off"; drops the frame-guard Lua (the app owns its framing)."""

    def _luas(self, snippet: str) -> list[str]:
        return ConfigurationSnippetsMapLineByLine._luas(None, ConfigurationSnippetsMapLineByLine._ing(None, snippet))

    def test_the_rum_block_becomes_the_rum_lua(self):
        self.assertEqual(self._luas(RUM_BLOCK), [edge_host.FRAME_GUARD, edge_host.RUM])

    def test_rum_with_the_cookie_flag_keeps_both(self):
        self.assertEqual(self._luas(RUM_BLOCK + "proxy_cookie_flags ~ secure;\n"),
                         [edge_host.FRAME_GUARD, edge_host.RUM, edge_host.SECURE_COOKIES])

    def test_a_partial_rum_block_is_refused(self):
        lines = RUM_BLOCK.splitlines()
        for i in range(len(lines)):
            partial = "\n".join(lines[:i] + lines[i + 1:])
            with self.subTest(missing=lines[i]), self.assertRaises(edge_host.Unmappable) as cm:
                self._luas(partial)
            self.assertIn("RUM", str(cm.exception))

    def test_frame_guard_off_alone_needs_no_extension_policy(self):
        ing = ConfigurationSnippetsMapLineByLine._ing(None, 'set $edge_frame_guard "off";\n')
        self.assertEqual(_kind(edge_host.render_ingress(ing, "backlog"), "EnvoyExtensionPolicy"), [])

    def test_frame_guard_off_on_a_waf_opt_out_with_nothing_else_is_refused(self):
        ing = ConfigurationSnippetsMapLineByLine._ing(None, 'set $edge_frame_guard "off";\n',
                                                      **{"enable-modsecurity": "false"})
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "backlog")
        self.assertIn("frame", str(cm.exception))

    def test_frame_guard_off_with_rum_keeps_only_rum(self):
        self.assertEqual(self._luas('set $edge_frame_guard "off";\n' + RUM_BLOCK), [edge_host.RUM])

    def test_the_rum_lua_does_what_nginx_did(self):
        lua = edge_host.RUM
        # map $http_accept $rum_accept_encoding: a navigation loses Accept-Encoding
        self.assertIn('string.find(string.lower(accept), "text/html", 1, true)', lua)
        self.assertIn('h:remove("accept-encoding")', lua)
        # sub_filter_types text/html, no rewrite of a compressed body, first </head> only
        self.assertIn('string.find(string.lower(ct), "text/html", 1, true)', lua)
        self.assertIn('h:get("content-encoding") ~= nil', lua)
        self.assertIn('string.find(string.lower(b), "</head>", 1, true)', lua)
        self.assertIn('<script defer src="https://rum.mdapi.ch/rum.js"></script>', lua)
        # a body past the cap is passed untouched instead of overflowing the buffer
        self.assertIn(f"> {edge_host.RUM_MAX_BYTES}", lua)
        self.assertLess(edge_host.RUM_MAX_BYTES, 1 << 20)

    def test_every_moved_route_whose_ingress_injects_rum_carries_the_lua(self):
        seen = 0
        for bundle in edge_host.load_hosts():
            docs = _docs(f"{bundle}/edge.yml")
            found = edge_host._bundle_ingresses(bundle)
            luas = {r["name"]: [x.get("inline") for x in d["spec"].get("lua", [])]
                    for d in _kind(docs, "EnvoyExtensionPolicy") for r in d["spec"]["targetRefs"]}
            for route in _kind(docs, "HTTPRoute"):
                n = route["metadata"]["name"]
                snippet = (found[n]["metadata"].get("annotations") or {}).get(A + "configuration-snippet", "")
                if "$rum_accept_encoding" in snippet:
                    seen += 1
                    with self.subTest(bundle=bundle, route=n):
                        self.assertIn(edge_host.RUM, luas.get(n, []))
        self.assertGreater(seen, 0)  # a vacuous pass would hide a lost mapping


GRAFANA_BLOCK = """set $grafana_login "";
if ($cookie_grafana_session = "") { set $grafana_login "1"; }
if ($uri ~ "^/(login|logout|public/|api/|avatar/)") { set $grafana_login ""; }
if ($grafana_login = "1") { return 302 /login?redirectTo=$escaped_request_uri; }
"""


class GrafanaLoginRedirect(unittest.TestCase):
    """grafana.mdapi.ch: nginx sent a browser without a grafana_session cookie to Grafana's
    own /login before oauth2-proxy (rewrite phase before auth_request); eg-edge runs Lua
    before ext_authz, so the GRAFANA_LOGIN Lua keeps that order. Proven on eg-poc
    2026-12-23 against nginx's Location for /, /d/abc?orgId=1&from=now-1h, /Login,
    /loginx, /api/health, /%6cogin and an empty cookie."""

    def _luas(self, snippet: str) -> list[str]:
        return ConfigurationSnippetsMapLineByLine._luas(None, ConfigurationSnippetsMapLineByLine._ing(None, snippet))

    def test_the_block_becomes_the_grafana_login_lua(self):
        self.assertEqual(self._luas(GRAFANA_BLOCK), [edge_host.FRAME_GUARD, edge_host.GRAFANA_LOGIN])

    def test_a_partial_block_is_refused(self):
        lines = GRAFANA_BLOCK.splitlines()
        for i in range(len(lines)):
            with self.subTest(missing=lines[i]), self.assertRaises(edge_host.Unmappable) as cm:
                self._luas("\n".join(lines[:i] + lines[i + 1:]))
            self.assertIn("grafana", str(cm.exception).lower())

    def test_the_lua_does_what_nginx_did(self):
        lua = edge_host.GRAFANA_LOGIN
        for rx in ('"^/login"', '"^/logout"', '"^/public/"', '"^/api/"', '"^/avatar/"'):
            self.assertIn(rx, lua)
        self.assertIn('name == "grafana_session" then return value ~= ""', lua)
        self.assertIn('string.gsub(path, "[^%w%-%._~]"', lua)  # set_escape_uri of the raw URI
        self.assertIn('"/login?redirectTo="', lua)
        self.assertIn('[":status"] = "302"', lua)

    def test_the_moved_grafana_route_carries_it(self):
        ing = edge_host._bundle_ingresses("monitoring-grafana")["grafana"]
        (eep,) = _kind(edge_host.render_ingress(ing, "monitoring"), "EnvoyExtensionPolicy")
        self.assertIn(edge_host.GRAFANA_LOGIN, [x["inline"] for x in eep["spec"]["lua"]])


class TemporalRedirects(unittest.TestCase):
    """dellambrogio.*: temporal-redirect -> 302, the same shape as permanent-redirect."""

    def test_temporal_redirect_is_a_302_to_the_target(self):
        ing = _ingress("dellambrogio/dellambrogio-ing.yml", "dellambrogio")
        (route,) = _kind(edge_host.render_ingress(ing, "dellambrogio"), "HTTPRoute")
        for rule in route["spec"]["rules"]:
            self.assertNotIn("backendRefs", rule)
            self.assertEqual(rule["filters"], [{"type": "RequestRedirect", "requestRedirect": {
                "scheme": "https", "hostname": "start.mdapi.ch",
                "path": {"type": "ReplaceFullPath", "replaceFullPath": "/request/"}, "statusCode": 302}}])

    def test_both_redirects_on_one_ingress_are_refused(self):
        ing = _ingress("dellambrogio/dellambrogio-ing.yml", "dellambrogio")
        ing["metadata"]["annotations"][A + "permanent-redirect"] = "https://mdapi.ch"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "dellambrogio")
        self.assertIn("redirect", str(cm.exception))

    def test_a_bad_temporal_target_names_the_annotation(self):
        ing = _ingress("dellambrogio/dellambrogio-ing.yml", "dellambrogio")
        ing["metadata"]["annotations"][A + "temporal-redirect"] = "http://start.mdapi.ch"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "dellambrogio")
        self.assertIn("temporal-redirect", str(cm.exception))


class PermanentRedirects(unittest.TestCase):
    """mdapi.org: one Ingress, two hosts with identical rules, permanent-redirect to
    https://mdapi.ch. nginx answers 301 without touching the (nonexistent) backend."""

    def _org(self) -> list[dict]:
        return edge_host.render_ingress(_ingress("mdapiorg/mdapiorg-ing.yml", "mdapiorg"), "mdapiorg")

    def test_one_listener_per_rule_host_on_the_ingress_cert(self):
        (ls,) = _kind(self._org(), "ListenerSet")
        self.assertEqual([(lst["name"], lst["hostname"]) for lst in ls["spec"]["listeners"]],
                         [("mdapi", "mdapi.org"), ("wildcard-mdapi-org", "*.mdapi.org")])
        self.assertEqual({c["name"] for lst in ls["spec"]["listeners"]
                          for c in lst["tls"]["certificateRefs"]}, {"mdapiorg-cert"})

    def test_the_route_redirects_every_name_and_has_no_backend(self):
        (route,) = _kind(self._org(), "HTTPRoute")
        self.assertEqual(route["spec"]["hostnames"], ["mdapi.org", "*.mdapi.org"])
        (rule,) = route["spec"]["rules"]
        self.assertNotIn("backendRefs", rule)
        self.assertEqual(rule["filters"], [{"type": "RequestRedirect", "requestRedirect": {
            "scheme": "https", "hostname": "mdapi.ch",
            "path": {"type": "ReplaceFullPath", "replaceFullPath": "/"}, "statusCode": 301}}])

    def test_a_redirect_target_path_is_kept(self):
        ing = _ingress("mdapiorg/mdapiorg-ing.yml", "mdapiorg")
        ing["metadata"]["annotations"][A + "permanent-redirect"] = "https://mdapi.ch/landing"
        (route,) = _kind(edge_host.render_ingress(ing, "mdapiorg"), "HTTPRoute")
        self.assertEqual(route["spec"]["rules"][0]["filters"][0]["requestRedirect"]["path"]["replaceFullPath"],
                         "/landing")

    def test_a_non_https_or_relative_target_is_refused(self):
        for target in ("http://mdapi.ch", "/elsewhere", "https://mdapi.ch/a?b=1"):
            ing = _ingress("mdapiorg/mdapiorg-ing.yml", "mdapiorg")
            ing["metadata"]["annotations"][A + "permanent-redirect"] = target
            with self.subTest(target=target), self.assertRaises(edge_host.Unmappable) as cm:
                edge_host.render_ingress(ing, "mdapiorg")
            self.assertIn("permanent-redirect", str(cm.exception))

    def test_rules_that_differ_are_still_refused(self):
        ing = _ingress("mdapiorg/mdapiorg-ing.yml", "mdapiorg")
        ing["spec"]["rules"][1]["http"]["paths"][0]["path"] = "/other"
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_ingress(ing, "mdapiorg")
        self.assertIn("host", str(cm.exception))


class OneHostSplitAcrossRules(unittest.TestCase):
    """windmill.mdapi.ch: the chart writes one rule for /ws/ + /ws_debug/ (windmill-extra)
    and a second rule for / (windmill-app), both on the same host. nginx serves them
    as one server block, so the route gets every path once, under one hostname."""

    def _ing(self) -> dict:
        ing = _ingress("mdapiorg/mdapiorg-ing.yml", "mdapiorg")
        ing["metadata"]["annotations"] = {}
        ing["spec"]["rules"] = [
            {"host": "a.mdapi.org", "http": {"paths": [
                {"path": "/ws/", "pathType": "Prefix",
                 "backend": {"service": {"name": "extra", "port": {"number": 3000}}}}]}},
            {"host": "a.mdapi.org", "http": {"paths": [
                {"path": "/", "pathType": "Prefix",
                 "backend": {"service": {"name": "app", "port": {"number": 8000}}}}]}}]
        ing["spec"]["tls"] = [{"hosts": ["a.mdapi.org"], "secretName": "a-cert"}]
        return ing

    def test_the_paths_of_every_rule_land_in_one_route(self):
        docs = edge_host.render_ingress(self._ing(), "mdapiorg")
        (route,) = _kind(docs, "HTTPRoute")
        self.assertEqual(route["spec"]["hostnames"], ["a.mdapi.org"])
        self.assertEqual([(r.get("matches"), r["backendRefs"]) for r in route["spec"]["rules"]], [
            ([{"path": {"type": "PathPrefix", "value": "/ws/"}}], [{"name": "extra", "port": 3000}]),
            (None, [{"name": "app", "port": 8000}])])
        (ls,) = _kind(docs, "ListenerSet")
        self.assertEqual([lst["hostname"] for lst in ls["spec"]["listeners"]], ["a.mdapi.org"])

    def test_a_second_host_with_other_paths_is_still_refused(self):
        ing = self._ing()
        ing["spec"]["rules"][1]["host"] = "b.mdapi.org"
        with self.assertRaises(edge_host.Unmappable):
            edge_host.render_ingress(ing, "mdapiorg")


class OneHostOneIngress(unittest.TestCase):
    def test_a_host_shared_with_an_unlisted_ingress_is_refused(self):
        # zot.mdapi.ch: the registry and zot-ui Ingresses split one host by path;
        # moving one would take the whole host off nginx and drop the other's paths.
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_bundle("zot", ["zot-ui"])
        self.assertIn("zot.mdapi.ch", str(cm.exception))

    def test_a_host_shared_with_another_bundle_is_refused(self):
        # start.mdapi.ch: portal/portal and dellambrogio/start-request.
        with self.assertRaises(edge_host.Unmappable) as cm:
            edge_host.render_bundle("portal", ["portal"])
        self.assertIn("start.mdapi.ch", str(cm.exception))


    def test_a_second_rule_host_served_elsewhere_is_refused(self):
        # mdapi.org's second host (*.mdapi.org) must also be served by no other Ingress.
        repo = dict(edge_host._hosts_in_repo())
        repo["*.mdapi.org"] = ["mdapiorg/mdapiorg", "elsewhere/other"]
        with unittest.mock.patch.object(edge_host, "_hosts_in_repo", return_value=repo):
            with self.assertRaises(edge_host.Unmappable) as cm:
                edge_host.render_bundle("mdapiorg", ["mdapiorg"])
        self.assertIn("*.mdapi.org", str(cm.exception))


## start.mdapi.ch: portal/portal serves / (and holds the certificate),
## dellambrogio/start-request serves /request with no TLS of its own.
SHARED = {"portal": ["portal"], "dellambrogio": ["dellambrogio", "start-request"]}
START_SELECTOR = {"namespaces": {"from": "Selector", "selector": {"matchExpressions": [
    {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["dellambrogio", "portal"]}]}}}


def _rendered(bundle: str, listed: dict = SHARED) -> list[dict]:
    return [d for d in yaml.safe_load_all(edge_host.render_bundle(bundle, listed[bundle], listed)) if d]


def _listener(docs: list[dict], host: str) -> list[dict]:
    return [lst for ls in _kind(docs, "ListenerSet") for lst in ls["spec"]["listeners"] if lst["hostname"] == host]


class SharedHostAcrossBundles(unittest.TestCase):
    def test_the_bundle_holding_the_certificate_owns_the_listener_and_admits_the_others(self):
        (lst,) = _listener(_rendered("portal"), "start.mdapi.ch")
        self.assertEqual(lst["tls"]["certificateRefs"][0]["name"], "portal-tls")
        self.assertEqual(lst["allowedRoutes"], START_SELECTOR)

    def test_the_owner_route_attaches_in_its_own_namespace(self):
        (route,) = [r for r in _kind(_rendered("portal"), "HTTPRoute") if r["metadata"]["name"] == "portal"]
        self.assertEqual(route["spec"]["parentRefs"], [edge_host._ref("ListenerSet", "start")])

    def test_another_bundle_attaches_its_route_to_the_owner_listener(self):
        docs = _rendered("dellambrogio")
        self.assertEqual(_listener(docs, "start.mdapi.ch"), [])
        (route,) = [r for r in _kind(docs, "HTTPRoute") if r["metadata"]["name"] == "start-request"]
        self.assertEqual(route["spec"]["parentRefs"],
                         [{**edge_host._ref("ListenerSet", "start"), "namespace": "portal"}])
        self.assertEqual(route["spec"]["hostnames"], ["start.mdapi.ch"])

    def test_a_host_nobody_shares_keeps_same_namespace_routes(self):
        (lst,) = _listener(_rendered("dellambrogio"), "dellambrogio.ch")
        self.assertEqual(lst["allowedRoutes"], {"namespaces": {"from": "Same"}})

    def test_the_owner_listener_timeout_covers_the_attached_routes(self):
        found = edge_host._bundle_ingresses

        def slow(bundle):
            out = copy.deepcopy(found(bundle))
            if "start-request" in out:
                out["start-request"]["metadata"]["annotations"][A + "proxy-read-timeout"] = "3600"
            return out
        with unittest.mock.patch.object(edge_host, "_bundle_ingresses", side_effect=slow):
            docs = _rendered("portal")
        (ctp,) = _kind(docs, "ClientTrafficPolicy")
        self.assertEqual(ctp["spec"]["timeout"]["http"]["streamIdleTimeout"], "3600s")
        self.assertEqual(ctp["spec"]["targetRefs"], [edge_host._ref("ListenerSet", "start")])

    def test_a_shared_host_without_one_certificate_holder_is_refused(self):
        found = edge_host._bundle_ingresses

        def bare(bundle):
            out = copy.deepcopy(found(bundle))
            out.get("portal", {}).get("spec", {}).pop("tls", None)
            return out
        with unittest.mock.patch.object(edge_host, "_bundle_ingresses", side_effect=bare):
            for bundle in SHARED:
                with self.subTest(bundle=bundle), self.assertRaises(edge_host.Unmappable) as cm:
                    _rendered(bundle)
                self.assertIn("start.mdapi.ch", str(cm.exception))


## mdapi.ch: showcase/showcase serves www.mdapi.ch with mdapi.ch as its second rule
## (and holds both certificates); webtunnel-bridge serves mdapi.ch/api/v1/proxy.
APEX = {"showcase": ["showcase"], "webtunnel-bridge": ["webtunnel-bridge"]}


class SharedHostOnASecondName(unittest.TestCase):
    def test_the_owner_admits_the_sharer_on_the_shared_name(self):
        (lst,) = _listener(_rendered("showcase", APEX), "mdapi.ch")
        self.assertEqual(lst["tls"]["certificateRefs"][0]["name"], "mdapi-cert")
        self.assertEqual(lst["allowedRoutes"]["namespaces"]["selector"]["matchExpressions"][0]["values"],
                         ["showcase", "webtunnel-bridge"])

    def test_the_sharer_attaches_to_the_owner_listenerset(self):
        docs = _rendered("webtunnel-bridge", APEX)
        self.assertEqual(_kind(docs, "ListenerSet"), [])
        (route,) = _kind(docs, "HTTPRoute")
        self.assertEqual(route["spec"]["parentRefs"],
                         [{**edge_host._ref("ListenerSet", "www"), "namespace": "showcase"}])
        self.assertEqual(route["spec"]["hostnames"], ["mdapi.ch"])

    def test_the_owner_listener_keeps_the_sharer_day_long_stream(self):
        (ctp,) = _kind(_rendered("showcase", APEX), "ClientTrafficPolicy")
        self.assertEqual(ctp["spec"]["timeout"]["http"]["streamIdleTimeout"], "86400s")


class SnippetForwardedForFromPeer(unittest.TestCase):
    def test_the_client_never_chooses_its_x_forwarded_for(self):
        # webtunnel-bridge: nginx sends $remote_addr alone; Envoy appends the peer to the
        # client's header, whose first value the bridge reads (eg-poc 2026-12-24: the Lua
        # turned "6.6.6.6,<peer>" into "<peer>").
        snip = edge_host._snippet({"configuration-snippet": "proxy_set_header X-Forwarded-For $remote_addr;\n"}, "x")
        self.assertEqual(snip.luas, [edge_host.XFF_FROM_PEER])
        self.assertIn('replace("x-forwarded-for"', edge_host.XFF_FROM_PEER)

    def test_the_bridge_route_carries_it(self):
        (eep,) = _kind(_rendered("webtunnel-bridge", APEX), "EnvoyExtensionPolicy")
        self.assertIn(edge_host.XFF_FROM_PEER, [x["inline"] for x in eep["spec"]["lua"]])


class FleetLabel(unittest.TestCase):
    def test_inserted_once(self):
        src = "defaultNamespace: x\nnamespaceLabels:\n  cd.mdapi.ch: fleet\nhelm:\n  maxHistory: 5\n"
        once = edge_host.admit(src)
        self.assertEqual(yaml.safe_load(once)["namespaceLabels"]["edge.mdapi.ch/listeners"], "true")
        self.assertEqual(edge_host.admit(once), once)

    def test_without_labels_block(self):
        out = edge_host.admit("defaultNamespace: x\n")
        self.assertEqual(yaml.safe_load(out)["namespaceLabels"], {"edge.mdapi.ch/listeners": "true"})


class NamespaceManifestLabel(unittest.TestCase):
    """A bundle shipping its own Namespace takes the label on that object (infra-wbq54)."""

    NS = ("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n  ## keep me\n"
          "  labels:\n    pod-security.kubernetes.io/enforce: baseline\n")

    def test_added_to_existing_labels_and_idempotent(self):
        once = edge_host.admit_namespace(self.NS)
        labels = yaml.safe_load(once)["metadata"]["labels"]
        self.assertEqual(labels, {"pod-security.kubernetes.io/enforce": "baseline", edge_host.LABEL: "true"})
        self.assertIn("## keep me", once)
        self.assertEqual(edge_host.admit_namespace(once), once)

    def test_labels_block_created_when_absent(self):
        out = edge_host.admit_namespace("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n")
        self.assertEqual(yaml.safe_load(out)["metadata"], {"name": "x", "labels": {edge_host.LABEL: "true"}})


class CommandLine(unittest.TestCase):
    """main() against a throwaway tree holding one bundle."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "tools").mkdir()
        shutil.copytree(ROOT / "backlog", self.tmp / "backlog")
        # one bundle: drop nested bundles (backlog/dolt-export since 2026-12-23), whose own
        # namespaceLabels would otherwise be the siblings these tests reason about
        for nested in {f.parent for f in (self.tmp / "backlog").glob("*/fleet.y*ml")}:
            shutil.rmtree(nested)
        (self.tmp / "tools/edge_hosts.yml").write_text("backlog:\n  - backlog-ui\n")
        (self.tmp / "oauth2-proxy/edge-grants").mkdir(parents=True)
        (self.tmp / "backlog/edge.yml").unlink()
        fleet = self.tmp / "backlog/fleet.yaml"
        fleet.write_text(fleet.read_text().replace("edge.mdapi.ch/listeners", "x.example/unrelated"))
        patches = [unittest.mock.patch.object(edge_host, "ROOT", self.tmp),
                   unittest.mock.patch.object(edge_host, "HOSTS", self.tmp / "tools/edge_hosts.yml"),
                   unittest.mock.patch.object(edge_host, "GRANTS", self.tmp / "oauth2-proxy/edge-grants/grants.yml")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp)

    def _run(self, *argv) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return edge_host.main(list(argv))

    def test_check_reports_stale_and_writes_nothing(self):
        self.assertEqual(self._run("--check"), 1)
        self.assertFalse((self.tmp / "backlog/edge.yml").exists())

    def test_every_bundle_labelling_the_namespace_is_admitted(self):
        # Fleet resets a namespace's labels to each bundle's own list, so bundles
        # sharing it must agree (tests/test_namespace_labels_agree_across_bundles.py).
        for name, labels in (("labelled", "namespaceLabels:\n  cd.mdapi.ch: fleet\n"), ("bare", "")):
            (self.tmp / name).mkdir()
            (self.tmp / name / "fleet.yaml").write_text(f"defaultNamespace: backlog\n{labels}")
        (self.tmp / "spelled").mkdir()
        (self.tmp / "spelled/fleet.yml").write_text("defaultNamespace: backlog\nnamespaceLabels:\n  a: b\n")
        (self.tmp / "other").mkdir()
        (self.tmp / "other/fleet.yaml").write_text("defaultNamespace: elsewhere\nnamespaceLabels:\n  a: b\n")
        self._run()
        self.assertIn(edge_host.LABEL, (self.tmp / "labelled/fleet.yaml").read_text())
        self.assertIn(edge_host.LABEL, (self.tmp / "spelled/fleet.yml").read_text())
        self.assertEqual((self.tmp / "bare/fleet.yaml").read_text(), "defaultNamespace: backlog\n")
        self.assertNotIn(edge_host.LABEL, (self.tmp / "other/fleet.yaml").read_text())

    def test_a_host_bundle_without_labels_copies_its_siblings(self):
        # kagent-mdapi declares none; kagent-crds labels the namespace. The host
        # bundle must declare the same list (test_edge_hosts, labels agreement).
        fleet = self.tmp / "backlog/fleet.yaml"
        text = fleet.read_text()
        block = text[text.index("namespaceLabels:"):text.index("dependsOn:")]
        fleet.write_text(text.replace(block, ""))
        (self.tmp / "sibling").mkdir()
        (self.tmp / "sibling/fleet.yaml").write_text("defaultNamespace: backlog\n" + block)
        self._run()
        host = yaml.safe_load(fleet.read_text())["namespaceLabels"]
        sib = yaml.safe_load((self.tmp / "sibling/fleet.yaml").read_text())["namespaceLabels"]
        self.assertEqual(host, sib)
        self.assertEqual(host[edge_host.LABEL], "true")

    def test_a_bundle_shipping_its_namespace_is_labelled_there_not_in_fleet_yaml(self):
        # namespaceLabels beside a shipped Namespace = Fleet claims it twice: bundle
        # Modified "not owned by us", PSA labels stripped (rum-assets, infra-wbq54).
        fleet = self.tmp / "backlog/fleet.yaml"
        text = fleet.read_text()
        fleet.write_text(text.replace(text[text.index("namespaceLabels:"):text.index("dependsOn:")], ""))
        ns = self.tmp / "backlog/backlog-ns.yml"
        ns.write_text("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: backlog\n  labels:\n    a: b\n")
        before = fleet.read_text()
        self.assertEqual(self._run(), 0)
        self.assertEqual(fleet.read_text(), before)
        self.assertEqual(yaml.safe_load(ns.read_text())["metadata"]["labels"], {"a": "b", edge_host.LABEL: "true"})
        self.assertEqual(self._run("--check"), 0)

    def test_a_bundle_spelled_fleet_yml_is_moved_and_admitted(self):
        # fulcio, ctlog-mdapi, tuf and shortlinks carry fleet.yml, not fleet.yaml.
        (self.tmp / "backlog/fleet.yaml").rename(self.tmp / "backlog/fleet.yml")
        self.assertEqual(self._run(), 0)
        self.assertTrue((self.tmp / "backlog/edge.yml").exists())
        self.assertFalse((self.tmp / "backlog/fleet.yaml").exists())
        spec = yaml.safe_load((self.tmp / "backlog/fleet.yml").read_text())
        self.assertEqual(spec["namespaceLabels"][edge_host.LABEL], "true")
        self.assertEqual(self._run("--check"), 0)

    def test_write_then_check_is_clean(self):
        self.assertEqual(self._run(), 0)
        self.assertEqual((self.tmp / "backlog/edge.yml").read_text(), (ROOT / "backlog/edge.yml").read_text())
        self.assertIn('edge.mdapi.ch/listeners: "true"', (self.tmp / "backlog/fleet.yaml").read_text())
        grants = _docs_at(self.tmp / "oauth2-proxy/edge-grants/grants.yml")
        self.assertEqual([g["metadata"]["name"] for g in grants], ["edge-backlog"])
        self.assertEqual(self._run("--check"), 0)
        self.assertEqual(edge_host.plan(), {})


class GeneratedFilesAreFresh(unittest.TestCase):
    def test_every_listed_bundle_renders_to_its_file(self):
        hosts = edge_host.load_hosts()
        self.assertIn("backlog", hosts)
        for bundle in hosts:
            with self.subTest(bundle=bundle):
                self.assertEqual((ROOT / bundle / "edge.yml").read_text(),
                                 edge_host.render_bundle(bundle, hosts[bundle], hosts),
                                 "stale: run tools/edge_host.py")


if __name__ == "__main__":
    unittest.main()
