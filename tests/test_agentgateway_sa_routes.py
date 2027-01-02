"""The jump seat reaches MCP with its pod's own short-lived token, not a static key.

infra-qo96q.2 (2026-12-04/05): the seat held a never-expiring agentgateway API key in
plaintext on its PVC (~/.config/ccx/agw-mcp-key). The pod now carries a projected
ServiceAccount token (audience mcp.mdapi.ch, about an hour, rotated by the kubelet),
and every server the seat is granted gets a twin route `/sa/<server>/` that accepts
only that token.

agentgateway checks the token against the cluster's signing keys. The API server runs
with anonymous auth off, so the gateway cannot fetch them by URL; they sit INLINE in
each route, as a JSON string (measured: `{"inline": ...}` is refused with 422). CronJob
agentgateway-sa-routes owns those routes: it derives each one from the server's own
API-key route (same backend, rewrite and tool rules), writes the live keys in, removes
twins whose grant is gone, and pushes how many routes it had to change. Rerunning it
changes nothing. This test pins that arithmetic and its plumbing, offline.
"""

from __future__ import annotations

import json
import pathlib
import types
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WIRING = ROOT / "agentgateway-standalone-wiring"
MANIFEST = WIRING / "agentgateway-sa-routes.yml"
NETPOL = WIRING / "agentgateway-netpol.yml"
SEAT, SUBJECT = "seat-jump", "system:serviceaccount:jump:jump-seat-mcp"
JWKS = {"keys": [{"kty": "RSA", "kid": "k1", "n": "abc", "e": "AQAB", "use": "sig", "alg": "RS256"}]}


def docs(path: pathlib.Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def load() -> types.ModuleType:
    cm = next(d for d in docs(MANIFEST) if d["kind"] == "ConfigMap")
    mod = types.ModuleType("agentgateway_sa_routes")
    exec(compile(cm["data"]["sync.py"], str(MANIFEST), "exec"), mod.__dict__)
    return mod


def api_route(server, clients, host="h.svc", port=8080, extra_policies=None):
    """A route shaped like the live mcp-<server> rows (2026-12-04 admin API dump)."""
    keys = [{"keyHash": "sha256:%s" % c, "key": "plaintext-%s" % c,
             "metadata": {"client": c, "servers": servers}} for c, servers in clients]
    return {"kind": "traffic.route", "id": "mcp-%s" % server, "value": {
        "name": "mcp-%s" % server,
        "matches": [{"path": {"pathPrefix": "/%s/" % server}}],
        "backends": [{"mcp": {"targets": [{"mcp": {"host": host, "path": "/mcp", "port": port},
                                           "name": server}]},
                      "policies": {"backendAuth": {"key": {"value": {"file": "/mcp-upstream/%s" % server}}}}}],
        "gateways": "mcp",
        "policies": {"apiKey": {"keys": keys, "mode": "strict"},
                     "authorization": {"rules": [{"allow": '"%s" in apiKey.servers' % server}]},
                     **(extra_policies or {})}}}


def oauth_route(server):
    return {"kind": "traffic.route", "id": "mcp-oauth-%s" % server, "value": {
        "matches": [{"path": {"exact": "/oauth/%s/mcp" % server}}], "gateways": "mcp",
        "policies": {"mcpAuthentication": {}}}}


SEAT_ALL = [SEAT, ["memsearch", "kubernetes"]]
ROUTES = [
    api_route("memsearch", [SEAT_ALL, ["kagent", ["memsearch"]]],
              extra_policies={"urlRewrite": {"authority": {"full": "memsearch.memsearch.svc:8080"}}}),
    api_route("kubernetes", [SEAT_ALL]),
    api_route("backstage", [["kagent", ["backstage"]]]),   # not the seat's
    oauth_route("windmill"),
    {"kind": "traffic.gateway", "id": "mcp", "value": {}},
]


class Granted(unittest.TestCase):
    def setUp(self):
        self.m = load()

    def test_servers_whose_own_route_grants_the_seat(self):
        self.assertEqual(self.m.granted(ROUTES, SEAT), ["kubernetes", "memsearch"])

    def test_a_claim_on_a_foreign_route_grants_nothing(self):
        # the seat's key on memsearch names backstage, but backstage's own route does not
        rs = [api_route("memsearch", [[SEAT, ["memsearch", "backstage"]]]),
              api_route("backstage", [["kagent", ["backstage"]]])]
        self.assertEqual(self.m.granted(rs, SEAT), ["memsearch"])

    def test_twin_routes_are_never_sources(self):
        twin = self.m.sa_route(ROUTES[0], self.m.canonical(JWKS), SUBJECT)
        self.assertEqual(self.m.granted(ROUTES + [twin], SEAT), ["kubernetes", "memsearch"])


class SaRoute(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.r = self.m.sa_route(ROUTES[0], self.m.canonical(JWKS), SUBJECT)
        self.v = self.r["value"]

    def test_identity_and_path(self):
        self.assertEqual(self.r["id"], "mcp-sa-memsearch")
        self.assertEqual(self.r["kind"], "traffic.route")
        self.assertEqual(self.v["name"], "mcp-sa-memsearch")
        self.assertEqual(self.v["matches"], [{"path": {"pathPrefix": "/sa/memsearch/"}}])
        self.assertEqual(self.v["gateways"], "mcp")

    def test_backend_and_rewrite_are_the_api_routes_own(self):
        src = ROUTES[0]["value"]
        self.assertEqual(self.v["backends"], src["backends"])
        self.assertEqual(self.v["policies"]["urlRewrite"], src["policies"]["urlRewrite"])

    def test_no_api_key_material_is_copied(self):
        self.assertNotIn("apiKey", self.v["policies"])
        self.assertNotIn("plaintext", json.dumps(self.r))

    def test_jwt_policy(self):
        jwt = self.v["policies"]["jwtAuth"]
        self.assertEqual(jwt["mode"], "strict")
        self.assertEqual(jwt["issuer"], "https://kubernetes.default.svc.cluster.local")
        self.assertEqual(jwt["audiences"], ["mcp.mdapi.ch"])
        self.assertIsInstance(jwt["jwks"], str, "the admin API refuses an object here (422)")
        self.assertEqual(json.loads(jwt["jwks"]), JWKS)

    def test_only_the_seat_pod_identity_is_allowed(self):
        self.assertEqual(self.v["policies"]["authorization"],
                         {"rules": [{"allow": 'jwt.sub == "%s"' % SUBJECT}]})

    def test_a_route_without_rewrite_gets_none(self):
        r = self.m.sa_route(ROUTES[1], self.m.canonical(JWKS), SUBJECT)
        self.assertNotIn("urlRewrite", r["value"]["policies"])

    def test_the_source_route_is_not_mutated(self):
        before = json.dumps(ROUTES[0], sort_keys=True)
        self.m.sa_route(ROUTES[0], self.m.canonical(JWKS), SUBJECT)["value"]["backends"].append("x")
        self.assertEqual(json.dumps(ROUTES[0], sort_keys=True), before)


class Plan(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.jw = self.m.canonical(JWKS)

    def test_first_run_creates_one_twin_per_grant(self):
        puts, deletes = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        self.assertEqual([p["id"] for p in puts], ["mcp-sa-kubernetes", "mcp-sa-memsearch"])
        self.assertEqual(deletes, [])

    def test_second_run_changes_nothing(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        live = ROUTES + [dict(p, source="database", revision=1) for p in puts]
        self.assertEqual(self.m.plan(live, self.jw, SEAT, SUBJECT), ([], []))

    def test_key_order_in_the_live_jwks_is_not_drift(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        for p in puts:
            p["value"]["policies"]["jwtAuth"]["jwks"] = json.dumps(JWKS, indent=2)
        self.assertEqual(self.m.plan(ROUTES + puts, self.jw, SEAT, SUBJECT), ([], []))

    def test_rotated_keys_rewrite_every_twin(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        rotated = self.m.canonical({"keys": JWKS["keys"] + [dict(JWKS["keys"][0], kid="k2")]})
        again, deletes = self.m.plan(ROUTES + puts, rotated, SEAT, SUBJECT)
        self.assertEqual(sorted(p["id"] for p in again), ["mcp-sa-kubernetes", "mcp-sa-memsearch"])
        self.assertTrue(all("k2" in p["value"]["policies"]["jwtAuth"]["jwks"] for p in again))
        self.assertEqual(deletes, [])

    def test_a_changed_backend_rewrites_its_twin_only(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        moved = [api_route("kubernetes", [SEAT_ALL], host="moved.svc")] + ROUTES[:1] + ROUTES[2:]
        again, _ = self.m.plan(moved + puts, self.jw, SEAT, SUBJECT)
        self.assertEqual([p["id"] for p in again], ["mcp-sa-kubernetes"])

    def test_a_revoked_grant_deletes_its_twin(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        revoked = [api_route("kubernetes", [["kagent", ["kubernetes"]]])] + ROUTES[:1] + ROUTES[2:]
        again, deletes = self.m.plan(revoked + puts, self.jw, SEAT, SUBJECT)
        self.assertEqual((again, deletes), ([], ["mcp-sa-kubernetes"]))

    def test_no_grant_at_all_removes_every_twin(self):
        puts, _ = self.m.plan(ROUTES, self.jw, SEAT, SUBJECT)
        self.assertEqual(self.m.plan(ROUTES + puts, self.jw, "seat-gone", SUBJECT),
                         ([], ["mcp-sa-kubernetes", "mcp-sa-memsearch"]))


class Jwks(unittest.TestCase):
    def setUp(self):
        self.m = load()

    def test_canonical_is_stable_compact_json(self):
        a = self.m.canonical(JWKS)
        self.assertEqual(a, self.m.canonical(json.loads(json.dumps(JWKS, indent=3))))
        self.assertEqual(json.loads(a), JWKS)

    def test_a_document_without_keys_is_refused(self):
        for bad in ({}, {"keys": []}, {"keys": "x"}):
            with self.assertRaises(ValueError):
                self.m.canonical(bad)


class Metrics(unittest.TestCase):
    def setUp(self):
        self.m = load()

    def test_success_body(self):
        text = self.m.metrics_text(granted=2, changed=1, deleted=0, keys=1, now=1700000000)
        for line in ("agentgateway_sa_routes_last_run_timestamp_seconds 1700000000",
                     "agentgateway_sa_routes_probe_success 1",
                     "agentgateway_sa_routes_granted 2",
                     "agentgateway_sa_routes_changed 1",
                     "agentgateway_sa_routes_deleted 0",
                     "agentgateway_sa_routes_jwks_keys 1"):
            self.assertIn(line + "\n", text)

    def test_failure_body_carries_success_zero_and_nothing_else(self):
        text = self.m.metrics_text(success=0, now=5)
        values = [l for l in text.splitlines() if not l.startswith("#")]
        self.assertEqual(values, ["agentgateway_sa_routes_last_run_timestamp_seconds 5",
                                  "agentgateway_sa_routes_probe_success 0"])


class Wiring(unittest.TestCase):
    def setUp(self):
        self.docs = {d["kind"]: d for d in docs(MANIFEST)}

    def test_cronjob_is_daily_and_bounded(self):
        cj = self.docs["CronJob"]
        self.assertEqual(cj["metadata"]["namespace"], "agentgateway")
        self.assertEqual(cj["spec"]["concurrencyPolicy"], "Forbid")
        pod = cj["spec"]["jobTemplate"]["spec"]["template"]
        self.assertEqual(pod["metadata"]["labels"]["app.kubernetes.io/name"], "agentgateway-sa-routes")
        self.assertEqual(pod["spec"]["serviceAccountName"], "agentgateway-sa-routes")
        env = {e["name"]: e.get("value") for e in pod["spec"]["containers"][0]["env"]}
        self.assertEqual((env["SEAT"], env["SUBJECT"]), (SEAT, SUBJECT))

    def test_its_account_has_no_rbac(self):
        # /openid/v1/jwks is readable by every ServiceAccount (system:service-account-issuer-discovery)
        self.assertNotIn("Role", self.docs)
        self.assertNotIn("RoleBinding", self.docs)

    def test_only_this_job_is_added_to_the_admin_port(self):
        (np,) = [d for d in docs(NETPOL) if d["kind"] == "NetworkPolicy"]
        admin = [r for r in np["spec"]["ingress"] if any(p.get("port") == 4001 for p in r.get("ports") or [])]
        callers = sorted(n for r in admin for f in r["from"] for n in pod_names(f))
        self.assertEqual(callers, ["agentgateway-catalog-export", "agentgateway-sa-routes",
                                   "edge-pp-nginx", "envoy:edge", "rke2-ingress-nginx"])
        ours = [f for r in admin for f in r["from"] if pod_names(f) == ["agentgateway-sa-routes"]]
        self.assertEqual(ours[0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "agentgateway")


def pod_names(peer: dict) -> list[str]:
    """app.kubernetes.io/name values a peer admits: one matchLabels value, or the
    In list (the ingress peer names production nginx and its PROXY clone, infra-qwet.12).
    The Envoy edge's pods are named by their Gateway: "envoy:<gateway>" (infra-qwet.9)."""
    sel = peer["podSelector"]
    if "gateway.envoyproxy.io/owning-gateway-name" in sel.get("matchLabels", {}):
        return ["envoy:" + sel["matchLabels"]["gateway.envoyproxy.io/owning-gateway-name"]]
    if "matchLabels" in sel:
        return [sel["matchLabels"]["app.kubernetes.io/name"]]
    (expr,) = [e for e in sel["matchExpressions"] if e["key"] == "app.kubernetes.io/name"]
    return sorted(expr["values"])


if __name__ == "__main__":
    unittest.main()
