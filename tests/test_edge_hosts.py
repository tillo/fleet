"""A host that moves onto the Envoy edge keeps what its nginx Ingress gave it.

infra-qwet.9: a host moves by adding, in its own bundle, a ListenerSet on Gateway
eg-edge/edge, an HTTPRoute, and whatever policies its Ingress annotations need.
The Ingress stays until the host is proven (it keeps the certificate issued and
is the rollback target), so it is the reference every check below reads.

What breaks a moved host silently, and is therefore pinned for every host:

* the namespace missing edge.mdapi.ch/listeners: the Gateway ignores the
  ListenerSet and the host quietly stays on nginx;
* a certificate or backend that is not the Ingress's;
* an opted-out host (enable-modsecurity=false) without its route-level wafoff,
  or a WAF-on host with one: the Gateway-level WAF (eg-edge/waf.yml) would run
  where nginx ran none, or the reverse;
* a listener-level ClientTrafficPolicy dropping a field of eg-edge/edge-buffers:
  it REPLACES the Gateway one, so e.g. the %2F rule or the 1 MiB buffers vanish;
* a long nginx proxy timeout mapped to Envoy's 15 s route / 5 min stream idle;
* a NetworkPolicy in the host's namespace that admits the nginx pods but not
  the Envoy pods: the route turns into a 10 s connect timeout + 503, but only
  past the auth redirect, so an anonymous probe never sees it (2026-12-21:
  tv, kagent, backstage, agentgateway).
"""
import json
from urllib.parse import urlsplit
import os
import re
from pathlib import Path
import unittest

from tests.fleetlib import bundle_spec, bundles, chart_pins, files_under, load_docs, tracked_yaml

GATEWAY = ("eg-edge", "edge")
LABEL = "edge.mdapi.ch/listeners"
ANN = "nginx.ingress.kubernetes.io/"


def _qty(text: str) -> int:
    """Kubernetes binary quantity (1Mi, 1500Ki) or plain bytes -> bytes."""
    units = {"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30}
    for u, f in units.items():
        if str(text).endswith(u):
            return int(str(text)[:-2]) * f
    return int(text)


def _duration_s(text: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600}
    return int(text[:-1]) * units[text[-1]] if text[-1] in units else int(text)


def _moved_bundles() -> list[tuple[str, dict, list[dict]]]:
    """(bundle dir, fleet spec, docs) for every bundle that attaches to the edge: with its
    own listener, or with a route on another bundle's (start-request on portal's start)."""
    out = []
    for d, marker in bundles():
        if d.startswith(("eg-", "qa/", "base/")):
            continue
        docs = [x for f in files_under(d) for x in load_docs(f) if isinstance(x, dict)]
        docs += chart_pins(d)  # a chart's route and Ingress, pinned from its render
        # <chart>/edge/ holds the listener and route for its parent chart's Ingress (infra-qwet.18)
        docs += [x for x in chart_pins(os.path.dirname(d)) if x.get("kind") in ("Ingress", "Service")]
        if any(_on_edge(x) or _listener_parents(x, "") for x in docs):
            out.append((d, bundle_spec(marker), docs))
    return out


def _ns(spec: dict) -> str:
    return spec.get("namespace") or spec.get("defaultNamespace")


def _listener_parents(doc: dict, ns: str) -> set[tuple[str, str]]:
    """(namespace, name) of every ListenerSet an HTTPRoute in namespace ns attaches to."""
    if doc.get("kind") != "HTTPRoute":
        return set()
    return {(p.get("namespace", ns), p["name"]) for p in doc["spec"].get("parentRefs", [])
            if p.get("kind") == "ListenerSet"}


def _on_edge(doc: dict) -> bool:
    if doc.get("kind") != "ListenerSet":
        return False
    ref = doc["spec"]["parentRef"]
    return (ref.get("namespace"), ref["name"]) == GATEWAY


def _of(docs: list[dict], kind: str) -> list[dict]:
    return [d for d in docs if d.get("kind") == kind]


def _names(ing: dict) -> list[str]:
    """Every hostname nginx serves for the Ingress: its rule hosts, then its server-alias names."""
    alias = (ing["metadata"].get("annotations") or {}).get(ANN + "server-alias", "")
    # dict.fromkeys: a host the chart splits over two rules (windmill) is one name
    return list(dict.fromkeys([r.get("host") for r in ing["spec"].get("rules", [])]
                              + [n.strip() for n in alias.split(",") if n.strip()]))


def _ingresses_for(docs: list[dict], host: str) -> list[dict]:
    """Every Ingress serving the host (mcp.mdapi.ch has two: mcp, mcp-oauth), alias names included."""
    hits = [i for i in _of(docs, "Ingress") if host in _names(i)]
    assert hits, f"{host}: no Ingress serves it"
    return hits


def _ingress_of(docs: list[dict], route: dict) -> dict:
    """The Ingress a route was rendered from: they share the name (tools/edge_host.py), unless
    the route names it in the edge.mdapi.ch/ingress annotation. That is a second route split off
    one Ingress, e.g. jump.mdapi.ch's guacamole-phone, the SSO bypass from its auth-snippet."""
    name = (route["metadata"].get("annotations") or {}).get("edge.mdapi.ch/ingress", route["metadata"]["name"])
    return next(i for i in _of(docs, "Ingress") if i["metadata"]["name"] == name)


def _ann(ing: dict) -> dict:
    return ing["metadata"].get("annotations") or {}


def _redirect_of(ing: dict) -> tuple[str, int] | None:
    """(target, status) of an Ingress nginx answers with a redirect, or None."""
    ann = _ann(ing)
    for key, code in (("permanent-redirect", 301), ("temporal-redirect", 302)):
        if ANN + key in ann:
            return ann[ANN + key], code
    return None


def _targets(policy: dict) -> set[tuple[str, str]]:
    return {(t["kind"], t["name"]) for t in policy["spec"]["targetRefs"]}


def _edge_buffers_spec() -> dict:
    docs = [d for f in files_under("eg-edge") for d in load_docs(f)
            if d.get("kind") == "ClientTrafficPolicy" and d["metadata"]["name"] == "edge-buffers"]
    spec = dict(docs[0]["spec"])
    spec.pop("targetRefs")
    return spec


def _hosts(moved: list | None = None):
    """(bundle, spec, docs, listenerset, listener, ingresses, routes) for every moved host.
    A shared host's docs, Ingresses and routes include those of the bundles attaching to it."""
    moved = _moved_bundles() if moved is None else moved
    for d, spec, docs in moved:
        for ls in filter(_on_edge, docs):
            key = (_ns(spec), ls["metadata"]["name"])
            on = [(od, [r for r in _of(odocs, "HTTPRoute") if key in _listener_parents(r, _ns(ospec))], odocs)
                  for od, ospec, odocs in moved]
            seen = docs + [x for od, rs, odocs in on if rs and od != d for x in odocs]
            routes = [r for _, rs, _ in on for r in rs]
            for lst in ls["spec"]["listeners"]:  # a route serves the listeners it names (mdapi.ch, not www)
                mine = [r for r in routes if lst["hostname"] in r["spec"]["hostnames"]]
                yield d, spec, seen, ls, lst, _ingresses_for(seen, lst["hostname"]), mine


## Named ports of Services that an operator creates, so neither git nor a chart render
## holds them. Measured live 2026-12-24 (infra-qwet.18): the rook operator makes
## rook-ceph-mgr-dashboard with http-dashboard=7000 (cephClusterSpec.dashboard, ssl off).
OPERATOR_PORTS = {("rook-ceph-mgr-dashboard", "http-dashboard"): 7000}


def _service_of(ref: dict, docs: list[dict], ns: str) -> tuple[str, int | None]:
    """(Service, port) a route backendRef reaches. A gateway.envoyproxy.io Backend (used for
    upstream TLS nginx did not verify: harvester.mdapi.ch) counts as a Service only when its
    single endpoint is an address:port that Service's Endpoints list. nginx dials those
    addresses. The Service's own name would resolve to its VIP, and when that Service is
    selectorless with another Service's VIP as its endpoint, kube-proxy does not forward
    VIP to VIP: harvester.mdapi.ch answered 503 connection_timeout on 2026-12-25."""
    if ref.get("kind", "Service") != "Backend":
        return ref["name"], ref.get("port")
    backend = next(d for d in _of(docs, "Backend") if d["metadata"]["name"] == ref["name"])
    (ep,) = backend["spec"]["endpoints"]
    if "ip" not in ep:
        return f"<Backend {ref['name']}: not an Endpoints address>", None
    addr = (ep["ip"]["address"], ep["ip"]["port"])
    for e in _of(docs, "Endpoints"):
        listed = {(a["ip"], p["port"]) for sub in e.get("subsets", [])
                  for a in sub.get("addresses", []) for p in sub.get("ports", [])}
        if addr in listed:
            return e["metadata"]["name"], addr[1]
    return f"<Backend {ref['name']}: {addr} in no Endpoints>", None


class EdgeHosts(unittest.TestCase):
    def test_at_least_one_host_is_on_the_edge(self):
        self.assertTrue(list(_hosts()), "no ListenerSet on eg-edge/edge: the checks prove nothing")

    def test_every_edge_route_is_checked(self):
        # A route on another bundle's listener must still meet every check below.
        moved = _moved_bundles()
        every = {id(r) for _, spec, docs in moved for r in _of(docs, "HTTPRoute")
                 if _listener_parents(r, _ns(spec))}
        checked = {id(r) for *_, routes in _hosts(moved) for r in routes}
        self.assertTrue(every)
        self.assertEqual(every - checked, set(), "a route on no checked listener")

    def test_namespace_is_admitted_by_the_gateway(self):
        # On the bundle's own Namespace manifest when it ships one, else in namespaceLabels
        # (test_own_namespace_bundle_declares_no_namespace_labels, infra-wbq54).
        for d, spec, docs, *_ in _hosts():
            with self.subTest(bundle=d):
                ns = spec.get("namespace") or spec.get("defaultNamespace")
                own = [x for x in _of(docs, "Namespace") if x["metadata"]["name"] == ns]
                labels = own[0]["metadata"].get("labels") if own else spec.get("namespaceLabels")
                self.assertEqual((labels or {}).get(LABEL), "true")

    def test_plain_http_hosts_also_answer_on_port_80(self):
        # ssl-redirect "false": nginx serves the host on :80 without redirecting
        # (crl.mdapi.ch: CRL fetchers use the http:// distribution point). The edge
        # sends :80 to nginx unless the route also attaches to its http listener.
        http = (GATEWAY[0], GATEWAY[1], "http")
        for d, _, _, _, lst, ings, routes in _hosts():
            plain = any(_ann(i).get(ANN + "ssl-redirect") == "false" for i in ings)
            on_80 = any((p.get("namespace"), p["name"], p.get("sectionName")) == http
                        for r in routes for p in r["spec"]["parentRefs"] if p.get("kind") == "Gateway")
            with self.subTest(host=lst["hostname"]):
                self.assertEqual(on_80, plain)

    def test_certificate_is_the_ingress_one(self):
        for d, _, _, _, lst, ings, _ in _hosts():
            secrets = {t["secretName"] for ing in ings for t in ing["spec"].get("tls", [])
                       if lst["hostname"] in t.get("hosts", [])}
            with self.subTest(host=lst["hostname"]):
                self.assertEqual(lst["tls"]["mode"], "Terminate")
                self.assertEqual({c["name"] for c in lst["tls"]["certificateRefs"]}, secrets)

    def test_routes_serve_the_ingress_backend_for_their_host_only(self):
        for d, spec, docs, _, lst, ings, routes in _hosts():
            # An Ingress may name the Service port; the route must carry its number.
            named = {(sv["metadata"]["name"], pt["name"]): pt["port"] for sv in _of(docs, "Service")
                     for pt in sv["spec"].get("ports", []) if pt.get("name")} | OPERATOR_PORTS
            # A permanent-/temporal-redirect Ingress never calls its backend (mdapi.org
            # names a nonexistent one): its route must redirect where nginx did, with
            # nginx's status, and call nothing.
            want = {(svc["name"], svc["port"].get("number") or named.get((svc["name"], svc["port"]["name"])))
                    for ing in ings if not _redirect_of(ing)
                    for r in ing["spec"]["rules"]
                    for svc in (p["backend"]["service"] for p in r["http"]["paths"])}
            got = {_service_of(b, docs, _ns(spec)) for r in routes for rule in r["spec"]["rules"]
                   for b in rule.get("backendRefs", [])}
            with self.subTest(host=lst["hostname"]):
                self.assertTrue(routes, "listener without a route")
                self.assertEqual(got, want)
                for r in routes:
                    self.assertEqual(r["spec"]["hostnames"], _names(_ingress_of(docs, r)))
                    target, code = _redirect_of(_ingress_of(docs, r)) or (None, None)
                    redirects = [f["requestRedirect"] for rule in r["spec"]["rules"]
                                 for f in rule.get("filters", []) if f["type"] == "RequestRedirect"]
                    if target:
                        self.assertEqual(len(redirects), len(r["spec"]["rules"]))
                        u = urlsplit(target)
                        for rd in redirects:
                            self.assertEqual((rd["scheme"], rd["hostname"], rd["statusCode"]),
                                             (u.scheme, u.hostname, code))
                    else:
                        # server-snippet `location = P { return C https://$host|<host>T; }`
                        # (cloud.*): an Exact rule on P that redirects to T with C, same host.
                        host = _ingress_of(docs, r)["spec"]["rules"][0]["host"]
                        want_rd = sorted(
                            (m[1], int(m[2]), m[4]) for m in re.finditer(
                                r"location = (\S+)\s*\{\s*return (\d+) https://(\$host|[^/\s]+)(\S+);\s*\}",
                                _ann(_ingress_of(docs, r)).get(ANN + "server-snippet", ""))
                            if m[3] in ("$host", host))
                        got_rd = sorted(
                            (rule["matches"][0]["path"]["value"], f["requestRedirect"]["statusCode"],
                             f["requestRedirect"]["path"]["replaceFullPath"])
                            for rule in r["spec"]["rules"] for f in rule.get("filters", [])
                            if f["type"] == "RequestRedirect"
                            and rule["matches"][0]["path"]["type"] == "Exact"
                            and "hostname" not in f["requestRedirect"])
                        self.assertEqual(len(redirects), len(want_rd))
                        self.assertEqual(got_rd, want_rd)

    def test_waf_matches_the_ingress(self):
        for d, _, docs, _, lst, _, routes in _hosts():
            # A route policy without wasm REPLACES the Gateway WAF, unless it
            # merges into it (mergeType, e.g. the SSO redirect Lua).
            exempt = {t for p in _of(docs, "EnvoyExtensionPolicy")
                      if "wasm" not in p["spec"] and "mergeType" not in p["spec"]
                      for t in _targets(p)}
            for r in routes:
                off = _ann(_ingress_of(docs, r)).get(ANN + "enable-modsecurity") == "false"
                with self.subTest(host=lst["hostname"], route=r["metadata"]["name"]):
                    self.assertEqual(("HTTPRoute", r["metadata"]["name"]) in exempt, off)

    def test_source_allowlist_matches_the_ingress(self):
        # Route and Ingress share the name (tools/edge_host.py). A dropped allowlist
        # would open a LAN-only host (k8s-mcp, pushgateway) to the internet.
        for d, _, docs, _, lst, _, routes in _hosts():
            for r in routes:
                ann = _ann(_ingress_of(docs, r))
                want = [c.strip() for c in ann.get(ANN + "whitelist-source-range", "").split(",") if c.strip()]
                got = [c for p in _of(docs, "SecurityPolicy")
                       if ("HTTPRoute", r["metadata"]["name"]) in _targets(p) and "authorization" in p["spec"]
                       for c in (p["spec"]["authorization"]["defaultAction"],
                                 *(x for rule in p["spec"]["authorization"]["rules"]
                                   for x in rule["principal"]["clientCIDRs"]))]
                with self.subTest(host=lst["hostname"], route=r["metadata"]["name"]):
                    self.assertEqual(got, ["Deny", *want] if want else [])

    def test_rate_limit_matches_the_ingress(self):
        # nginx limit-rpm is per client; a dropped one opens a sign-in or asset host
        # to floods. A route policy without mergeType would also drop edge-buffers.
        for d, _, docs, _, lst, _, routes in _hosts():
            for r in routes:
                rpm = _ann(_ingress_of(docs, r)).get(ANN + "limit-rpm")
                btps = [p for p in _of(docs, "BackendTrafficPolicy")
                        if ("HTTPRoute", r["metadata"]["name"]) in _targets(p)]
                with self.subTest(host=lst["hostname"], route=r["metadata"]["name"]):
                    got = [(p["spec"].get("mergeType"), rule["limit"]["requests"], rule["limit"]["unit"],
                            [c["sourceCIDR"]["type"] for c in rule.get("clientSelectors", [])])
                           for p in btps if "rateLimit" in p["spec"]
                           for rule in p["spec"]["rateLimit"]["local"]["rules"]]
                    self.assertEqual(got, [("StrategicMerge", int(rpm), "Minute", ["Distinct"])] if rpm else [])

    def test_a_host_nginx_never_logged_has_its_path_redacted(self):
        # enable-access-log "false" marks a secret path (rules.mdapi.ch). Envoy logs
        # every request, so eg-edge must write that host's lines without the path.
        import sys
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
        import edge_host
        for d, _, docs, _, lst, _, routes in _hosts():
            for r in routes:
                if _ann(_ingress_of(docs, r)).get(ANN + "enable-access-log") != "false":
                    continue
                for h in r["spec"]["hostnames"]:
                    with self.subTest(host=h):
                        self.assertTrue(edge_host.path_redacted(h), "path would be logged in envoy_access")

    def test_client_certificates_match_nginx(self):
        # nginx auth-tls-verify-client asks for a client certificate for the WHOLE host
        # (server-level ssl_verify_client) and, with pass-certificate-to-upstream, sets
        # ssl-client-cert/-verify/-subject-dn/-issuer-dn on every location. Horizon
        # trusts ssl-client-cert, so on the edge every route of such a host must strip
        # what the client sent and set it only from the handshake (CLIENT_CERT_LUA), and
        # the listener must verify against the Ingress's CA. PoC eg-poc 2026-12-24.
        modes = {"optional": "VerifyIfGiven", "on": "RequireAndVerify"}
        for d, _, docs, ls, lst, ings, routes in _hosts():
            asked = {_ann(i).get(ANN + "auth-tls-verify-client") for i in ings} - {None}
            ctps = [p for p in _of(docs, "ClientTrafficPolicy")
                    if ("ListenerSet", ls["metadata"]["name"]) in _targets(p)]
            got = [(p["spec"].get("tls") or {}).get("clientValidation") for p in ctps]
            got = [g for g in got if g]
            with self.subTest(host=lst["hostname"]):
                if not asked:
                    self.assertEqual(got, [])
                    continue
                self.assertEqual(len(asked), 1, "Ingresses on one host disagree")
                ca = {_ann(i)[ANN + "auth-tls-secret"].split("/")[-1] for i in ings
                      if ANN + "auth-tls-secret" in _ann(i)}
                self.assertEqual(len(got), 1)
                self.assertEqual(got[0].get("mode"), modes[asked.pop()])
                self.assertEqual({r["name"] for r in got[0]["caCertificateRefs"]}, ca)
                lua = {(t["name"]) for p in _of(docs, "EnvoyExtensionPolicy")
                       for t in p["spec"]["targetRefs"] if t["kind"] == "HTTPRoute"
                       for l in p["spec"].get("lua", []) if "urlEncodedPemEncodedPeerCertificate" in l.get("inline", "")
                       and p["spec"].get("mergeType") == "StrategicMerge"}
                for r in routes:
                    self.assertIn(r["metadata"]["name"], lua, "route without the client-cert Lua")

    def test_listener_client_policy_keeps_every_edge_buffers_field(self):
        base = _edge_buffers_spec()
        for d, _, docs, ls, *_ in _hosts():
            for p in _of(docs, "ClientTrafficPolicy"):
                if ("ListenerSet", ls["metadata"]["name"]) not in _targets(p):
                    continue
                with self.subTest(bundle=d, policy=p["metadata"]["name"]):
                    for key, value in base.items():
                        self.assertEqual(p["spec"].get(key), value, key)

    def test_bodies_nginx_accepted_survive_the_move(self):
        # 2026-12-23: Coraza buffers the whole body, so a WAF-on host 413s above its
        # listener buffer; nginx passed up to proxy-body-size. Opt-out routes and
        # engine-off hosts stream and are exempt.
        import sys
        sys.path.insert(0, str(Path(__file__).absolute().parent.parent / "tools"))
        import edge_host
        for d, _, docs, ls, lst, ings, _ in _hosts():
            if lst["hostname"] in edge_host.waf_engine_off():
                continue
            sizes = [_qty(_ann(i)[ANN + "proxy-body-size"].upper().replace("K", "Ki").replace("M", "Mi")
                          .replace("G", "Gi")) for i in ings
                     if _ann(i).get(ANN + "proxy-body-size") not in (None, "0")
                     and _ann(i).get(ANN + "enable-modsecurity") != "false"]
            if not sizes or max(sizes) <= 1 << 20:
                continue
            # per ROUTE: a listener bufferLimit is dropped (all hosts share one :443 listener)
            got = [_qty(p["spec"]["requestBuffer"]["limit"]) for p in _of(docs, "BackendTrafficPolicy")
                   if "requestBuffer" in p["spec"]
                   and p["spec"]["requestBuffer"].get("mode") == "LimitOnly"
                   and any(("HTTPRoute", i["metadata"]["name"]) in _targets(p) for i in ings)]
            with self.subTest(host=lst["hostname"]):
                # User decision 2026-12-23: never above edge_host.MAX_BODY_BUFFER (256 MiB).
                want = min(max(sizes), edge_host.MAX_BODY_BUFFER)
                self.assertTrue(got and min(got) >= want, f"buffer {got} < {want} (nginx {max(sizes)})")

    def test_long_nginx_timeouts_survive_the_move(self):
        for d, _, docs, ls, lst, ings, routes in _hosts():
            nginx = max(_duration_s(_ann(ing).get(ANN + k, "60")) for ing in ings for k in
                        ("proxy-read-timeout", "proxy-send-timeout"))
            if nginx <= 15:
                continue
            idle = [_duration_s(p["spec"]["timeout"]["http"]["streamIdleTimeout"])
                    for p in _of(docs, "ClientTrafficPolicy")
                    if ("ListenerSet", ls["metadata"]["name"]) in _targets(p)
                    and "streamIdleTimeout" in (p["spec"].get("timeout") or {}).get("http", {})]
            with self.subTest(host=lst["hostname"]):
                for r in routes:
                    for rule in r["spec"]["rules"]:
                        if "backendRefs" in rule:  # a snippet deny answers itself, no upstream
                            self.assertEqual((rule.get("timeouts") or {}).get("request"), "0s")
                if nginx > 300:
                    self.assertTrue(idle and min(idle) >= nginx, "stream idle shorter than nginx")



NGINX_PODS = ("rke2-ingress-nginx", "edge-pp-nginx")
POLICY_KINDS = {"NetworkPolicy", "GlobalNetworkPolicy"}
## Policies where nginx is a CLIENT of the selected pods, not the proxy in front of a
## route, so Envoy has nothing to reach there. Each needs its reason.
NGINX_AS_CLIENT = {
    # ingress-nginx exports OTLP traces to the collector; eg-edge sends none (no tracing
    # configured), and logs.mdapi.ch routes to openobserve, not to the collector.
    ("openobserve", "enforce.otel-collector"),
}


## Addresses a moved route reaches through a selectorless Service's Endpoints or a
## Backend ip endpoint, so not through pods in the route's own namespace. Each one is
## classified: the namespace whose pods sit behind it (its policies must admit the
## edge), or None with the reason it has no in-cluster policy. 2026-12-25:
## harvester.mdapi.ch answered 503 for 17 min because harvester-system's policy admitted
## only kube-system, and the check below looked at the route's namespace (transit) only.
ENDPOINT_TARGETS = {
    "10.53.246.3": "harvester-system",  # harvester-system/harvester VIP, the apiserver pods
    "192.168.1.30": None,  # the Rancher mgmt cluster VMs' VIP: outside this cluster's policies
}


def _route_addresses(spec: dict, docs: list[dict]) -> set[str]:
    """Endpoints/Backend addresses the bundle's edge routes reach (not plain pod Services)."""
    ns, out = _ns(spec), set()
    names = {b.get("name") for r in _of(docs, "HTTPRoute") for rule in r["spec"]["rules"]
             for b in rule.get("backendRefs", []) if b.get("kind", "Service") == "Service"}
    for e in _of(docs, "Endpoints"):
        if e["metadata"]["name"] in names and e["metadata"].get("namespace", ns) == ns:
            out |= {a["ip"] for sub in e.get("subsets", []) for a in sub.get("addresses", [])}
    for b in _of(docs, "Backend"):
        out |= {ep["ip"]["address"] for ep in b["spec"].get("endpoints", []) if "ip" in ep}
    return out


def _reached_addresses() -> set[str]:
    return set().union(*(_route_addresses(spec, docs) for _, spec, docs in _moved_bundles()))


def _moved_namespaces() -> set[str]:
    """Namespaces whose pods the edge reaches: the routes' own, plus those behind them."""
    behind = {ENDPOINT_TARGETS[a] for a in _reached_addresses() if ENDPOINT_TARGETS.get(a)}
    return {_ns(spec) for _, spec, _ in _moved_bundles()} | behind


class EnvoyReachesTheBackends(unittest.TestCase):
    def test_every_reached_address_is_classified(self):
        self.assertIn("10.53.246.3", _reached_addresses(), "harvester's Backend not seen: the scan is blind")
        self.assertEqual(sorted(_reached_addresses() - ENDPOINT_TARGETS.keys()), [],
                         "classify these in ENDPOINT_TARGETS (the namespace behind them, or None + why)")

    def test_the_namespaces_behind_selectorless_routes_are_checked(self):
        self.assertIn("harvester-system", _moved_namespaces())

    def test_policies_that_admit_nginx_also_admit_the_edge(self):
        moved = _moved_namespaces()
        self.assertTrue(moved)
        checked = 0
        for rel in tracked_yaml():
            if rel.startswith(("base/", "qa/")):
                continue
            for doc in load_docs(rel):
                if not isinstance(doc, dict) or doc.get("kind") not in POLICY_KINDS:
                    continue
                ns = (doc.get("metadata") or {}).get("namespace")
                text = json.dumps((doc.get("spec") or {}).get("ingress") or [])  # who may connect IN
                # A peer naming the nginx pods, or the whole kube-system namespace they
                # run in (shortlinks), passes nginx traffic and must pass Envoy's too.
                if ns not in moved or not any(p in text for p in (*NGINX_PODS, "kube-system")):
                    continue
                if (ns, doc["metadata"]["name"]) in NGINX_AS_CLIENT:
                    continue
                checked += 1
                with self.subTest(file=rel, policy=doc["metadata"]["name"]):
                    self.assertIn("eg-edge", text,
                                  "admits nginx but not the Envoy pods of eg-edge/edge")
        self.assertGreater(checked, 0, "no policy checked: the scan proves nothing")


if __name__ == "__main__":
    unittest.main()
