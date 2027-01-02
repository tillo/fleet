"""Put hosts on the production Envoy edge from their nginx Ingress (infra-qwet.9).

tools/edge_hosts.yml lists, per Fleet bundle, the Ingresses whose host is served by
Gateway eg-edge/edge. For each bundle this writes <bundle>/edge.yml:

  ListenerSet          one HTTPS listener, the Ingress's own certificate
  HTTPRoute            the Ingress's backends; no route timeout (nginx: 60 s+);
                       permanent-/temporal-redirect -> a 301/302 with no backend;
                       configuration-snippet header lines -> header filters
                       (more_clear_input_headers -> request remove,
                       proxy_hide_header -> response remove)
  SecurityPolicy       auth-url of an oauth2-proxy instance: ext_authz on the
                       ORIGINAL path (the instance answers 200 via static://200)
  EnvoyExtensionPolicy per route, merged into the Gateway WAF (or replacing it on a
                       WAF opt-out, enable-modsecurity: "false"): the frame-guard Lua
                       (X-Frame-Options as nginx sets it), plus the login-redirect Lua
                       on SSO routes
  ClientTrafficPolicy  only when nginx allowed > 300 s; repeats eg-edge/edge-buffers
  ReferenceGrant       one per namespace, in oauth2-proxy/edge-grants/grants.yml

A host whose namespace has no grant yet moves in two MRs (infra-qwet.17): list it in
tools/edge_grants_ahead.yml first (only its grant renders), merge; then move it to
tools/edge_hosts.yml. Grant and route in one commit serve 500 for ~5 min, because
nothing orders the two bundles; tools/ci/edge_grant_order.py refuses that MR.

and adds edge.mdapi.ch/listeners: "true" to the bundle's namespaceLabels, or to its
Namespace manifest when the bundle ships one (infra-wbq54). Any
annotation it cannot map stops it (Unmappable), naming the annotation.

    tools/edge_host.py            # render every listed bundle
    tools/edge_host.py --check    # exit 1 if any edge.yml is stale

Rollback for a host: remove it from tools/edge_hosts.yml and re-run; the host falls
back to eg-edge's TLS pass-through and nginx serves it again.
"""
from __future__ import annotations

import argparse
import functools
import ipaddress
import os
import re
import sys
from pathlib import Path
from typing import NamedTuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
HOSTS = ROOT / "tools/edge_hosts.yml"
AHEAD = ROOT / "tools/edge_grants_ahead.yml"  # grant now, route in the next MR (infra-qwet.17)
## Every ReferenceGrant, in a bundle of the oauth2-proxy namespace: a host bundle
## with `namespace:` set would force its grant into its own namespace (2026-12-20).
GRANTS = ROOT / "oauth2-proxy/edge-grants/grants.yml"
A = "nginx.ingress.kubernetes.io/"
LABEL = "edge.mdapi.ch/listeners"
GW = "gateway.networking.k8s.io"
EG = "gateway.envoyproxy.io"

AUTH_URL = re.compile(r"^http://oauth2-proxy-(\w+)\.oauth2-proxy\.svc\.cluster\.local/(\w+)/oauth2/auth$")
SIGNIN = "https://auth.mdapi.ch/{0}/oauth2/start?rd=https://$host$escaped_request_uri"
IDENTITY = re.compile(r"^x-auth-request-[a-z-]+$")
## Annotations with no effect on the edge mapping, or mapped below.
## ssl-redirect: :80 stays on nginx (eg-edge nginx-http), which redirects as before.
INERT = {"modsecurity-transaction-id", "proxy-buffering", "ssl-redirect"}
MAPPED = {"auth-url", "auth-signin", "auth-response-headers", "enable-modsecurity",
          "proxy-read-timeout", "proxy-send-timeout", "proxy-body-size", "whitelist-source-range",
          "server-alias", "limit-rpm", "limit-burst-multiplier", "enable-access-log",
          "permanent-redirect", "temporal-redirect", "configuration-snippet",
          "proxy-http-version", "upstream-keepalive-timeout", "server-snippet"}
## nginx's default client_max_body_size. Envoy caps a body only where the WAF holds
## it (eg-edge/edge-buffers 1Mi, raised per route by _body_buffer); a tighter nginx cap
## becomes this 1 MiB (user decision 2026-12-23, o2-rum 256k).
NGINX_BODY_DEFAULT = 1 << 20
EDGE_BUFFERS = {
    "connection": {"bufferLimit": "1Mi"},
    "http2": {"initialStreamWindowSize": "1Mi", "initialConnectionWindowSize": "2Mi"},
    "path": {"escapedSlashesAction": "KeepUnchanged"},
    "headers": {"lateResponseHeaders": {"set": [
        {"name": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"},
        {"name": "X-Content-Type-Options", "value": "nosniff"}], "remove": ["Server"]}},
}
LUA = """function envoy_on_request(request_handle)
  local h = request_handle:headers()
  local host, path = h:get(":authority"), h:get(":path")
  if host ~= nil and path ~= nil then
    h:replace("x-auth-request-redirect", "https://" .. host .. path)
  end
end
"""
## X-Frame-Options as nginx's http-snippet sets it (tests/test_edge_security_headers.py):
## SAMEORIGIN unless the app sends its own XFO or a CSP frame-ancestors. HSTS and nosniff
## are unconditional and live on eg-edge/edge-buffers (EDGE_BUFFERS) instead.
FRAME_GUARD = """function envoy_on_response(response_handle)
  local h = response_handle:headers()
  if h:get("x-frame-options") ~= nil then return end
  local csp = h:get("content-security-policy")
  if csp ~= nil and string.find(string.lower(csp), "frame-ancestors", 1, true) then return end
  h:add("x-frame-options", "SAMEORIGIN")
end
"""
HEADER = (
    "# GENERATED by tools/edge_host.py from this bundle's Ingress — do not edit;\n"
    "# change the Ingress or tools/edge_hosts.yml and re-run the tool.\n"
    "# Serves the host from the Envoy edge (eg-edge/edge, infra-qwet.9); the Ingress\n"
    "# stays as the rollback target. Mapping and rollback: tools/edge_host.py.\n"
)


class Unmappable(ValueError):
    """The Ingress uses something the edge mapping does not cover."""


def _seconds(text: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600}
    return int(text[:-1]) * units[text[-1]] if text[-1] in units else int(text)


def _bytes(text: str) -> int:
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
    t = text.strip().lower()
    return int(t[:-1]) * units[t[-1]] if t[-1] in units else int(t)


def _body_buffer(ann: dict[str, str], host: str) -> int:
    """Bytes the route must let the WAF buffer for this Ingress's bodies (0 = the 1 MiB edge default).

    Coraza holds the WHOLE request body in Envoy's buffer, so on a route the WAF runs on,
    a body over the buffer gets 413 (measured 2026-12-23); nginx inspected the first 1 MiB
    and passed up to proxy-body-size. Without the WAF (opt-out, or engine off for the
    host) the body streams and needs nothing. A size below 1 MiB cannot be enforced (a
    route buffer below the connection buffer does not cap) and gets the edge default.
    """
    size = ann.get("proxy-body-size")
    if size is None or ann.get("enable-modsecurity") == "false" or host in waf_engine_off():
        return 0
    want = MAX_BODY_BUFFER if size == "0" else _bytes(size)
    return min(want, MAX_BODY_BUFFER) if want > NGINX_BODY_DEFAULT else 0


## The largest route buffer behind the WAF: the whole body sits in Envoy's memory. User
## decisions 2026-12-23: proxy-body-size 0 (SFTPGo) and anything larger (help.mdapi.ch,
## nginx 500m) get 256 MiB; a larger public upload gets 413, the LAN keeps nginx.
MAX_BODY_BUFFER = 256 << 20


def _quantity(n: int) -> str:
    return f"{n >> 20}Mi" if n % (1 << 20) == 0 else f"{n >> 10}Ki"


@functools.lru_cache(maxsize=1)
def waf_engine_off() -> frozenset[str]:
    """Hosts the Gateway WAF switches off at phase 1 (rule 1900 in eg-edge/waf.yml)."""
    m = re.search(r'Host "@rx \^\(([^)]*)\)\(\?::\[0-9\]\+\)\?\$" "id:1900,',
                  (ROOT / "eg-edge" / "waf.yml").read_text())
    if not m:
        raise Unmappable("eg-edge/waf.yml: no engine-off rule 1900 to read")
    return frozenset(h.replace("\\", "") for h in m.group(1).split("|"))


def _aliases(ing: dict) -> list[str]:
    """server-alias names, in order; nginx serves them exactly like the Ingress host.
    A wildcard or regex alias is refused by _certificate: no certificate lists it."""
    ann = (ing["metadata"].get("annotations") or {}).get(A + "server-alias", "")
    rules = ing["spec"].get("rules", [])
    hosts = [r["host"] for r in rules[1:] if r["host"] != rules[0]["host"]]
    return hosts + [n.strip() for n in ann.split(",") if n.strip()]  # each must be on the cert (_certificate)


def _ref(kind: str, name: str) -> dict:
    return {"group": GW, "kind": kind, "name": name}


def _annotations(ing: dict) -> dict[str, str]:
    """The nginx annotations, refusing any the mapping does not know."""
    ann = {k[len(A):]: str(v) for k, v in (ing["metadata"].get("annotations") or {}).items()
           if k.startswith(A)}
    # backend-protocol HTTP is nginx's default and Envoy's; an HTTPS upstream needs a
    # BackendTLSPolicy the tool does not write.
    unknown = sorted(set(ann) - INERT - MAPPED - ({"backend-protocol"} if ann.get("backend-protocol", "").upper() == "HTTP" else set()))
    if unknown:
        raise Unmappable(f"{ing['metadata']['name']}: cannot map {', '.join(unknown)}")
    return ann


def _instance(ann: dict[str, str], name: str) -> str | None:
    if "auth-url" not in ann and "auth-signin" not in ann:
        return None
    m = AUTH_URL.match(ann.get("auth-url", ""))
    if not m or m[1] != m[2] or ann.get("auth-signin") != SIGNIN.format(m[1]):
        raise Unmappable(f"{name}: auth-url/auth-signin are not an oauth2-proxy instance pair")
    return m[1]


def _response_headers(ann: dict[str, str], name: str) -> tuple[list[str], bool]:
    """(identity headers to pass to the backend, strip the client's Authorization)."""
    wanted = [h.strip() for h in ann.get("auth-response-headers", "").split(",") if h.strip()]
    identity = sorted(h.lower() for h in wanted if IDENTITY.match(h.lower()))
    strip = any(h.lower() == "authorization" for h in wanted)
    other = [h for h in wanted if h.lower() != "authorization" and not IDENTITY.match(h.lower())]
    if other:
        raise Unmappable(f"{name}: cannot map auth-response-headers {', '.join(other)}")
    return identity, strip


def _the_rule(ing: dict) -> dict:
    """The Ingress's rule. Several hosts are fine when their rules are identical
    (mdapi.org + *.mdapi.org): the others are served like server-alias names."""
    rules = ing["spec"].get("rules", [])
    if rules and len({r.get("host") for r in rules}) == 1 and all(r.get("http") for r in rules):
        # one host split over several rules (the windmill chart): nginx serves one server block
        return {"host": rules[0]["host"], "http": {"paths": [p for r in rules for p in r["http"]["paths"]]}}
    if (not rules or any(not r.get("host") for r in rules)
            or any(r.get("http") != rules[0].get("http") for r in rules[1:])):
        raise Unmappable(f"{ing['metadata']['name']}: one host per Ingress, or hosts with identical rules")
    return rules[0]


REDIRECTS = {"permanent-redirect": 301, "temporal-redirect": 302}


def _redirect(ann: dict[str, str], name: str) -> dict | None:
    """permanent-redirect -> 301, temporal-redirect -> 302 RequestRedirect. nginx drops the
    request path and query; Envoy replaces the path and keeps the query (Gateway API
    cannot strip it)."""
    found = [k for k in REDIRECTS if k in ann]
    if not found:
        return None
    if len(found) > 1:
        raise Unmappable(f"{name}: both permanent-redirect and temporal-redirect")
    url = ann[found[0]]
    m = re.fullmatch(r"https://([a-z0-9.-]+)(/[^?#]*)?", url)
    if not m:
        raise Unmappable(f"{name}: {found[0]} {url!r} is not an https URL without a query")
    return {"type": "RequestRedirect", "requestRedirect": {
        "scheme": "https", "hostname": m[1],
        "path": {"type": "ReplaceFullPath", "replaceFullPath": m[2] or "/"}, "statusCode": REDIRECTS[found[0]]}}


def _port(svc: dict, ports: dict[tuple[str, str], int] | None) -> int:
    """A Service port number; an Ingress may name it, a backendRef may not."""
    if "number" in svc["port"]:
        return svc["port"]["number"]
    key = (svc["name"], svc["port"]["name"])
    if not ports or key not in ports:
        raise Unmappable(f"Service {key[0]} has no port named {key[1]} in this bundle")
    return ports[key]


def _header_filters(request_remove: list[str], response_remove: list[str]) -> list[dict]:
    """At most one modifier of each kind per rule (Gateway API refuses a second)."""
    out = []
    if request_remove:
        out.append({"type": "RequestHeaderModifier", "requestHeaderModifier": {"remove": request_remove}})
    if response_remove:
        out.append({"type": "ResponseHeaderModifier", "responseHeaderModifier": {"remove": response_remove}})
    return out


## server-snippet: only exact-location redirects on the same host (cloud.* .well-known
## caldav/carddav, infra-qwet.18). Envoy keeps the query nginx drops, as for
## permanent-redirect.
SERVER_REDIRECT = re.compile(r"location = (/[^\s{}?;]*) *\{ *return (301|302) https://([^/\s]+)(/[^\s{}?;]*); *\}")


def _server_redirects(ann: dict[str, str], name: str, host: str) -> list[dict]:
    """Exact-path redirect rules for a server-snippet; any other line is refused. The
    target host is $host or the Ingress host spelled out (cloud.envuassu.ch)."""
    out = []
    for ln in (x.strip() for x in ann.get("server-snippet", "").splitlines()):
        if not ln or ln.startswith("#"):
            continue
        m = SERVER_REDIRECT.fullmatch(ln)
        if not m or m[3] not in ("$host", host):
            raise Unmappable(f"{name}: cannot map server-snippet line {ln!r}")
        out.append({"matches": [{"path": {"type": "Exact", "value": m[1]}}],
                    "filters": [{"type": "RequestRedirect", "requestRedirect": {
                        "scheme": "https", "path": {"type": "ReplaceFullPath", "replaceFullPath": m[4]},
                        "statusCode": int(m[2])}}]})
    return out


def _deny_rules(route: str, denies: tuple[tuple[str, int], ...]) -> list[dict]:
    """One rule per snippet deny, answered by the route's HTTPRouteFilter for that status."""
    return [{"matches": [{"path": {"type": "RegularExpression", "value": rx}}],
             "filters": [{"type": "ExtensionRef", "extensionRef": {
                 "group": EG, "kind": "HTTPRouteFilter", "name": f"{route}-{code}"}}]}
            for rx, code in denies]


def _deny_filters(route: str, denies: tuple[tuple[str, int], ...]) -> list[dict]:
    return [{"apiVersion": f"{EG}/v1alpha1", "kind": "HTTPRouteFilter", "metadata": {"name": f"{route}-{code}"},
             "spec": {"directResponse": {"statusCode": code}}} for code in sorted({c for _, c in denies})]


def _route_rules(rule: dict, timeouts: dict, headers: list[dict],
                 ports: dict[tuple[str, str], int] | None = None, redirect: dict | None = None) -> list[dict]:
    out = []
    for p in rule["http"]["paths"]:
        svc = p["backend"]["service"]
        r: dict = {}
        if p.get("path", "/") != "/":
            r["matches"] = [{"path": {"type": "PathPrefix", "value": p["path"]}}]
        if headers:
            r["filters"] = [dict(f) for f in headers]
        if redirect:  # nginx answers itself; the Ingress backend is never called
            r["filters"] = r.get("filters", []) + [redirect]
        else:
            r["backendRefs"] = [{"name": svc["name"], "port": _port(svc, ports)}]
        r["timeouts"] = dict(timeouts)
        out.append(r)
    return out


def _certificate(ings: list[dict], host: str) -> str:
    secrets = {t["secretName"] for ing in ings for t in ing["spec"].get("tls", [])
               if host in t.get("hosts", [])}
    if len(secrets) != 1:
        raise Unmappable(f"{host}: no single TLS secret ({', '.join(sorted(secrets)) or 'none'})")
    return secrets.pop()


def _security_policy(route: str, inst: str, identity: list[str]) -> dict:
    http: dict = {"backendRefs": [{"name": f"oauth2-proxy-{inst}", "namespace": "oauth2-proxy", "port": 80}]}
    if identity:
        http["headersToBackend"] = identity
    return {"apiVersion": f"{EG}/v1alpha1", "kind": "SecurityPolicy",
            "metadata": {"name": route},
            "spec": {"targetRefs": [_ref("HTTPRoute", route)],
                     "extAuth": {"headersToExtAuth": ["cookie", "accept", "x-auth-request-redirect"],
                                 "http": http}}}


def _allowlist(ann: dict[str, str], name: str, sso: bool) -> list[str]:
    """The source CIDRs nginx admitted ([] = everyone).

    The peer Envoy sees is the real client (eg-edge Service externalTrafficPolicy
    Local), the same address nginx judged through the PROXY clone.
    """
    cidrs = [c.strip() for c in ann.get("whitelist-source-range", "").split(",") if c.strip()]
    for c in cidrs:
        try:
            ipaddress.ip_network(c, strict=False)
        except ValueError:
            raise Unmappable(f"{name}: whitelist-source-range entry {c!r} is not a CIDR") from None
    if cidrs and sso:
        raise Unmappable(f"{name}: whitelist-source-range together with auth-url is not mapped")
    return cidrs


def _acl_policy(route: str, cidrs: list[str]) -> dict:
    return {"apiVersion": f"{EG}/v1alpha1", "kind": "SecurityPolicy",
            "metadata": {"name": route},
            "spec": {"targetRefs": [_ref("HTTPRoute", route)],
                     "authorization": {"defaultAction": "Deny", "rules": [{
                         "name": "whitelist-source-range", "action": "Allow",
                         "principal": {"clientCIDRs": cidrs}}]}}}


EDGE_INSTALL = ROOT / "eg-edge/edge.yml"
HOST_MATCH = re.compile(r"request\.host\.matches\('(.+)'\)")


@functools.lru_cache(maxsize=1)
def _redacted_host_patterns() -> tuple[re.Pattern, ...]:
    """Host regexes whose Route access-log lines eg-edge writes with a constant path."""
    proxy = next(d for d in yaml.safe_load_all(EDGE_INSTALL.read_text())
                 if isinstance(d, dict) and d.get("kind") == "EnvoyProxy")
    out = []
    for s in proxy["spec"].get("telemetry", {}).get("accessLog", {}).get("settings", []):
        if s.get("type") != "Route" or "%" in s["format"]["json"].get("x-envoy-origin-path", "%"):
            continue
        for m in s.get("matches", []):
            hit = HOST_MATCH.fullmatch(m)
            if hit:
                out.append(re.compile(hit[1]))
    return tuple(out)


def path_redacted(host: str) -> bool:
    return any(p.search(host) for p in _redacted_host_patterns())


def _check_access_log(ann: dict[str, str], host: str, name: str) -> None:
    """nginx logged nothing for the host; Envoy logs every request, so only with the path redacted."""
    if ann.get("enable-access-log") == "false" and not path_redacted(host):
        raise Unmappable(f"{name}: access log is off for {host}, and eg-edge does not redact its path")


def _positive(route: str, ann: dict[str, str], key: str) -> int | None:
    """An annotation that must be a positive whole number, or None when absent."""
    if key not in ann:
        return None
    v = ann[key]
    if not v.isdigit() or int(v) < 1:
        raise Unmappable(f"{route}: {key} {v!r} is not a positive whole number")
    return int(v)


def _upstream_timeout(route: str, ann: dict[str, str]) -> dict:
    if ann.get("proxy-http-version", "1.1") != "1.1":  # 1.1 = nginx's and Envoy's upstream default
        raise Unmappable(f"{route}: proxy-http-version {ann['proxy-http-version']!r} (Envoy speaks 1.1 upstream)")
    idle = _positive(route, ann, "upstream-keepalive-timeout")
    return {"timeout": {"http": {"connectionIdleTimeout": f"{idle}s"}}} if idle else {}


def _rate_limit(route: str, ann: dict[str, str]) -> dict:
    rpm = _positive(route, ann, "limit-rpm")
    if not rpm:
        return {}
    return {"rateLimit": {"type": "Local", "local": {"rules": [{
        "clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": "0.0.0.0/0"}}],
        "limit": {"requests": rpm, "unit": "Minute"}}]}}}


def _route_traffic(route: str, ann: dict[str, str], buffer: int) -> dict | None:
    """The route's one BackendTrafficPolicy (EG refuses a second): rate limit and/or buffer.

    limit-rpm -> a per-client-IP local bucket of that many requests a minute. nginx keys
    limit_req on the client address, as sourceCIDR Distinct does. Envoy has no separate
    burst, so the bucket holds limit-rpm: limit-burst-multiplier only ever made nginx looser.

    buffer -> requestBuffer LimitOnly: lets the WAF hold a body up to the nginx size
    without the gateway buffering anything itself (_body_buffer).

    upstream-keepalive-timeout -> timeout.http.connectionIdleTimeout (how long an idle
    pooled upstream connection is kept; Envoy's default is 1 h). proxy-http-version 1.1
    is the default on both sides; anything else is refused.

    mergeType keeps the Gateway's edge-buffers fields.
    """
    spec: dict = {"targetRefs": [_ref("HTTPRoute", route)], "mergeType": "StrategicMerge"}
    spec.update(_upstream_timeout(route, ann))
    spec.update(_rate_limit(route, ann))
    if buffer:
        spec["requestBuffer"] = {"limit": _quantity(buffer), "mode": "LimitOnly"}
    if len(spec) == 2:
        return None
    return {"apiVersion": f"{EG}/v1alpha1", "kind": "BackendTrafficPolicy",
            "metadata": {"name": route}, "spec": spec}


## proxy_cookie_flags ~ secure; (infra-7rog.31.12: apps behind TLS-terminating nginx see
## plain http and leave Secure off). Adds Secure to every Set-Cookie that lacks it; proven
## on eg-poc 2026-12-23 (HttpOnly cookie gained it, a Secure one was not doubled, a
## Path=/secure-area cookie was not mistaken for Secure).
SECURE_COOKIES = """function envoy_on_response(response_handle)
  local h = response_handle:headers()
  local n = h:getNumValues("set-cookie")
  if n == 0 then return end
  local cookies = {}
  for i = 0, n - 1 do cookies[#cookies + 1] = h:getAtIndex("set-cookie", i) end
  h:remove("set-cookie")
  for _, c in ipairs(cookies) do
    local l = string.lower(c)
    if not (string.find(l, ";%s*secure%s*;") or string.find(l, ";%s*secure%s*$")) then
      c = c .. "; Secure"
    end
    h:add("set-cookie", c)
  end
end
"""
## nginx's RUM block (infra-2987: the third-party apps that cannot carry the tag
## themselves). map $http_accept $rum_accept_encoding drops Accept-Encoding on a
## navigation; sub_filter (types text/html, once, case-insensitive) puts the tag in
## front of the first </head> of an uncompressed HTML response. body() buffers the
## whole response, where sub_filter streamed: a page that declares more than
## RUM_MAX_BYTES passes untouched rather than overflow the 1 MiB buffer
## (eg-edge/edge-buffers). Proven on eg-poc 2026-12-23: tag once before </head>,
## Content-Length updated, Accept-Encoding kept for */*, text/plain untouched, WAF
## still denies.
RUM_MAX_BYTES = 786432
RUM_TAG = '<script defer src="https://rum.mdapi.ch/rum.js"></script>'
RUM = f"""function envoy_on_request(request_handle)
  local h = request_handle:headers()
  local accept = h:get("accept")
  if accept ~= nil and string.find(string.lower(accept), "text/html", 1, true) then
    h:remove("accept-encoding")
  end
end

function envoy_on_response(response_handle)
  local h = response_handle:headers()
  local ct = h:get("content-type")
  if ct == nil or not string.find(string.lower(ct), "text/html", 1, true) then return end
  if h:get("content-encoding") ~= nil then return end
  local declared = tonumber(h:get("content-length") or "0") or 0
  if declared > {RUM_MAX_BYTES} then return end
  local body = response_handle:body()
  if body == nil or body:length() == 0 then return end
  local b = body:getBytes(0, body:length())
  local i = string.find(string.lower(b), "</head>", 1, true)
  if i == nil then return end
  body:setBytes(string.sub(b, 1, i - 1) .. '{RUM_TAG}' .. string.sub(b, i))
end
"""
RUM_LINES = ("proxy_set_header Accept-Encoding $rum_accept_encoding;", "sub_filter_types text/html;",
             "sub_filter_once on;", f"sub_filter '</head>' '{RUM_TAG}</head>';")
FRAME_GUARD_OFF = 'set $edge_frame_guard "off";'
## grafana.mdapi.ch's login block. Proven on eg-poc 2026-12-23: the same Location as
## nginx for /, /d/abc?orgId=1&from=now-1h, /Login; /login, /loginx, /api/, /%6cogin and
## a grafana_session cookie pass; an empty cookie redirects.
GRAFANA_LOGIN = """-- nginx grafana.mdapi.ch configuration-snippet, run before ext_authz as nginx's rewrite
-- phase ran before auth_request: no grafana_session cookie and a path outside
-- ^/(login|logout|public/|api/|avatar/) (case-sensitive, normalised path) -> 302 to
-- /login?redirectTo=<the raw request URI, every byte but [A-Za-z0-9-._~] percent-encoded>
-- (ngx set_escape_uri, as $escaped_request_uri).
local EXEMPT = {"^/login", "^/logout", "^/public/", "^/api/", "^/avatar/"}

local function session(cookie)
  for name, value in string.gmatch(cookie, "([^=;%s]+)=([^;]*)") do
    if name == "grafana_session" then return value ~= "" end
  end
  return false
end

function envoy_on_request(request_handle)
  local h = request_handle:headers()
  local path = h:get(":path") or "/"
  if session(h:get("cookie") or "") then return end
  local p = string.match(path, "^[^?]*")
  for _, rx in ipairs(EXEMPT) do
    if string.find(p, rx) then return end
  end
  local escaped = string.gsub(path, "[^%w%-%._~]", function(c) return string.format("%%%02X", string.byte(c)) end)
  request_handle:respond({[":status"] = "302",
    ["location"] = "https://" .. (h:get(":authority") or "") .. "/login?redirectTo=" .. escaped}, "")
end
"""
GRAFANA_LINES = ('set $grafana_login "";', 'if ($cookie_grafana_session = "") { set $grafana_login "1"; }',
                 'if ($uri ~ "^/(login|logout|public/|api/|avatar/)") { set $grafana_login ""; }',
                 'if ($grafana_login = "1") { return 302 /login?redirectTo=$escaped_request_uri; }')
## Snippet blocks that map only whole: (lines, Lua, name for the refusal).
SNIPPET_BLOCKS = ((RUM_LINES, RUM, "RUM"), (GRAFANA_LINES, GRAFANA_LOGIN, "grafana login"))
## configuration-snippet lines the edge reproduces, and the Lua each needs (wave 5).
## `proxy_set_header X-Forwarded-For $remote_addr;`: the backend sees the peer alone.
## Envoy APPENDS the peer to a client-sent header (eg-edge trusts no XFF hop and runs
## externalTrafficPolicy Local, so the downstream address is the client): replace it.
XFF_FROM_PEER = """function envoy_on_request(request_handle)
  local addr = request_handle:streamInfo():downstreamRemoteAddress()
  local ip = string.match(addr, "^%[(.*)%]:%d+$") or string.match(addr, "^(.*):%d+$") or addr
  request_handle:headers():replace("x-forwarded-for", ip)
end
"""
SNIPPET_LUA = {"proxy_cookie_flags ~ secure;": SECURE_COOKIES,
               "proxy_set_header X-Forwarded-For $remote_addr;": XFF_FROM_PEER}
## Header lines -> a header filter on the route: more_clear_input_headers (headers-more)
## drops a request header before the upstream, proxy_hide_header an upstream response
## header before the client. One literal header name per line, nothing else.
HEADER_NAME = r"([A-Za-z0-9-]+)"
SNIPPET_REQUEST_REMOVE = re.compile(rf'more_clear_input_headers "{HEADER_NAME}";')
SNIPPET_RESPONSE_REMOVE = re.compile(rf"proxy_hide_header {HEADER_NAME};")


## if ($uri|$request_uri ~* "^...") { return NNN; } -> a rule ahead of the backend that
## answers NNN itself. Only two pattern shapes: a $uri path segment ("^/metrics(/|$)"; nginx
## matched the decoded, normalised path, so %2f counts as a slash on eg-edge, which keeps
## %2F) and a $request_uri prefix of literal text and simple classes (RE2-safe as is).
## Envoy decodes unreserved %XX, drops dot segments and merges slashes before it matches
## (eg-poc 2026-12-23), so neither form is looser than nginx.
SNIPPET_DENY = re.compile(r'if \(\$(uri|request_uri) ~\* "\^([^"]+)"\) \{\s*return ([0-9]{3});\s*\}')
URI_SEGMENT = re.compile(r"/([a-z0-9_-]+)\(/\|\$\)")
REQUEST_URI_PREFIX = re.compile(r"[A-Za-z0-9/_\-\[\]^+]+")


def _deny_regex(var: str, pattern: str, name: str) -> str:
    """The Envoy path regex (full match, RE2) for an nginx deny pattern; others refused."""
    seg = URI_SEGMENT.fullmatch(pattern) if var == "uri" else None
    if seg:
        return f"(?i)(/|%2f)+{seg[1]}((/|%2f).*)?"
    if var == "request_uri" and REQUEST_URI_PREFIX.fullmatch(pattern):
        return f"(?i){pattern}.*"
    raise Unmappable(f"{name}: cannot map configuration-snippet ${var} pattern {pattern!r}")


class Snippet(NamedTuple):
    luas: list[str]
    request_remove: list[str]
    response_remove: list[str]
    frame_guard: bool = True
    denies: tuple[tuple[str, int], ...] = ()


def _block_luas(lines: list[str], name: str) -> list[str]:
    """The Lua of every whole SNIPPET_BLOCKS block in the snippet; a partial block is refused."""
    out = []
    for block, lua, label in SNIPPET_BLOCKS:
        found = [ln for ln in lines if ln in block]
        if found and len(found) != len(block):
            raise Unmappable(f"{name}: partial {label} block in configuration-snippet ({len(found)} of {len(block)} lines)")
        if found:
            out.append(lua)
    return out


def _snippet_line(ln: str, out: Snippet, name: str) -> None:
    """One snippet line into its Lua or header removal; anything else is refused."""
    if ln in SNIPPET_LUA:
        out.luas.append(SNIPPET_LUA[ln])
        return
    for pattern, target in ((SNIPPET_REQUEST_REMOVE, out.request_remove),
                            (SNIPPET_RESPONSE_REMOVE, out.response_remove)):
        m = pattern.fullmatch(ln)
        if m:
            target.append(m[1])
            return
    raise Unmappable(f"{name}: cannot map configuration-snippet line {ln!r}")


def _snippet(ann: dict[str, str], name: str) -> Snippet:
    """What an Ingress's configuration-snippet becomes; any line not mapped is refused."""
    raw = ann.get("configuration-snippet", "").splitlines()
    text = "\n".join(ln for ln in raw if not ln.strip().startswith("#"))
    denies = tuple((_deny_regex(m[1], m[2], name), int(m[3])) for m in SNIPPET_DENY.finditer(text))
    lines = [ln.strip() for ln in SNIPPET_DENY.sub("", text).splitlines()]
    lines = list(dict.fromkeys(ln for ln in lines if ln))
    out = Snippet(_block_luas(lines, name), [], [], FRAME_GUARD_OFF not in lines, denies)
    blocks = {ln for block, _, _ in SNIPPET_BLOCKS for ln in block}
    for ln in lines:
        if ln not in blocks and ln != FRAME_GUARD_OFF:
            _snippet_line(ln, out, name)
    return out


def _extension_policy(label: str, route: str, sso: bool, waf_off: bool,
                      extra: list[str] | None = None, frame_guard: bool = True) -> dict | None:
    """Lua merged into the Gateway WAF; a WAF opt-out replaces it (with the Lua).
    None when there is no Lua and the Gateway WAF applies as it is."""
    luas = ([LUA] if sso else []) + ([FRAME_GUARD] if frame_guard else []) + (extra or [])
    if not luas:
        if waf_off:
            raise Unmappable(f"{route}: WAF opt-out with the frame guard off leaves no policy to replace the WAF")
        return None
    spec: dict = {"targetRefs": [_ref("HTTPRoute", route)]}
    if not waf_off:
        spec["mergeType"] = "StrategicMerge"
    spec["lua"] = [{"type": "Inline", "inline": x} for x in luas]
    # Names predate the frame guard; kept so a regeneration never recreates a live policy.
    name = f"wafoff-{route}" if waf_off else f"{label}-sso-redirect" if sso else f"{label}-frame-guard"
    return {"apiVersion": f"{EG}/v1alpha1", "kind": "EnvoyExtensionPolicy",
            "metadata": {"name": name}, "spec": spec}


def _nginx_timeout(ann: dict[str, str]) -> int:
    return max(_seconds(ann.get(k, "60")) for k in ("proxy-read-timeout", "proxy-send-timeout"))


def _ingress_docs(ing: dict, label: str, eep_name: str | None,
                  ports: dict[tuple[str, str], int] | None, owner: str | None = None) -> list[dict]:
    """HTTPRoute + its policies for one Ingress on the host's listener (in namespace owner
    when another bundle holds it)."""
    name = ing["metadata"]["name"]
    ann = _annotations(ing)
    rule = _the_rule(ing)
    buffer = _body_buffer(ann, rule["host"])
    inst = _instance(ann, name)
    identity, strip = _response_headers(ann, name)
    snippet = _snippet(ann, name)
    headers = _header_filters((["Authorization"] if strip else []) + snippet.request_remove,
                              snippet.response_remove)
    cidrs = _allowlist(ann, name, bool(inst))
    for h in [rule["host"], *_aliases(ing)]:
        _check_access_log(ann, h, name)
    rules = _route_rules(rule, {"request": "0s"}, headers, ports, _redirect(ann, name))
    rules = _deny_rules(name, snippet.denies) + _server_redirects(ann, name, rule["host"]) + rules
    docs = [{"apiVersion": f"{GW}/v1", "kind": "HTTPRoute", "metadata": {"name": name},
             "spec": {"parentRefs": [{**_ref("ListenerSet", label), **({"namespace": owner} if owner else {})}],
                      "hostnames": [rule["host"], *_aliases(ing)],
                      "rules": rules}}]
    docs += _deny_filters(name, snippet.denies)
    if inst:
        docs.append(_security_policy(name, inst, identity))
    if cidrs:
        docs.append(_acl_policy(name, cidrs))
    limit = _route_traffic(name, ann, buffer)
    if limit:
        docs.append(limit)
    eep = _extension_policy(eep_name or name, name, bool(inst), ann.get("enable-modsecurity") == "false",
                            snippet.luas, snippet.frame_guard)
    return docs + ([eep] if eep else [])


def _allowed_routes(namespace: str, attached: tuple[str, ...]) -> dict:
    """Routes the listener takes: its own namespace's, plus those of the bundles sharing the host."""
    if not attached:
        return {"namespaces": {"from": "Same"}}
    names = sorted({namespace, *attached})
    return {"namespaces": {"from": "Selector", "selector": {"matchExpressions": [
        {"key": "kubernetes.io/metadata.name", "operator": "In", "values": names}]}}}


def render_host(host: str, ings: list[dict], namespace: str,
                ports: dict[tuple[str, str], int] | None = None, label: str | None = None,
                attached: dict[str, list[dict]] | None = None) -> list[dict]:
    """One listener for the host, one route (with its policies) per Ingress serving it.
    attached: namespace -> Ingresses of other bundles whose routes attach to this listener."""
    attached = attached or {}
    label = label or host.split(".")[0]
    names = list(dict.fromkeys([host] + [a for ing in ings for a in _aliases(ing)]))  # an alias several Ingresses carry = one listener
    listeners = [{"name": label if n == host else n.replace("*", "wildcard").replace(".", "-"),
                  "protocol": "HTTPS", "port": 443,
                  "hostname": n,
                  "tls": {"mode": "Terminate",
                          "certificateRefs": [{"kind": "Secret", "name": _certificate(ings, n)}]},
                  "allowedRoutes": _allowed_routes(namespace, tuple(attached))} for n in names]
    docs = [{"apiVersion": f"{GW}/v1", "kind": "ListenerSet", "metadata": {"name": label},
             "spec": {"parentRef": {"group": GW, "kind": "Gateway", "name": "edge", "namespace": "eg-edge"},
                      "listeners": listeners}}]
    for ing in ings:
        docs += _ingress_docs(ing, label, label if len(ings) == 1 else None, ports)
    nginx = max(_nginx_timeout(_annotations(i)) for i in [*ings, *(i for a in attached.values() for i in a)])
    if nginx > 300:
        docs.append({"apiVersion": f"{EG}/v1alpha1", "kind": "ClientTrafficPolicy",
                     "metadata": {"name": label},
                     "spec": {"targetRefs": [_ref("ListenerSet", label)], **EDGE_BUFFERS,
                              "timeout": {"http": {"streamIdleTimeout": f"{nginx}s"}}}})
    return docs


def render_ingress(ing: dict, namespace: str,
                   ports: dict[tuple[str, str], int] | None = None) -> list[dict]:
    """The edge documents for one Ingress that alone serves its host."""
    return render_host(_the_rule(ing)["host"], [ing], namespace, ports)


def grants(namespace: str, instances: set[str]) -> list[dict]:
    if not instances:
        return []
    return [{"apiVersion": f"{GW}/v1beta1", "kind": "ReferenceGrant",
             "metadata": {"name": f"edge-{namespace}", "namespace": "oauth2-proxy"},
             "spec": {"from": [{"group": EG, "kind": "SecurityPolicy", "namespace": namespace}],
                      "to": [{"group": "", "kind": "Service", "name": f"oauth2-proxy-{i}"}
                             for i in sorted(instances)]}}]


def admit(fleet_yaml: str) -> str:
    """fleet.yaml text with the namespace admitted by the Gateway (idempotent)."""
    if LABEL in fleet_yaml:
        return fleet_yaml
    line = f'  {LABEL}: "true"  # tools/edge_host.py: admits <bundle>/edge.yml on eg-edge/edge\n'
    if re.search(r"^namespaceLabels:\s*$", fleet_yaml, re.M):
        return re.sub(r"^(namespaceLabels:\s*\n)", lambda m: m[1] + line, fleet_yaml, count=1, flags=re.M)
    return fleet_yaml.rstrip("\n") + "\nnamespaceLabels:\n" + line


def admit_namespace(ns_yaml: str) -> str:
    """Namespace manifest text with the namespace admitted by the Gateway (idempotent).

    For a bundle that ships its own Namespace: namespaceLabels beside it makes Fleet
    claim the namespace twice ("not owned by us") and strip the manifest's labels
    (rum-assets, infra-wbq54; tests/test_own_namespace_bundle_declares_no_namespace_labels.py)."""
    if LABEL in ns_yaml:
        return ns_yaml
    line = f'    {LABEL}: "true"  # tools/edge_host.py: admits <bundle>/edge.yml on eg-edge/edge\n'
    if re.search(r"^  labels:\s*$", ns_yaml, re.M):
        return re.sub(r"^(  labels:\s*\n)", lambda m: m[1] + line, ns_yaml, count=1, flags=re.M)
    return re.sub(r"^(metadata:\s*\n)", lambda m: m[1] + "  labels:\n" + line, ns_yaml, count=1, flags=re.M)


def _namespace_manifest(bundle: str, namespace: str) -> Path | None:
    """The bundle's own manifest declaring its Namespace, if it ships one."""
    for path in sorted((ROOT / bundle).glob("*.y*ml")):
        if path.name.startswith("fleet."):
            continue
        try:
            docs = list(yaml.safe_load_all(path.read_text()))
        except yaml.YAMLError:  # a Helm template is not a plain manifest
            continue
        if any(isinstance(d, dict) and d.get("kind") == "Namespace"
               and (d.get("metadata") or {}).get("name") == namespace for d in docs):
            return path
    return None


def _marker(bundle: str) -> Path:
    """The bundle's fleet.yaml, or fleet.yml when that is its spelling (fleet.yaml wins, as in Fleet)."""
    yaml_ = ROOT / bundle / "fleet.yaml"
    return yaml_ if yaml_.exists() else ROOT / bundle / "fleet.yml"


def _bundle_namespace(bundle: str) -> str:
    spec = yaml.safe_load(_marker(bundle).read_text()) or {}
    return spec.get("namespace") or spec["defaultNamespace"]  # namespace: forces every resource


def _bundle_ingresses(bundle: str) -> dict[str, dict]:
    out = {}
    for f in sorted((ROOT / bundle).glob("*.y*ml")):
        if f.name in ("fleet.yaml", "edge.yml"):
            continue
        text = f.read_text()
        if "kind: Ingress" not in text:  # cheap prefilter: the repo-wide scan reads every bundle
            continue
        for d in yaml.safe_load_all(text):
            if isinstance(d, dict) and d.get("kind") == "Ingress":
                out[d["metadata"]["name"]] = d
    return out


def _prod_markers() -> list[Path]:
    """fleet.yaml/fleet.yml of every bundle rendered on prod (hidden dirs pruned)."""
    out = []
    for d, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(x for x in dirs if not x.startswith("."))
        rel = Path(d).relative_to(ROOT).as_posix() + "/"
        if rel.startswith(OFF_PROD):
            dirs[:] = []
            continue
        out += [Path(d) / f for f in ("fleet.yaml", "fleet.yml") if f in files]
    return out


@functools.lru_cache(maxsize=4)
def _hosts_in(root: Path) -> dict[str, list[str]]:
    hosts: dict[str, list[str]] = {}
    for marker in _prod_markers():
        bundle = marker.parent.relative_to(root).as_posix()
        for n, ing in _bundle_ingresses(bundle).items():
            for r in ing["spec"].get("rules", []):
                hosts.setdefault(r.get("host"), []).append(f"{bundle}/{n}")
    return hosts


def _hosts_in_repo() -> dict[str, list[str]]:
    """host -> every raw Ingress serving it, as bundle/name, across all prod bundles."""
    return _hosts_in(ROOT)


def _by_host(found: dict[str, dict], names: list[str]) -> dict[str, list[dict]]:
    by_host: dict[str, list[dict]] = {}
    for n in names:
        by_host.setdefault(_the_rule(found[n])["host"], []).append(found[n])
    return by_host


def _whole_hosts(found: dict[str, dict], names: list[str], listed: dict[str, list[str]]) -> dict[str, list[dict]]:
    """host -> its listed Ingresses. A listener takes the whole host off nginx, so every
    Ingress serving it, in any bundle (start.mdapi.ch spans two), must be listed."""
    by_host = _by_host(found, names)
    everywhere = _hosts_in_repo()
    known = {f"{b}/{n}" for b, ns in listed.items() for n in ns}
    for host, ings in by_host.items():
        for h in {host} | {r["host"] for i in ings for r in i["spec"]["rules"]}:
            if set(everywhere.get(h, [])) - known:
                raise Unmappable(f"{h} is served by {', '.join(everywhere[h])}; list them all")
    return by_host


def _bundle_ports(bundle: str) -> dict[tuple[str, str], int]:
    """(Service, port name) -> port number, for the Services in the bundle."""
    out = {}
    for f in sorted((ROOT / bundle).glob("*.y*ml")):
        for d in yaml.safe_load_all(f.read_text()):
            if isinstance(d, dict) and d.get("kind") == "Service":
                for p in d["spec"].get("ports", []):
                    if p.get("name"):
                        out[(d["metadata"]["name"], p["name"])] = p["port"]
    return out


def _listed(bundle: str, names: list[str]) -> dict[str, dict]:
    found = _bundle_ingresses(bundle)
    missing = [n for n in names if n not in found]
    if missing:
        raise Unmappable(f"{bundle}: no Ingress named {', '.join(missing)}")
    return {n: found[n] for n in names}


def _dump(docs: list[dict]) -> str:
    return HEADER + yaml.safe_dump_all(docs, sort_keys=False, explicit_start=True, width=100)


def labels(hosts: list[str]) -> dict[str, str]:
    """Object-name label per host: its first DNS label, unless another host in the bundle
    shares it (spider3.ch + spider3.files.mdapi.ch); then the shortest host keeps the plain
    label (live objects are not renamed) and the others get their full name as a slug."""
    by_first: dict[str, list[str]] = {}
    for h in hosts:
        by_first.setdefault(h.split(".")[0], []).append(h)
    out = {}
    for first, group in by_first.items():
        keeper = min(group, key=lambda h: (len(h), h))
        for h in group:
            # "*" is no object name (the *.mdapi.ch catch-all): a wildcard gets its slug
            out[h] = first if h == keeper and first != "*" else h.replace("*", "wildcard").replace(".", "-")
    return out


def _serves(ing: dict) -> set[str]:
    return {_the_rule(ing)["host"], *_aliases(ing)}


def _sharers(bundle: str, names: set[str], listed: dict[str, list[str]]) -> dict[str, list[dict]]:
    """The other listed bundles serving any of the names (mdapi.ch is showcase's second
    rule and webtunnel-bridge's host): bundle -> their Ingresses serving one."""
    index = _hosts_in_repo()
    others = {ref.rsplit("/", 1)[0] for n in names for ref in index.get(n, [])} - {bundle}
    out: dict[str, list[dict]] = {}
    for other in sorted(others & set(listed)):
        ings = [i for i in _listed(other, listed[other]).values() if _serves(i) & names]
        if ings:
            out[other] = ings
    return out


def _holder(names: set[str], by_bundle: dict[str, list[dict]]) -> str:
    """The bundle whose Ingress carries the shared names' certificate: it owns the listener."""
    holders = sorted(b for b, ings in by_bundle.items()
                     if any(n in t.get("hosts", []) for n in names for i in ings for t in i["spec"].get("tls", [])))
    if len(holders) != 1:
        raise Unmappable(f"{', '.join(sorted(names))} is served by {', '.join(sorted(by_bundle))}; "
                         f"exactly one must hold its certificate, not {', '.join(holders) or 'none'}")
    return holders[0]


def _owner_label(owner: str, names: set[str], listed: dict[str, list[str]]) -> str:
    """Name of the owner's ListenerSet serving the names."""
    hosts = _by_host(_listed(owner, listed[owner]), listed[owner])
    (host,) = [h for h, ings in hosts.items() if any(_serves(i) & names for i in ings)]
    return labels(list(hosts))[host]


def _bundle_docs(bundle: str, host: str, ings: list[dict], label: str,
                 listed: dict[str, list[str]], ports: dict[tuple[str, str], int]) -> list[dict]:
    """The host's documents in this bundle: the listener when it holds the certificate,
    else only its routes, attached to the holder's listener."""
    namespace = _bundle_namespace(bundle)
    names = set().union(*map(_serves, ings))
    sharers = _sharers(bundle, names, listed)
    if not sharers:
        return render_host(host, ings, namespace, ports, label)
    shared = names & set().union(*(_serves(i) for a in sharers.values() for i in a))
    owner = _holder(shared, {bundle: ings, **sharers})
    if owner == bundle:
        return render_host(host, ings, namespace, ports, label,
                           {_bundle_namespace(b): i for b, i in sharers.items()})
    return [d for ing in ings
            for d in _ingress_docs(ing, _owner_label(owner, shared, listed), None, ports, _bundle_namespace(owner))]


def render_bundle(bundle: str, names: list[str], listed: dict[str, list[str]] | None = None) -> str:
    """listed: every bundle's moved Ingresses (tools/edge_hosts.yml); a host another bundle
    also serves needs both listed. Default: this bundle alone."""
    listed = listed if listed is not None else {bundle: names}
    hosts = _whole_hosts(_listed(bundle, names), names, listed)
    ports = _bundle_ports(bundle)
    label = labels(list(hosts))
    return _dump([d for host, ings in hosts.items()
                  for d in _bundle_docs(bundle, host, ings, label[host], listed, ports)])


def render_grants(hosts: dict[str, list[str]]) -> str:
    """One grant per namespace whose hosts call oauth2-proxy, for the instances they call."""
    used: dict[str, set[str]] = {}
    for bundle, names in hosts.items():
        ns = _bundle_namespace(bundle)
        for n, ing in _listed(bundle, names).items():
            inst = _instance(_annotations(ing), n)
            if inst:
                used.setdefault(ns, set()).add(inst)
    return _dump([g for ns in sorted(used) for g in grants(ns, used[ns])])


def load_hosts() -> dict[str, list[str]]:
    return yaml.safe_load(HOSTS.read_text()) or {}


def load_ahead() -> dict[str, list[str]]:
    return yaml.safe_load(AHEAD.read_text()) or {}


def _granted_hosts(hosts: dict[str, list[str]], ahead: dict[str, list[str]]) -> dict[str, list[str]]:
    """Moved plus staged Ingresses, per bundle: every one whose grant must render."""
    out = {b: list(n) for b, n in hosts.items()}
    for bundle, names in ahead.items():
        out[bundle] = out.get(bundle, []) + [n for n in names if n not in out.get(bundle, [])]
    return out


def _read(path: Path) -> str | None:
    return path.read_text() if path.exists() else None


## Bundle trees rendered on other clusters (tests/test_qa_bundles_never_reach_prod.py).
OFF_PROD = ("base/", "qa/", "spot-ci/")


def _labelling_bundles(namespace: str) -> list[Path]:
    """fleet.yaml of every prod bundle that declares namespaceLabels for the namespace.

    Fleet resets a namespace's labels to each such bundle's own list, so all of
    them must carry the edge label (tests/test_namespace_labels_agree_across_bundles.py)."""
    out = []
    for marker in _prod_markers():
        spec = yaml.safe_load(marker.read_text()) or {}
        if (spec.get("defaultNamespace") or spec.get("namespace")) == namespace and "namespaceLabels" in spec:
            out.append(marker)
    return out


def plan() -> dict[Path, str]:
    """Every file whose content differs from what it should be: {path: wanted text}."""
    hosts = load_hosts()
    wanted: dict[Path, str] = {GRANTS: render_grants(_granted_hosts(hosts, load_ahead()))}
    for bundle, names in hosts.items():
        wanted[ROOT / bundle / "edge.yml"] = render_bundle(bundle, names, hosts)
        ns_manifest = _namespace_manifest(bundle, _bundle_namespace(bundle))
        if ns_manifest:
            wanted[ns_manifest] = admit_namespace(ns_manifest.read_text())
            continue
        own = _marker(bundle)
        siblings = _labelling_bundles(_bundle_namespace(bundle))
        for marker in siblings or [own]:
            wanted[marker] = admit(marker.read_text())
        if siblings and own not in siblings:
            wanted[own] = with_labels_of(own.read_text(), wanted[siblings[0]])
    return {p: t for p, t in wanted.items() if _read(p) != t}


def _labels_block(fleet_yaml: str) -> str:
    """The namespaceLabels: block as text (comments kept), up to the next top-level key."""
    m = re.search(r"^namespaceLabels:\s*\n(?:[ #].*\n|\s*\n)*", fleet_yaml, re.M)
    return m[0] if m else ""


def with_labels_of(fleet_yaml: str, sibling: str) -> str:
    """fleet.yaml text declaring the sibling's namespaceLabels (idempotent)."""
    if _labels_block(fleet_yaml):
        return fleet_yaml
    return fleet_yaml.rstrip("\n") + "\n" + _labels_block(sibling)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if any edge.yml is stale")
    args = ap.parse_args(argv)
    todo = plan()
    names = ", ".join(str(p.relative_to(ROOT)) for p in todo)
    if args.check:
        if todo:
            print(f"stale: {names}", file=sys.stderr)
        return 1 if todo else 0
    for path, text in todo.items():
        path.write_text(text)
    if todo:
        print(f"wrote {names}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
