"""Every backend whose login lives only at the edge must be fenced by an ingress policy.

infra-ckjqo (2026-12-04): twelve apps were protected only by the edge (nginx `auth-url`
to oauth2-proxy, or an eg-edge SecurityPolicy with extAuth/basicAuth/oidc). An
unauthenticated GET straight at their Service returned the full admin UI, so any pod in
the cluster was their admin. Nothing stopped the next app from doing the same.

This test finds every such backend in git: the Services behind an auth-url Ingress and
behind an HTTPRoute that an auth SecurityPolicy targets. Each must be in exactly one
table:

* FENCED: a NetworkPolicy (Calico or Kubernetes kind) in the backend's namespace selects
  its pods for Ingress. learn.<app> counts: it is the waypoint to enforce.<app>.
* OWN_LOGIN: the app refuses an unauthenticated request by itself, so the edge login is a
  second layer. The reason says what was measured. ⛔ An app that trusts an identity
  HEADER set by the edge (Open WebUI's WEBUI_AUTH_TRUSTED_EMAIL_HEADER) does NOT have its
  own login: any pod can send that header.

A new backend fails test_every_edge_auth_backend_is_classified until it gets a row. Stale
rows fail too, so a discovery that silently finds nothing cannot pass.

Gap: Ingresses rendered by a Helm chart from values are not visible here, unless the
bundle pins its render for the edge (tests/edge_chart_hosts/, infra-qwet.18). CHART_RENDERED
lists the other known ones by hand, checked the same way as FENCED. Whether a policy's selector
really matches the Service's pods is proven live (a probe from another namespace leaves a
netpol_flows row under learn, and times out under enforce), not here.
"""

from __future__ import annotations

import unittest

import fleetlib

AUTH_URL = "nginx.ingress.kubernetes.io/auth-url"
SP_AUTH_KEYS = ("extAuth", "basicAuth", "oidc")

# (namespace, service) -> the policy that selects its pods for Ingress
FENCED = {
    ("agentgateway", "agentgateway-ui"): "agentgateway-known-callers",
    ("appdaemon", "appdaemon"): "learn.appdaemon",
    ("backlog", "backlog-ui"): "learn.beads-app",
    ("backstage", "backstage"): "backstage-from-known-callers",
    ("bussola", "bussola"): "bussola-solo-dal-proxy",
    ("defectdojo", "defectdojo-django"): "defectdojo-django-from-known-callers",
    ("dependency-track", "dependency-track-api-server"): "dependency-track-api-server-from-known-callers",
    ("dependency-track", "dependency-track-frontend"): "dependency-track-frontend-from-ingress",
    ("esphome", "esphome"): "learn.esphome",
    ("frigate", "frigate"): "learn.frigate",
    ("jump", "guacamole"): "learn.guacamole",
    ("kagent", "kagent-ui"): "kagent-ui-from-ingress",
    ("kyverno", "policy-reporter-ui"): "enforce.policy-reporter-ui",
    ("monitoring", "vmalert-mdapi"): "learn.vmalert-mdapi",
    ("nameserver", "nameserver-webmin"): "enforce.nameserver",
    ("openwebui", "openwebui"): "learn.openwebui",
    ("openwebui", "searxng"): "learn.searxng",
    ("portal", "portal"): "learn.portal",
    ("shortlinks", "shlink-web"): "shlink-web-only-from-ingress",
    ("tv", "autobrr"): "learn.autobrr",
    ("tv", "bazarr"): "enforce.tv-apps",
    ("tv", "prowlarr"): "enforce.tv-apps",
    ("tv", "radarr"): "enforce.tv-apps",
    ("tv", "sonarr"): "enforce.tv-apps",
    ("tv", "tdarr"): "enforce.tv-apps",
    ("tv", "threadfin"): "enforce.tv-apps",
    ("tv", "transmission"): "enforce.tv-apps",
}

# (namespace, service) -> what an unauthenticated in-cluster request got (2026-12-24)
OWN_LOGIN = {
    ("eg-poc", "echo"): "echo server of the Envoy PoC: returns the request, holds no data",
    ("mail", "docker-mailserver-internal"): "/stat answers 401 from a pod IP; only loopback is secure_ip",
    ("monitoring", "grafana"): "GET / renders the Grafana login page",
    ("monitoring", "vmalertmanager-mdapi"): "401: basic auth on every request",
    ("openldap", "lam"): "302 to the LAM login; the master password is a UI login",
    ("rook-ceph", "rook-ceph-mgr-dashboard"): "/api/summary answers 401; / serves only the login page",
    ("technitium", "technitium-primary"): "the UI asks for the admin password",
    ("zot", "zot"): "/v2/ and /v2/_catalog answer 401",
}

# Edge-auth Ingresses rendered by a chart, invisible to discovery
CHART_RENDERED = {
    ("monitoring", "pushgateway"): "learn.pushgateway",
}


def _namespace_of(rel: str, doc: dict) -> str | None:
    ns = (doc.get("metadata") or {}).get("namespace")
    if ns:
        return ns
    owner = max((d for d, _ in fleetlib.bundles() if rel.startswith(d + "/")),
                key=len, default=None)
    marker = dict(fleetlib.bundles()).get(owner)
    return fleetlib.bundle_spec(marker).get("defaultNamespace") if marker else None


def _docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            yield rel, doc
    for d, _ in fleetlib.bundles():  # chart routes and Ingresses pinned from their render
        for doc in fleetlib.chart_pins(d):
            yield d + "/", doc


def _ingress_backends(doc: dict):
    for rule in (doc.get("spec") or {}).get("rules") or []:
        for path in (rule.get("http") or {}).get("paths") or []:
            name = ((path.get("backend") or {}).get("service") or {}).get("name")
            if name:
                yield name


def _route_backends(route: dict, ns: str):
    for rule in (route.get("spec") or {}).get("rules") or []:
        for ref in rule.get("backendRefs") or []:
            if ref.get("kind", "Service") == "Service":
                yield ref.get("namespace") or ns, ref["name"]


def _auth_targets(spec: dict):
    refs = list(spec.get("targetRefs") or [])
    if spec.get("targetRef"):
        refs.append(spec["targetRef"])
    return [r["name"] for r in refs if r.get("kind") == "HTTPRoute"]


def edge_auth_backends() -> set[tuple[str, str]]:
    found, routes, policies = set(), {}, []
    for rel, doc in _docs():
        kind, ns = doc.get("kind"), _namespace_of(rel, doc)
        annotations = (doc.get("metadata") or {}).get("annotations") or {}
        if kind == "Ingress" and AUTH_URL in annotations:
            found |= {(ns, svc) for svc in _ingress_backends(doc)}
        elif kind == "HTTPRoute":
            routes[(ns, doc["metadata"]["name"])] = doc
        elif kind == "SecurityPolicy" and any((doc.get("spec") or {}).get(k)
                                              for k in SP_AUTH_KEYS):
            policies.append((ns, doc["spec"]))
    for ns, spec in policies:
        for name in _auth_targets(spec):
            route = routes.get((ns, name))
            found |= set(_route_backends(route, ns)) if route else {(ns, f"<no route {name}>")}
    return found


def _is_ingress_policy(doc: dict) -> bool:
    spec = doc.get("spec") or {}
    if "projectcalico.org" in doc.get("apiVersion", ""):
        return "Ingress" in spec.get("types", ["Ingress"])
    return doc.get("apiVersion") == "networking.k8s.io/v1" and \
        "Ingress" in spec.get("policyTypes", ["Ingress"])


def ingress_policies() -> set[tuple[str, str]]:
    return {(_namespace_of(rel, doc), doc["metadata"]["name"])
            for rel, doc in _docs()
            if doc.get("kind") == "NetworkPolicy" and _is_ingress_policy(doc)}


class EveryEdgeAuthBackendIsFenced(unittest.TestCase):
    def test_every_edge_auth_backend_is_classified(self):
        missing = sorted(edge_auth_backends() - FENCED.keys() - OWN_LOGIN.keys())
        self.assertEqual(missing, [], "fence these with an ingress policy (learn.<app> first), "
                                      "or record the measured own login in OWN_LOGIN")

    def test_no_stale_rows(self):
        stale = sorted((FENCED.keys() | OWN_LOGIN.keys()) - edge_auth_backends())
        self.assertEqual(stale, [], "these are no longer behind edge auth in git")

    def test_a_backend_is_in_one_table_only(self):
        self.assertEqual(FENCED.keys() & OWN_LOGIN.keys(), set())

    def test_each_fence_exists_in_the_backends_namespace(self):
        live = ingress_policies()
        absent = sorted(f"{ns}/{svc} -> {pol}"
                        for (ns, svc), pol in {**FENCED, **CHART_RENDERED}.items()
                        if (ns, pol) not in live)
        self.assertEqual(absent, [])

    def test_own_login_rows_say_what_was_measured(self):
        for key, reason in OWN_LOGIN.items():
            with self.subTest(backend=key):
                self.assertGreater(len(reason.split()), 2)
                self.assertNotIn("trusted", reason.lower())


if __name__ == "__main__":
    unittest.main()
