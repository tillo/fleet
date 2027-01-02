"""infra-qwet.12: the PROXY-speaking nginx behind the eg-edge passthrough.

Envoy (eg-edge, its own VIP) passes every not-yet-migrated SNI through to a
second ingress-nginx that requires PROXY v2, so nginx keeps the real client
address for its WAF, its logs and whitelist-source-range. Production nginx on
.191 keeps serving LAN, sslh and Harvester unwrapped, so it cannot be switched
to PROXY itself (user decision 2026-12-14).

The clone is only correct if three things hold:

* parity: it serves every host exactly as production does (same config, WAF,
  probes, default certificate) plus the PROXY overrides, so a host behaves the
  same whichever nginx answers;
* isolation: it never joins .191. kube-system/ingress-expose selects
  app.kubernetes.io/name=rke2-ingress-nginx + component=controller, and the
  chart hard-codes component=controller, so the clone must carry another name;
* reach: every policy that admits production nginx admits the clone too, or
  that host turns into a silent 503 the moment the DNAT flips.
"""
import re
import unittest

import yaml

from tests import fleetlib

PROD = "rke2-ingress-nginx"
CLONE = "edge-pp-nginx"
BUNDLE = "edge-pp-nginx/fleet.yaml"
HCC = "rke2-ingress-nginx-config/ingress-nginx-helmchartconfig.yml"
EXPOSE = "ingress/ingress-expose-svc.yml"
NAME_KEY = "app.kubernetes.io/name"

## What the clone changes on top of production, and why.
OVERRIDES = {
    ## the point of the clone: every :80/:443 listener requires PROXY
    "use-proxy-protocol": "true",
    ## only the Envoy pods (pod CIDR) may assert a client address
    "proxy-real-ip-cidr": "10.52.0.0/16",
}

## Snippet keys the clone extends by appending, after production's text.
## Envoy's PROXY v2 header carries its in-pod listener port (10080/10443) as
## the destination, not the 80/443 the client dialled, and ingress-nginx sets
## X-Forwarded-Port from that PROXY port ($proxy_protocol_server_port). With it
## Keycloak (KC_HOSTNAME_BACKCHANNEL_DYNAMIC) echoed :10443 into the OIDC
## discovery document and browser PKCE logins died on the callback.
## ⛔ The override MUST set $pass_server_port, not $pass_port: the template's
## rewrite_by_lua_file (lua_ingress.rewrite) runs AFTER the rewrite-module
## `set`s and overwrites $pass_port from $pass_server_port.
SNIPPET_OVERRIDES = {
    "http-snippet": (
        "map $scheme $edge_public_port {\n"
        "    https   443;\n"
        "    default 80;\n"
        "}\n"),
    "location-snippet": "set $pass_server_port $edge_public_port;\n",
}

## ConfigMap keys the upstream chart renders from its own value.
CHART_OWNED = {"allow-snippet-annotations": "allowSnippetAnnotations"}


def clone_values() -> dict:
    return yaml.safe_load((fleetlib.repo_root() / BUNDLE).read_text())["helm"]["values"]


def prod_values() -> dict:
    return yaml.safe_load(fleetlib.load_docs(HCC)[0]["spec"]["valuesContent"])


class Parity(unittest.TestCase):
    def test_config_is_production_plus_the_proxy_overrides(self):
        prod = prod_values()["controller"]["config"]
        expected = {k: v for k, v in prod.items() if k not in CHART_OWNED}
        for key, appended in SNIPPET_OVERRIDES.items():
            expected[key] = expected.get(key, "") + appended  # production may not carry the key
        self.assertEqual(clone_values()["controller"]["config"], {**expected, **OVERRIDES})

    def test_x_forwarded_port_is_the_public_port_not_envoy_s_listener(self):
        cfg = clone_values()["controller"]["config"]
        self.assertIn("map $scheme $edge_public_port", cfg["http-snippet"])
        self.assertIn("https   443;", cfg["http-snippet"])
        self.assertIn("default 80;", cfg["http-snippet"])
        ## Defined at http level, so it must exist before any location uses it.
        ## The Lua rewrite copies $pass_server_port into $pass_port after the
        ## rewrite-module sets; setting $pass_port directly is overwritten.
        self.assertIn("set $pass_server_port $edge_public_port;", cfg["location-snippet"])
        self.assertNotIn("set $pass_port $edge_public_port;", cfg["location-snippet"])

    def test_chart_owned_keys_come_from_their_chart_value_with_production_s_setting(self):
        """The upstream chart writes these ConfigMap keys itself; repeating one in
        config renders a duplicate key, which kubeconform rejects (pipeline 75311)."""
        prod, clone = prod_values()["controller"]["config"], clone_values()["controller"]
        for key, value_name in CHART_OWNED.items():
            with self.subTest(key=key):
                self.assertEqual(str(clone[value_name]).lower(), prod[key])

    def test_waf_volumes_probes_and_resources_match_production(self):
        prod, clone = prod_values()["controller"], clone_values()["controller"]
        for key in ("extraVolumes", "extraVolumeMounts", "livenessProbe",
                    "readinessProbe", "resources"):
            with self.subTest(key=key):
                self.assertEqual(clone[key], prod[key])

    def test_same_default_certificate(self):
        self.assertEqual(clone_values()["controller"]["extraArgs"]["default-ssl-certificate"],
                         prod_values()["controller"]["extraArgs"]["default-ssl-certificate"])

    def test_same_container_name_so_log_pipelines_keyed_on_it_still_match(self):
        self.assertEqual(clone_values()["controller"]["containerName"], f"{PROD}-controller")

    def test_serves_the_production_ingress_class_without_owning_it(self):
        c = clone_values()["controller"]
        self.assertEqual(c["ingressClass"], "nginx")
        self.assertEqual(c["ingressClassResource"]["controllerValue"], "k8s.io/ingress-nginx")
        self.assertIs(c["ingressClassResource"]["enabled"], False)
        self.assertIs(c["watchIngressWithoutClass"], True)


class Isolation(unittest.TestCase):
    def test_carries_its_own_name_never_the_one_191_selects(self):
        values = clone_values()
        self.assertEqual(values["nameOverride"], CLONE)
        selector = fleetlib.load_docs(EXPOSE)[0]["spec"]["selector"]
        self.assertEqual(selector[NAME_KEY], PROD)

    def test_no_host_ports_and_cluster_ip_only(self):
        c = clone_values()["controller"]
        self.assertEqual(c["kind"], "Deployment")
        self.assertIs(c["hostPort"]["enabled"], False)
        self.assertIs(c.get("hostNetwork", False), False)
        self.assertEqual(c["service"]["type"], "ClusterIP")

    def test_never_writes_ingress_status_or_admits_ingresses(self):
        c = clone_values()["controller"]
        self.assertEqual(c["extraArgs"]["update-status"], "false")
        self.assertIs(c["admissionWebhooks"]["enabled"], False)
        self.assertNotEqual(c["electionID"], f"{PROD}-leader")


def selector_names(node) -> list[tuple[str, set[str]]]:
    """(kind, names) for every label selector on app.kubernetes.io/name in a document:
    k8s matchLabels / matchExpressions and Calico selector strings."""
    found = []
    if isinstance(node, dict):
        labels = node.get("matchLabels")
        if isinstance(labels, dict) and NAME_KEY in labels:
            found.append(("matchLabels", {labels[NAME_KEY]}))
        for expr in node.get("matchExpressions") or []:
            if isinstance(expr, dict) and expr.get("key") == NAME_KEY:
                found.append(("matchExpressions", set(expr.get("values") or [])))
        sel = node.get("selector")
        if isinstance(sel, str) and NAME_KEY in sel:
            found.append(("calico", set(re.findall(r'"([^"]+)"', sel))))
        for value in node.values():
            found += selector_names(value)
    elif isinstance(node, list):
        for item in node:
            found += selector_names(item)
    return found


class Reach(unittest.TestCase):
    def test_selector_scan_sees_all_three_shapes(self):
        doc = {"a": {"matchLabels": {NAME_KEY: PROD}},
               "b": [{"matchExpressions": [{"key": NAME_KEY, "operator": "In",
                                            "values": [PROD, CLONE]}]}],
               "c": {"selector": f'{NAME_KEY} in {{"{PROD}", "rke2-traefik"}}'}}
        self.assertEqual(selector_names(doc),
                         [("matchLabels", {PROD}), ("matchExpressions", {PROD, CLONE}),
                          ("calico", {PROD, "rke2-traefik"})])

    def test_every_selector_that_admits_production_nginx_admits_the_clone(self):
        missing = []
        for rel in fleetlib.tracked_yaml():
            if rel == EXPOSE:
                continue
            for doc in fleetlib.load_docs(rel):
                for kind, names in selector_names(doc):
                    if PROD in names and CLONE not in names:
                        missing.append(f"{rel} ({kind})")
        self.assertEqual(missing, [], "add the clone as a peer (or it 503s after the flip)")

    def test_logs_of_the_clone_ship_with_production_nginx(self):
        flow = fleetlib.load_docs("monitoring-logging-flows/flow-ingress-nginx.yml")[0]
        names = {m["select"]["labels"][NAME_KEY] for m in flow["spec"]["match"]
                 if "select" in m}
        self.assertEqual(names, {PROD, CLONE})


if __name__ == "__main__":
    unittest.main()
