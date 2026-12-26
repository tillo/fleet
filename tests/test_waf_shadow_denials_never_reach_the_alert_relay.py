"""The WAF shadow's denials are verdicts on mirrored traffic, not edge blocks.

edge-pp-nginx mirrors live requests to the eg-poc/waf-shadow Envoy proxies
(infra-qwet.4 b), whose Coraza judges them and logs "Coraza: Access denied"
for every attack it would block. Nobody is blocked: the mirror discards the
reply. But the shadow sees the nginx pod as the client (a 10.52.x "trusted"
source) and the pod IP as the host, so each mirrored attack raised
ModSecBlockLikelyFalsePositive (host=10.52.2.43, client=edge-pp-nginx pod,
rule 949110). That was 78 O2 incidents in 7 days (infra-ro7ec), which reopened
the row after infra-qwet.7 closed.

The flow must keep shipping denials from real edge proxies (Gateway eg), and
ship none from the shadow Gateway's pods. Banzai ClusterFlow `match` rules are
evaluated in order and the first one that matches wins.
"""
import unittest

import yaml

from tests import fleetlib

FLOW = "monitoring-logging-flows/flow-envoy-gateway-waf.yml"

## Label sets read off the live pods on 2026-12-15.
PROXY = {
    "app.kubernetes.io/component": "proxy",
    "app.kubernetes.io/managed-by": "envoy-gateway",
    "app.kubernetes.io/name": "envoy",
    "gateway.envoyproxy.io/owning-gateway-namespace": "eg-poc",
}
SHADOW_POD = {**PROXY, "gateway.envoyproxy.io/owning-gateway-name": "waf-shadow"}
EDGE_POD = {**PROXY, "gateway.envoyproxy.io/owning-gateway-name": "eg"}


def routed(labels: dict, container: str) -> bool:
    """Would the ClusterFlow take this container's lines? First matching rule wins."""
    flow = yaml.safe_load((fleetlib.repo_root() / FLOW).read_text())
    for rule in flow["spec"]["match"]:
        (kind, sel), = rule.items()
        want = sel.get("labels") or {}
        names = sel.get("container_names")
        if all(labels.get(k) == v for k, v in want.items()) and (not names or container in names):
            return kind == "select"
    return False


class ShadowDenialsStayOut(unittest.TestCase):
    def test_edge_proxy_denials_are_shipped(self):
        self.assertTrue(routed(EDGE_POD, "envoy"))

    def test_shadow_proxy_denials_are_not_shipped(self):
        self.assertFalse(routed(SHADOW_POD, "envoy"))


if __name__ == "__main__":
    unittest.main()
