"""The AIO apache pods admit only the callers the learn window proved, and deny the rest.

infra-az8.4.2 (finding infra-o4i3m): Nextcloud trusts the whole pod CIDR as reverse
proxies (trusted_proxies 4 = 10.52.0.0/16), so any pod reaching apache DIRECTLY can forge
X-Forwarded-For, the client IP that brute-force throttling and the audit log rely on.
Narrowing trusted_proxies cannot fix it (ingress-nginx pod IPs churn); limiting who may
CONNECT does.

learn.nextcloud-aio-apache (Log + Allow, both namespaces) ran from 2026-11-16 to
2026-12-04; journald suppression 0 on every node. netpol_flows held 2026-11-20 onwards
(stream retention). Attributed by the Calico interface of the receiving pod and the
sender's own interface where it logged locally, with the reboot-replay hours excluded
(see the analysis), the only callers in both namespaces were:
  * rke2-ingress-nginx (every hour; cloud.*, /onlyoffice, /standalone-signaling, /push),
  * nextcloud-aio-notify-push (NEXTCLOUD_URL http://nextcloud-aio-apache:1100x),
  * nextcloud-aio-nextcloud (start-up wait loop),
plus one 2-hour burst from a Windmill default worker (12-02 06-07Z) that no script in
~/windmill or ~/fleet explains: an ad-hoc probe, deliberately NOT admitted.
OnlyOffice, Talk signalling, overwrite.cli.url and the status VMProbe all use the public
hostname, i.e. ingress-nginx. Analysis: ~/nextcloud-aio-apache-netpol-analysis-20261204.md.

Pinned here:
  * The learn policies are gone (their trailing Allow would defeat enforcement).
  * Ingress only, TCP 11000 only; each ends Log then Deny; no unconditional Allow.
  * ingress-nginx/Traefik stay allowed (dual list, as tv / meshcentral).
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

PORT = {"ports": [11000]}
INGRESS_CONTROLLERS = {
    "action": "Allow", "protocol": "TCP",
    "source": {"namespaceSelector": 'kubernetes.io/metadata.name == "kube-system"',
               "selector": 'app.kubernetes.io/name in {"rke2-ingress-nginx", "edge-pp-nginx", "rke2-traefik"}'},
    "destination": PORT,
}


def same_namespace_callers(ns: str) -> dict:
    return {
        "action": "Allow", "protocol": "TCP",
        "source": {"namespaceSelector": f'kubernetes.io/metadata.name == "{ns}"',
                   "selector": 'io.kompose.service in {"nextcloud-aio-notify-push", '
                               '"nextcloud-aio-nextcloud"}'},
        "destination": PORT,
    }


## The Envoy edge (eg-edge/edge), in every namespace whose bundles are on the edge
## (edge.mdapi.ch/listeners: "true"). envuassu joined 2026-12-23 with envuassu.ch
## (infra-qwet.9), nextcloud 2026-12-24 with cloud.mdapi.ch (infra-qwet.18);
## tests/test_edge_hosts.py requires any policy there that admits nginx to admit Envoy too.
ENVOY_EDGE = {
    "action": "Allow", "protocol": "TCP",
    "source": {"namespaceSelector": 'kubernetes.io/metadata.name == "eg-edge"',
               "selector": 'gateway.envoyproxy.io/owning-gateway-name == "edge"'},
    "destination": PORT,
}
ON_THE_EDGE = {"envuassu", "nextcloud"}

LOG_DENY = [{"action": "Log"}, {"action": "Deny"}]
BUNDLES = {"nextcloud": "nextcloud/nextcloud/kustomize",
           "envuassu": "envuassu/nextcloud/kustomize"}
ENFORCE = "nextcloud-aio-apache-netpol-enforce.yaml"
LEARN = "nextcloud-aio-apache-netpol-learn.yaml"


def load(path: str) -> dict:
    return yaml.safe_load((repo_root() / path).read_text())


class NextcloudAioApacheEnforcePolicy(unittest.TestCase):
    def test_learn_policies_are_gone_and_unlisted(self):
        for ns, kdir in BUNDLES.items():
            with self.subTest(ns=ns):
                self.assertFalse((repo_root() / kdir / LEARN).exists())
                self.assertNotIn(LEARN, load(f"{kdir}/kustomization.yaml")["resources"])

    def test_enforce_policy_is_listed(self):
        for ns, kdir in BUNDLES.items():
            with self.subTest(ns=ns):
                self.assertIn(ENFORCE, load(f"{kdir}/kustomization.yaml")["resources"])

    def test_each_policy_admits_exactly_the_proven_callers(self):
        for ns, kdir in BUNDLES.items():
            with self.subTest(ns=ns):
                doc = load(f"{kdir}/{ENFORCE}")
                self.assertEqual(doc["apiVersion"], "crd.projectcalico.org/v1")
                self.assertEqual(doc["kind"], "NetworkPolicy")
                self.assertEqual(doc["metadata"],
                                 {"name": "enforce.nextcloud-aio-apache", "namespace": ns})
                spec = doc["spec"]
                self.assertEqual(spec["order"], 500)
                self.assertEqual(spec["selector"], 'io.kompose.service == "nextcloud-aio-apache"')
                self.assertEqual(spec["types"], ["Ingress"])
                self.assertNotIn("egress", spec)
                edge = [ENVOY_EDGE] if ns in ON_THE_EDGE else []
                self.assertEqual(spec["ingress"],
                                 [INGRESS_CONTROLLERS, *edge, same_namespace_callers(ns), *LOG_DENY])


if __name__ == "__main__":
    unittest.main()
