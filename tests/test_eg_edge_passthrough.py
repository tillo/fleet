"""infra-qwet.12: eg-edge holds its own VIP and passes unmigrated hosts to nginx.

User decision 2026-12-14: Envoy gets a VIP of its own (192.168.1.68) and the
bpi-r4 80/443 DNATs flip to it. .191 stays with ingress-expose: Harvester's
registerExposeService and f/heal/ingress_vip_guard both keep it there.

Every SNI that has not moved to an HTTPRoute is passed through untouched to
edge-pp-nginx (the PROXY-speaking clone), with PROXY v2, so nginx keeps the
real client address. A GA TLSRoute must name hostnames, so the catch-all lists
a wildcard and the apex for each hosted zone; a zone missing from that list
is refused at the TLS handshake after the flip. tools/edge_catchall.py checks
the list against the live Ingresses.
"""
import json
import subprocess
import sys
import tempfile
import unittest

from tests import fleetlib

sys.path.insert(0, str(fleetlib.repo_root() / "tools"))
import edge_catchall  # noqa: E402  (tools/ is scripts, not a package)

VIP = "192.168.1.68"
BACKEND = {"name": "edge-pp-nginx-controller", "namespace": "kube-system"}


def docs():
    found = []
    for path in sorted((fleetlib.repo_root() / "eg-edge").glob("*.y*ml")):
        found += fleetlib.load_docs(path.relative_to(fleetlib.repo_root()).as_posix())
    return found


def one(kind: str, name: str) -> dict:
    (doc,) = [d for d in docs() if d.get("kind") == kind and d["metadata"]["name"] == name]
    return doc


class Vip(unittest.TestCase):
    def test_envoy_owns_its_own_metallb_address_never_191(self):
        svc = one("EnvoyProxy", "edge-proxy")["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(svc["type"], "LoadBalancer")
        self.assertEqual(svc["loadBalancerClass"], "metallb")
        self.assertEqual(svc["annotations"], {"metallb.io/loadBalancerIPs": VIP})
        self.assertEqual(svc["externalTrafficPolicy"], "Local")

    def test_the_vip_is_inside_the_metallb_pool_and_not_the_jump_gap(self):
        pool = fleetlib.load_docs("metallb-pools/prod-pool.yml")[0]["spec"]["addresses"]
        last = int(VIP.rsplit(".", 1)[1])
        ranges = [tuple(int(a.rsplit(".", 1)[1]) for a in r.split("-")) for r in pool]
        self.assertTrue(any(lo <= last <= hi for lo, hi in ranges))
        self.assertNotEqual(last, 62)


class Passthrough(unittest.TestCase):
    def test_tls_catch_all_goes_to_the_proxy_nginx_on_443(self):
        route = one("TLSRoute", "nginx-passthrough")["spec"]
        self.assertEqual(route["parentRefs"], [{"name": "edge", "sectionName": "passthru"}])
        self.assertEqual(route["rules"][0]["backendRefs"], [{**BACKEND, "port": 443}])

    def test_http_catch_all_goes_to_the_proxy_nginx_on_80(self):
        route = one("HTTPRoute", "nginx-http")["spec"]
        self.assertEqual(route["parentRefs"], [{"name": "edge", "sectionName": "http"}])
        self.assertNotIn("hostnames", route)
        self.assertEqual(route["rules"][0]["backendRefs"], [{**BACKEND, "port": 80}])

    def test_both_routes_speak_proxy_v2_and_keep_the_gateway_buffers(self):
        btp = one("BackendTrafficPolicy", "nginx-proxy-protocol")["spec"]
        self.assertEqual(btp["proxyProtocol"], {"version": "V2"})
        self.assertEqual(btp["mergeType"], "StrategicMerge")
        self.assertEqual({(t["kind"], t["name"]) for t in btp["targetRefs"]},
                         {("TLSRoute", "nginx-passthrough"), ("HTTPRoute", "nginx-http")})

    def test_kube_system_grants_exactly_these_routes_the_proxy_nginx(self):
        grant = one("ReferenceGrant", "eg-edge-to-edge-pp-nginx")
        self.assertEqual(grant["metadata"]["namespace"], "kube-system")
        self.assertEqual({(f["kind"], f["namespace"]) for f in grant["spec"]["from"]},
                         {("TLSRoute", "eg-edge"), ("HTTPRoute", "eg-edge")})
        self.assertEqual(grant["spec"]["to"], [{"group": "", "kind": "Service",
                                                "name": BACKEND["name"]}])

    def test_the_eg_edge_namespace_may_attach_routes(self):
        bundle = fleetlib.load_docs("eg-edge/fleet.yaml")[0]
        self.assertEqual(bundle["namespaceLabels"]["edge.mdapi.ch/listeners"], "true")

    def test_catch_all_hostnames_are_wildcard_plus_apex_of_every_zone(self):
        names = one("TLSRoute", "nginx-passthrough")["spec"]["hostnames"]
        self.assertEqual(names, edge_catchall.hostnames(edge_catchall.ZONES, edge_catchall.TERMINATED))

    def test_a_terminated_wildcard_has_its_edge_listener(self):
        # Passthrough and an HTTPS listener must never both claim "*.<zone>": two filter
        # chains with the same server name on :443. A zone whose wildcard the edge
        # terminates is dropped from the passthrough and must have that listener.
        listeners = {l.get("hostname") for f in fleetlib.tracked_yaml() for d in fleetlib.load_docs(f)
                     if d.get("kind") == "ListenerSet" for l in d["spec"]["listeners"]}
        for zone in edge_catchall.TERMINATED:
            with self.subTest(zone=zone):
                self.assertIn(f"*.{zone}", listeners)
                self.assertIn(zone, edge_catchall.ZONES)


class CatchallTool(unittest.TestCase):
    def test_zone_is_the_last_two_labels(self):
        self.assertEqual(edge_catchall.zone("tv.files.mdapi.ch"), "mdapi.ch")
        self.assertEqual(edge_catchall.zone("*.pages.mdapi.ch"), "mdapi.ch")
        self.assertEqual(edge_catchall.zone("coiffuredreams.ch"), "coiffuredreams.ch")

    def test_hostnames_are_sorted_wildcard_then_apex(self):
        self.assertEqual(edge_catchall.hostnames({"b.ch", "a.org"}),
                         ["*.a.org", "a.org", "*.b.ch", "b.ch"])

    def test_a_terminated_zone_keeps_only_its_apex(self):
        self.assertEqual(edge_catchall.hostnames({"b.ch", "a.org"}, {"b.ch"}),
                         ["*.a.org", "a.org", "b.ch"])

    def test_missing_names_the_zones_of_uncovered_hosts(self):
        items = {"items": [{"spec": {"rules": [{"host": "x.mdapi.ch"}, {"host": "y.new.ch"},
                                               {"http": {}}]}}]}
        self.assertEqual(edge_catchall.missing(items, {"mdapi.ch"}), ["new.ch"])

    def test_missing_counts_server_alias_hosts(self):
        ## 2026-12-14: coders.ch and lithia.eu lived only in the mail Ingresses'
        ## server-alias, so the check passed while Envoy refused their SNI.
        alias = "nginx.ingress.kubernetes.io/server-alias"
        items = {"items": [{"metadata": {"annotations": {alias: "a.x.ch, b.y.eu"}},
                            "spec": {"rules": [{"host": "m.mdapi.ch"}]}}]}
        self.assertEqual(edge_catchall.missing(items, {"mdapi.ch"}), ["x.ch", "y.eu"])

    def test_missing_counts_tls_hosts(self):
        items = {"items": [{"spec": {"tls": [{"hosts": ["t.only-tls.ch"]}],
                                     "rules": [{"host": "m.mdapi.ch"}]}}]}
        self.assertEqual(edge_catchall.missing(items, {"mdapi.ch"}), ["only-tls.ch"])

    def test_cli_exits_1_and_names_the_zone_when_one_is_missing(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({"items": [{"spec": {"rules": [{"host": "a.not-hosted.example"}]}}]}, f)
            f.flush()
            run = subprocess.run([sys.executable, "tools/edge_catchall.py", f.name],
                                 cwd=fleetlib.repo_root(), capture_output=True, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertIn("not-hosted.example", run.stdout)

    def test_cli_exits_0_when_every_host_is_covered(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({"items": [{"spec": {"rules": [{"host": "gitlab.mdapi.ch"}]}}]}, f)
            f.flush()
            run = subprocess.run([sys.executable, "tools/edge_catchall.py", f.name],
                                 cwd=fleetlib.repo_root(), capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
