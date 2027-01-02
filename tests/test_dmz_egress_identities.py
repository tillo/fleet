"""Internet-facing pods with their own DMZ address (infra-l3q1).

A pod egresses as its NODE (Canal masquerade), so the router cannot name it as a source.
The fix (user decision 2026-11-06) gives each such workload its own DMZ address through
Multus, as the pod's PRIMARY interface (`v1.multus-cni.io/default-network`): one
NetworkAttachmentDefinition per workload in namespace dmz-egress, static IPAM, on the
DMZ (VLAN 20, 192.168.7.0/24, internet-only) rather than the LAN.

What would silently break it:
  * a NAD with `"ipam": {}` (the Harvester VM NADs): a plain container comes up with no
    address at all;
  * an address inside Technitium's DMZ pool (.150-.253) or reused by a second NAD: two
    hosts answer ARP for it;
  * the pod keeping cluster DNS: with no cluster interface, kube-dns is unreachable;
  * two replicas of one static address (a Deployment with RollingUpdate, replicas > 1).
"""

from __future__ import annotations

import functools
import ipaddress
import json
import unittest

from tests.fleetlib import load_docs, tracked_yaml

NAMESPACE = "dmz-egress"
ANNOTATION = "v1.multus-cni.io/default-network"
DMZ = ipaddress.ip_network("192.168.7.0/24")
GATEWAY = "192.168.7.254"
RESOLVER = "192.168.7.1"
# A workload that is itself a resolver (opennic-tier2) may ask itself instead.
SELF = "127.0.0.1"
# Technitium scope `dmz` excludes .1-.149 from its pool; .1 and .254 are the router.
STATIC_SLICE = range(2, 150)
# All four moved 2026-12-29: ntppool-agent (pilot), chrony, opennic-tier2, mirror-ceph.
EXPECTED = {"ntppool-agent", "chrony", "opennic-tier2", "mirror-ceph"}


@functools.lru_cache(maxsize=1)
def _docs() -> tuple[tuple[str, dict], ...]:
    return tuple((rel, doc) for rel in tracked_yaml() for doc in load_docs(rel))


def dmz_nads() -> dict[str, dict]:
    return {
        d["metadata"]["name"]: json.loads(d["spec"]["config"])
        for _, d in _docs()
        if d.get("kind") == "NetworkAttachmentDefinition"
        and d.get("metadata", {}).get("namespace") == NAMESPACE
    }


def dmz_workloads() -> list[tuple[str, dict]]:
    out = []
    for rel, d in _docs():
        tpl = (d.get("spec") or {}).get("template") or {}
        ann = (tpl.get("metadata") or {}).get("annotations") or {}
        if ann.get(ANNOTATION, "").startswith(NAMESPACE + "/"):
            out.append((rel, d))
    return out


def nad_address(cfg: dict) -> ipaddress.IPv4Interface:
    (addr,) = cfg["ipam"]["addresses"]
    return ipaddress.ip_interface(addr["address"])


class DmzNadShape(unittest.TestCase):
    def test_expected_workloads_have_a_nad(self):
        self.assertEqual(set(dmz_nads()) & EXPECTED, EXPECTED)

    def test_every_nad_is_a_static_dmz_bridge(self):
        for name, cfg in dmz_nads().items():
            with self.subTest(nad=name):
                self.assertEqual(cfg["type"], "bridge")
                self.assertEqual(cfg["bridge"], "mgmt-br")
                self.assertEqual(cfg["vlan"], 20)
                self.assertEqual(cfg["ipam"]["type"], "static")
                iface = nad_address(cfg)
                self.assertEqual(iface.network, DMZ)
                self.assertIn(int(iface.ip) & 0xFF, STATIC_SLICE)
                self.assertEqual(cfg["ipam"]["routes"], [{"dst": "0.0.0.0/0", "gw": GATEWAY}])

    def test_addresses_are_unique(self):
        ips = [nad_address(c).ip for c in dmz_nads().values()]
        self.assertEqual(len(ips), len(set(ips)))


class DmzWorkloadShape(unittest.TestCase):
    def test_expected_workloads_are_attached(self):
        names = {d["metadata"]["name"] for _, d in dmz_workloads()}
        self.assertEqual(names & EXPECTED, EXPECTED)

    def test_every_attached_workload_is_sound(self):
        nads = dmz_nads()
        for rel, d in dmz_workloads():
            spec, pod = d["spec"], d["spec"]["template"]["spec"]
            with self.subTest(workload=rel):
                ref = d["spec"]["template"]["metadata"]["annotations"][ANNOTATION]
                self.assertIn(ref.split("/", 1)[1], nads)
                self.assertEqual(pod.get("dnsPolicy"), "None")
                servers = pod["dnsConfig"]["nameservers"]
                self.assertTrue(servers)
                self.assertLessEqual(set(servers), {RESOLVER, SELF})
                self.assertLessEqual(spec.get("replicas", 1), 1)
                if d["kind"] == "Deployment":
                    # RollingUpdate (the default) briefly runs two pods on one address.
                    self.assertEqual(spec.get("strategy", {}).get("type"), "Recreate")


def services_selecting(labels: dict) -> list[tuple[str, dict]]:
    return [(rel, d) for rel, d in _docs()
            if d.get("kind") == "Service"
            and (d.get("spec") or {}).get("selector")
            and d["spec"]["selector"].items() <= labels.items()]


class DmzServiceShape(unittest.TestCase):
    """A Service in front of a DMZ pod gets the pod's DMZ address as its endpoint.
    With externalTrafficPolicy Local, kube-proxy DNATs to it without SNAT and the pod
    answers through its own gateway, past the node's conntrack: clients see replies
    from 192.168.7.x and drop them (chrony, 2026-12-29). Cluster masquerades."""

    def test_no_local_traffic_policy_in_front_of_a_dmz_pod(self):
        for rel, d in dmz_workloads():
            labels = d["spec"]["template"]["metadata"].get("labels") or {}
            for srel, svc in services_selecting(labels):
                with self.subTest(service=srel):
                    self.assertNotEqual(svc["spec"].get("externalTrafficPolicy"), "Local")


if __name__ == "__main__":
    unittest.main()
