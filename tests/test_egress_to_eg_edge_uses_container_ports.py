"""An egress rule that allows the Envoy edge must allow its CONTAINER ports.

Calico evaluates a pod's egress after kube-proxy's DNAT, so a connection to the edge
VIP 192.168.1.68:443 is seen as eg-edge Envoy pod :10443 (Service edge 80->10080,
443->10443). A rule naming the eg-edge pods with ports [80, 443] looks right and
matches nothing. Five tenant hairpin rules were written that way, and they broke on
the 2026-12-28 LAN flip (infra-qwet.28): spider3's OIDC start-up timed out on
idp.mdapi.ch. Since then every egress rule naming eg-edge with an explicit port
list must carry 10443 (a rule with no port list allows every port and passes).
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
EDGE_TLS = 10443


def _tracked_yaml() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "*.yml", "*.yaml"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.split()
    return [ROOT / f for f in out]


def _rule_ports(rule: dict) -> list:
    """Ports of a k8s (rule.ports[].port) or Calico (rule.destination.ports) egress rule."""
    ports = [p.get("port") if isinstance(p, dict) else p for p in rule.get("ports") or []]
    dst = rule.get("destination")
    if isinstance(dst, dict):
        ports += list(dst.get("ports") or [])
    return ports


def edge_rules_missing_container_port(docs: list) -> list[str]:
    """Names of egress rules that select eg-edge with a port list lacking 10443."""
    bad = []
    for d in docs:
        if not isinstance(d, dict) or "NetworkPolicy" not in str(d.get("kind")):
            continue
        for rule in (d.get("spec") or {}).get("egress") or []:
            ports = _rule_ports(rule)
            if "eg-edge" in json.dumps(rule) and ports and EDGE_TLS not in ports:
                bad.append(f'{d["metadata"].get("namespace")}/{d["metadata"]["name"]} {ports}')
    return bad


class EgressToEdgeUsesContainerPorts(unittest.TestCase):
    def test_every_edge_egress_rule_allows_10443(self):
        bad = []
        for f in _tracked_yaml():
            try:
                docs = list(yaml.safe_load_all(f.read_text()))
            except (yaml.YAMLError, UnicodeDecodeError):
                continue
            bad += [f"{f.relative_to(ROOT)}: {b}" for b in edge_rules_missing_container_port(docs)]
        self.assertEqual(bad, [], "egress to eg-edge must allow the container port 10443")

    def test_the_check_catches_the_vip_port_mistake(self):
        rule = {"to": [{"namespaceSelector": {"matchLabels": {
            "kubernetes.io/metadata.name": "eg-edge"}}}],
            "ports": [{"protocol": "TCP", "port": 80}, {"protocol": "TCP", "port": 443}]}
        doc = {"kind": "NetworkPolicy", "metadata": {"name": "x", "namespace": "n"},
               "spec": {"egress": [rule]}}
        self.assertEqual(edge_rules_missing_container_port([doc]), ["n/x [80, 443]"])
        rule["ports"].append({"protocol": "TCP", "port": 10443})
        self.assertEqual(edge_rules_missing_container_port([doc]), [])

    def test_calico_destination_ports_are_read(self):
        doc = {"kind": "NetworkPolicy", "metadata": {"name": "c", "namespace": "n"},
               "spec": {"egress": [{"action": "Allow", "destination": {
                   "namespaceSelector": 'kubernetes.io/metadata.name == "eg-edge"',
                   "ports": [443]}}]}}
        self.assertEqual(edge_rules_missing_container_port([doc]), ["n/c [443]"])


if __name__ == "__main__":
    unittest.main()
