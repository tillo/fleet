"""The akeyless-pg-bridge learn-mode egress policy must never block.

infra-j4em (user decision 2026-12-26, option A): the bridge pod forwards the CM-VM
gateway's wg_csm traffic into the whole Service CIDR. Before an enforcing egress fence
is written, a learn window names what the tunnel really reaches (the API server shows up
only as post-DNAT node IPs). A selected endpoint default-denies every direction in
`types`, so the policy is `Log` then an unconditional `Allow`; losing that Allow cuts
the dynamic-secret producers, gateway k8s auth and gateway logging at once.

Known, high-volume destinations skip the Log: DNS to kube-dns, and the cribl leader's
HEC port 8088 (the gateway opens a new connection per batch, about 16/s measured on the
bpi-r4 conntrack 2026-12-29).
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

PRE_ALLOWED_PORTS = {53, 8088}


def policy() -> dict:
    path = repo_root() / "akeyless-pg-bridge" / "bridge-netpol-learn.yml"
    return yaml.safe_load(path.read_text())


def egress() -> list[dict]:
    return policy()["spec"]["egress"]


def ports(rule: dict) -> set[int]:
    return set((rule.get("destination") or {}).get("ports") or [])


class BridgeLearnPolicy(unittest.TestCase):
    def test_selects_the_bridge_pod_egress_only(self):
        spec = policy()["spec"]
        self.assertEqual(spec["selector"], 'app == "akeyless-pg-bridge"')
        self.assertEqual(spec["types"], ["Egress"])
        self.assertNotIn("ingress", spec)

    def test_last_rule_is_an_unconditional_allow(self):
        self.assertEqual(egress()[-1], {"action": "Allow"})

    def test_exactly_one_log_rule_right_before_the_final_allow(self):
        rules = egress()
        self.assertEqual([r["action"] for r in rules].count("Log"), 1)
        self.assertEqual(rules[-2], {"action": "Log"})

    def test_no_rule_denies(self):
        self.assertTrue(all(r["action"] in {"Allow", "Log"} for r in egress()))

    def test_only_dns_and_cribl_hec_skip_the_log(self):
        rules = egress()
        before_log = rules[: rules.index({"action": "Log"})]
        self.assertTrue(before_log, "DNS and HEC should be pre-allowed")
        for r in before_log:
            self.assertEqual(r["action"], "Allow")
            self.assertTrue(ports(r) and ports(r) <= PRE_ALLOWED_PORTS, f"unexpected pre-allow: {r}")
            self.assertIn("selector", r["destination"], f"pre-allow by selector only: {r}")
        self.assertEqual(set().union(*(ports(r) for r in before_log)), PRE_ALLOWED_PORTS)


if __name__ == "__main__":
    unittest.main()
