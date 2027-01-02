"""The jump-bastion egress fence: private egress wholesale, public only to named peers.

infra-zrct (learn window 2026-11-05 .. 12-26, sampler 12-26/27, analysis
~/jump-netpol-analysis-20261226.md). The seat is an ops seat: its in-cluster and LAN
destinations never converge, so RFC1918 is allowed wholesale and the fence is the public
internet. Every public peer allowed here has a measured owner; everything else public is
logged, then denied.

What breaks the access path of last resort if this regresses:
  * a private range missing from the first rule cuts kubectl, DNS, git or ssh to the LAN;
  * the policy selecting more than the bastion pod would fence guacamole/guacd/guac-pg
    and the volsync movers, whose own policies are a later slice;
  * an Ingress type would default-deny sslh and Guacamole's VNC/ssh into the seat;
  * a missing trailing Log would leave a block unanswerable in netpol_flows.
"""

from __future__ import annotations

import ipaddress
import unittest

import yaml

from tests.fleetlib import repo_root

ENFORCE = repo_root() / "jump" / "netpol" / "jump-bastion-egress-enforce.yml"
LEARN = repo_root() / "jump" / "netpol" / "jump-netpol-learn.yml"
PRIVATE = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
ESTATE_BLOCK = ipaddress.ip_network("31.3.128.48/28")


def load(path) -> dict:
    return yaml.safe_load(path.read_text())


def spec() -> dict:
    return load(ENFORCE)["spec"]


def public_allows() -> list[dict]:
    out = []
    for r in spec()["egress"]:
        nets = (r.get("destination") or {}).get("nets") or []
        if r["action"] == "Allow" and set(nets) != PRIVATE:
            out.append(r)
    return out


class JumpBastionEgressEnforce(unittest.TestCase):
    def test_selects_only_the_bastion_egress(self):
        s = spec()
        self.assertEqual(s["selector"], 'app == "jump-bastion"')
        self.assertEqual(s["types"], ["Egress"])
        self.assertNotIn("ingress", s)

    def test_first_rule_allows_every_private_range_on_any_port(self):
        first = spec()["egress"][0]
        self.assertEqual(first["action"], "Allow")
        self.assertEqual(set(first["destination"]["nets"]), PRIVATE)
        self.assertNotIn("protocol", first)
        self.assertNotIn("ports", first["destination"])

    def test_ends_in_log_then_unconditional_deny(self):
        self.assertEqual(spec()["egress"][-2:], [{"action": "Log"}, {"action": "Deny"}])

    def test_public_allows_are_narrow_and_public(self):
        allows = public_allows()
        self.assertTrue(allows)
        for r in allows:
            for n in r["destination"]["nets"]:
                net = ipaddress.ip_network(n)
                self.assertFalse(net.is_private, n)
                self.assertGreaterEqual(net.prefixlen, 23, f"{n} too wide for a named peer")
                if not net.subnet_of(ESTATE_BLOCK):
                    self.assertIn("ports", r["destination"], f"{n} open on every port")

    def test_kyos_ipsec_relay_reaches_its_gateway_on_ike_ports_only(self):
        # jump-bastion bin/kyos-ipsec-relay.sh: wstunnel server re-emits vm-fivephon-mda's
        # IKE/NAT-T as real UDP to the gateway (sampler 12-28). Denying it cuts that VPN.
        rules = [r for r in public_allows() if "212.147.68.130/32" in r["destination"]["nets"]]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["protocol"], "UDP")
        self.assertEqual(rules[0]["destination"]["nets"], ["212.147.68.130/32"])
        self.assertEqual(sorted(rules[0]["destination"]["ports"]), [500, 4500])

    def test_delegated_dns_secondaries_answer_on_53_only(self):
        # bind-zone-change step 6c proves a change by `dig @<secondary> <zone> SOA` on both
        # delegated secondaries; dig is not proxied. Ad-hoc public resolvers stay denied.
        secondaries = ["204.42.254.5/32", "69.65.50.223/32"]
        rules = [r for r in public_allows() if sorted(r["destination"]["nets"]) == secondaries]
        self.assertEqual(sorted(r["protocol"] for r in rules), ["TCP", "UDP"])
        for r in rules:
            self.assertEqual(r["destination"]["ports"], [53])

    def test_evaluated_before_the_learn_policy_and_learn_no_longer_selects_it(self):
        self.assertLess(spec()["order"], load(LEARN)["spec"]["order"])
        self.assertEqual(load(LEARN)["spec"]["selector"], 'app != "jump-bastion"')


if __name__ == "__main__":
    unittest.main()
