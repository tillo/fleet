"""Unbound must notice by itself when Technitium comes back (infra-ufnp6.3).

2026-12-08: after the cluster cold start, Unbound (.1) came up before Technitium (.54) served.
It marked .54 down in its infrastructure cache and kept timing out on every forwarded name
(home.tillo.ch, cm.mdapi.ch, every external name) for 10+ minutes, while split-zone names
still answered and the readiness probe stayed green. Only a rollout restart fixed it.

Unbound 1.26 defaults: infra-keep-probing no (a host marked down is probed only when a query
happens to pick it, one at a time) and infra-host-ttl 900 (the down verdict lives 15 min).
.54 is the ONLY forwarder for "." and the internal zones, so the down verdict blocks everything.
"""

import re
import unittest

import fleetlib

FILE = "split-horizon/unbound-cm.yml"
MAX_INFRA_HOST_TTL = 120


def server_options() -> dict[str, str]:
    (cm,) = [d for d in fleetlib.load_docs(FILE) if d.get("kind") == "ConfigMap"]
    conf = cm["data"]["unbound.conf"]
    server = conf.split("server:", 1)[1].split("forward-zone:", 1)[0]
    return dict(re.findall(r"^\s*([\w-]+):\s*(\S+)", server, re.M))


class UnboundReprobesDownForwarder(unittest.TestCase):
    def test_keeps_probing_a_down_host(self):
        self.assertEqual(server_options().get("infra-keep-probing"), "yes")

    def test_down_verdict_expires_within_two_minutes(self):
        self.assertLessEqual(int(server_options().get("infra-host-ttl", "900")), MAX_INFRA_HOST_TTL)


if __name__ == "__main__":
    unittest.main()
