"""The o2-sre-agent container must get memory above its measured peak.

2026-12-08 (infra-r9mzd.161, o2 infra-ig0jn): with a 2Gi limit the agent's daily peak
sat at the limit itself on 12-01, 12-02 and 12-05 (2044-2045 MiB) and the kernel
OOM-killed it on 12-01, 12-04 (twice) and 12-08, the last one 57 s after a container
start (cold plugin install). A peak pinned at the limit only proves the need is above
it, so the limit gets 1.5x the capped ceiling; the request stays at 1Gi because the
nodes' memory requests are already ~91% allocated and the request is what schedules.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

CAPPED_PEAK_MIB = 2045   # max_over_time 1d, o2-sre-agent agent container, 2026-12-05
UNITS = {"Mi": 1, "Gi": 1024}


def mib(q: str) -> float:
    for suffix, factor in UNITS.items():
        if q.endswith(suffix):
            return float(q[: -len(suffix)]) * factor
    raise ValueError(f"unsupported quantity {q!r}")


def agent_resources() -> dict:
    docs = yaml.safe_load_all((repo_root() / "openobserve" / "o2-sre-agent.yml").read_text())
    dep = next(d for d in docs if d and d.get("kind") == "Deployment"
               and d["metadata"]["name"] == "o2-sre-agent")
    agent = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "agent")
    return agent["resources"]


class O2SreAgentMemory(unittest.TestCase):
    def test_limit_is_well_above_the_capped_peak(self):
        self.assertGreaterEqual(mib(agent_resources()["limits"]["memory"]), 1.5 * CAPPED_PEAK_MIB)

    def test_request_is_unchanged_at_one_gib(self):
        self.assertEqual(mib(agent_resources()["requests"]["memory"]), 1024)

    def test_quantities(self):
        self.assertEqual(mib("3Gi"), 3072)
        with self.assertRaises(ValueError):
            mib("3G")


if __name__ == "__main__":
    unittest.main()
