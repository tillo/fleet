"""zot gets enough startup time to parse its whole store before liveness may kill it.

WHY (2026-12-09): a new zot pod opens :5000 only after parsing every repo into its metaDB
(emptyDir, so each new pod parses from scratch). The 5 min budget was sized for 78 repos
(2026-11-07); the store now holds 143, and during the 11:22Z rollout, with node qua stalled
on disk I/O, the first pod was killed at 11:27:46 (exit 143) still "parsing next repo".
Its second start resumed and came up. 10 min keeps a slow parse alive; a zot that never
opens the port still fails its rollout, just later (RollingUpdate keeps the old pod serving).
"""

from __future__ import annotations

import unittest

import fleetlib

MIN_STARTUP_S = 600


def startup_budget_s(container: dict) -> int:
    probe = container.get("startupProbe") or {}
    return int(probe.get("periodSeconds", 10)) * int(probe.get("failureThreshold", 3))


class ZotStartupBudget(unittest.TestCase):
    def test_zot_container_may_start_for_ten_minutes(self):
        deploy = [d for d in fleetlib.load_docs("zot/zot-deploy.yml") if d.get("kind") == "Deployment"]
        self.assertEqual(len(deploy), 1)
        zot = [c for c in deploy[0]["spec"]["template"]["spec"]["containers"] if c["name"] == "zot"]
        self.assertEqual(len(zot), 1, "container named zot")
        self.assertGreaterEqual(startup_budget_s(zot[0]), MIN_STARTUP_S)


if __name__ == "__main__":
    unittest.main()
