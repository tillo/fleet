"""A key's budget reset lands within about a minute of its window boundary.

litellm's reset job sets spend to 0 on every key whose budget_reset_at has
passed, at whatever tick it happens to run. Spend made between the boundary and
that tick is therefore wiped with the old window and never counts against the
new one. With the upstream default tick (597-605 s) that was measured on
2026-11-20 on seat-jump: 8.30 USD over 84 requests, about 20% of a 40 USD daily
cap, escaped (infra-8f4.72).

The tick is the only bound on that gap, so it is pinned here. The job releases
its Redis lease when it finishes, so each replica sweeps on its own short tick.
"""

import pathlib
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
MAX_TICK_SECONDS = 70
UPSTREAM_JITTER_CAP = 30


def general_settings() -> dict:
    config = yaml.safe_load(yaml.safe_load(CONFIG.read_text())["data"]["config.yaml"])
    return config["general_settings"]


def longest_tick(settings: dict) -> int:
    """Mirror proxy_server: interval = min + randint(0, min(30, max - min))."""
    low = settings["proxy_budget_rescheduler_min_time"]
    high = settings["proxy_budget_rescheduler_max_time"]
    return low + min(UPSTREAM_JITTER_CAP, high - low)


class BudgetResetTick(unittest.TestCase):
    def test_both_bounds_are_set_as_integers(self):
        settings = general_settings()
        for name in ("proxy_budget_rescheduler_min_time", "proxy_budget_rescheduler_max_time"):
            self.assertIsInstance(settings.get(name), int, name)

    def test_max_is_not_below_min(self):
        settings = general_settings()
        self.assertGreaterEqual(
            settings["proxy_budget_rescheduler_max_time"], settings["proxy_budget_rescheduler_min_time"]
        )

    def test_longest_tick_keeps_post_boundary_spend_gap_near_a_minute(self):
        self.assertLessEqual(longest_tick(general_settings()), MAX_TICK_SECONDS)

    def test_longest_tick_mirrors_upstream_jitter_cap(self):
        self.assertEqual(
            longest_tick({"proxy_budget_rescheduler_min_time": 10, "proxy_budget_rescheduler_max_time": 100}), 40
        )
        self.assertEqual(
            longest_tick({"proxy_budget_rescheduler_min_time": 55, "proxy_budget_rescheduler_max_time": 65}), 65
        )


if __name__ == "__main__":
    unittest.main()
