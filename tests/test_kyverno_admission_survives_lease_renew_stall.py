"""A slow apiserver must not take a Kyverno admission replica down.

2026-12-31 (infra-q5p3w, ledger alert:KyvernoWebhookBypassed): on 2026-12-29 21:27:40Z the
admission leader could not renew its lease within the renew deadline ("Failed to renew
lease ... context deadline exceeded"). In Kyverno 1.20 le.Run() then returns and main()'s
deferred server.Stop() closes the webhook server, so the process exits 0 ("Completed") and
the requests it was serving fail open. Over 14 days 178 of 242 vpol/mpol fail-opens fell
within 20 min of such an admission container restart.

Kyverno derives the lease timings from one flag: RenewDeadline = 5 x RetryPeriod,
LeaseDuration = 6 x RetryPeriod (pkg/leaderelection). The default 2s gives a 10 s deadline.
"""
from __future__ import annotations

import re
import unittest

import yaml

from tests.fleetlib import repo_root

MIN_RENEW_DEADLINE_S = 25


def seconds(value: str) -> float:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m)", str(value))
    if not match:
        raise ValueError(f"not a Go duration in ms/s/m: {value!r}")
    number, unit = float(match.group(1)), match.group(2)
    return number * {"ms": 0.001, "s": 1, "m": 60}[unit]


def retry_period_s() -> float:
    values = yaml.safe_load((repo_root() / "kyverno" / "values.yml").read_text())
    args = values["admissionController"]["container"].get("extraArgs", {})
    return seconds(args.get("leaderElectionRetryPeriod", "2s"))


class AdmissionSurvivesLeaseRenewStall(unittest.TestCase):
    def test_renew_deadline_outlasts_a_short_apiserver_stall(self):
        self.assertGreaterEqual(5 * retry_period_s(), MIN_RENEW_DEADLINE_S)

    def test_duration_parser(self):
        self.assertEqual(seconds("5s"), 5)
        self.assertEqual(seconds("1500ms"), 1.5)
        self.assertEqual(seconds("1m"), 60)
        with self.assertRaises(ValueError):
            seconds("5")


if __name__ == "__main__":
    unittest.main()
