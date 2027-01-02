"""The Kyverno reports controller must get memory above what it was measured to need.

2026-12-04..07 (infra-r9mzd.127, o2 infra-im68y / infra-0rtcb): the chart 3.10.0 default
(limit 128Mi, request 64Mi) applied because kyverno/values.yml never set
reportsController.resources. Every one of the 7 reports-controller pods seen in those
4 days peaked at 126-127.7 MiB, the limit itself, and the kernel OOM-killed them 186
times. A peak pinned at the limit only proves the need is ABOVE it, so the new limit is
4x the old ceiling, and the real peak is re-measured once nothing caps it.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

CAPPED_PEAK_MIB = 127.7   # max_over_time 4d, all reports-controller pods, 2026-12-07
## Uncapped, the leader reached 482.3 MiB within 14 h of the 512Mi rollout (no OOM, 1130
## PolicyReports and growing): the limit must leave at least 2x that measured peak.
MEASURED_PEAK_MIB = 482.3  # kyverno-reports-controller-7db88f779-gf7hq, 2026-12-07 21:00Z
UNITS = {"Mi": 1, "Gi": 1024}


def mib(q: str) -> float:
    for suffix, factor in UNITS.items():
        if q.endswith(suffix):
            return float(q[: -len(suffix)]) * factor
    raise ValueError(f"unsupported quantity {q!r}")


def resources() -> dict:
    values = yaml.safe_load((repo_root() / "kyverno" / "values.yml").read_text())
    return values.get("reportsController", {}).get("resources", {})


class KyvernoReportsControllerMemory(unittest.TestCase):
    def test_limit_is_well_above_the_capped_peak(self):
        limit = mib(resources().get("limits", {}).get("memory", "128Mi"))
        self.assertGreaterEqual(limit, 4 * CAPPED_PEAK_MIB)
        self.assertGreaterEqual(limit, 2 * MEASURED_PEAK_MIB)

    def test_request_covers_the_measured_steady_state(self):
        request = mib(resources().get("requests", {}).get("memory", "64Mi"))
        self.assertGreaterEqual(request, CAPPED_PEAK_MIB)

    def test_quantities(self):
        self.assertEqual(mib("512Mi"), 512)
        self.assertEqual(mib("1Gi"), 1024)
        with self.assertRaises(ValueError):
            mib("512M")


if __name__ == "__main__":
    unittest.main()
