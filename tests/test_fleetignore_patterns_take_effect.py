"""Every .fleetignore pattern must be one Fleet actually honours (infra-m08j4, 2026-12-03).

monitoring-grafana/.fleetignore said `dashboards/` since 2026-08. Fleet (CLI v0.16.1, as used
by the controller) does NOT match a trailing-slash pattern, nor `dir/**`: `fleet apply -o`
on that bundle shipped all 66 dashboard source files with `dashboards/` and with
`dashboards/**`, and none with `dashboards` or `dashboards/*` (bundle 487 KB -> 201 KB).
The sources rode along in the Helm release Secret next to the generated ConfigMap, so every
dashboard was stored twice and the release reached 97% of the 1 MiB Secret limit.
A pattern that silently does nothing is the failure mode; this test forbids both forms.
"""
from __future__ import annotations

import unittest

import fleetlib


def bad_patterns(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        p = line.strip()
        if not p or p.startswith("#"):
            continue
        if p.endswith("/") or "**" in p:
            out.append(p)
    return out


class FleetignorePatterns(unittest.TestCase):
    def test_no_pattern_fleet_silently_ignores(self):
        offenders = {}
        for f in fleetlib.tracked_files():
            if f == ".fleetignore" or f.endswith("/.fleetignore"):
                bad = bad_patterns((fleetlib.repo_root() / f).read_text())
                if bad:
                    offenders[f] = bad
        self.assertEqual(offenders, {}, "Fleet does not honour `dir/` or `**`: write `dir` or `dir/*`")

    def test_the_detector_itself(self):
        self.assertEqual(bad_patterns("dashboards/\n# c\n\ndashboards\nx/**\ndashboards/*\n"),
                         ["dashboards/", "x/**"])


if __name__ == "__main__":
    unittest.main()
