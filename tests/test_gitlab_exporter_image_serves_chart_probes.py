#!/usr/bin/env python3
"""The gitlab-exporter image we run serves the HTTP probe paths the vendored chart uses.

WHY THIS FILE EXISTS (2026-12-23, infra-mbiu7)
Chart v10.7.0 (Renovate, fleet 3ff8b4b7, 2026-12-20) replaced the exporter's `pgrep`
exec probes with httpGet /-/liveness and /-/readiness. Those routes exist only in
gitlab-exporter >= 17.2.0 (HEALTH_ROUTES in lib/gitlab_exporter/web_exporter.rb, merged
2026-11-04). gitlab/values.yaml still pinned the image to v16.8.0, a workaround from
chart 10.4 when the chart's default tag lacked the "v" prefix. The new pod answered 404
on both probes and crash-looped for 3 days (1269 restarts) while the old ReplicaSet kept
serving, so nothing paged.

WHAT IS ASSERTED
If the chart probes those paths, the effective image tag (the values pin, or the
subchart appVersion when there is no pin) is at least 17.2.0. With no pin the tag tracks
the chart, so a chart bump cannot leave the probes and the binary out of step again.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

import fleetlib

SUBCHART = Path("gitlab/charts/gitlab/charts/gitlab/charts/gitlab-exporter")
VALUES = Path("gitlab/values.yaml")
HEALTH_ROUTES_SINCE = (17, 2, 0)


def version(tag: str) -> tuple[int, ...]:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(tag))
    if not m:
        raise AssertionError(f"exporter tag {tag!r} is not a plain [v]X.Y.Z version")
    return tuple(int(x) for x in m.groups())


def chart_probe_paths(deployment_tpl: str) -> set[str]:
    return set(re.findall(r"path:\s*(/-/(?:liveness|readiness))", deployment_tpl))


def effective_tag(values: dict, app_version: str) -> str:
    pinned = (((values.get("gitlab") or {}).get("gitlab-exporter") or {}).get("image") or {}).get("tag")
    return pinned or app_version


class ExporterServesChartProbes(unittest.TestCase):
    def setUp(self):
        root = fleetlib.repo_root()
        self.deployment = (root / SUBCHART / "templates/deployment.yaml").read_text()
        self.app_version = yaml.safe_load((root / SUBCHART / "Chart.yaml").read_text())["appVersion"]
        self.values = yaml.safe_load((root / VALUES).read_text())

    def test_effective_tag_has_the_health_routes_the_chart_probes(self):
        if not chart_probe_paths(self.deployment):
            self.skipTest("chart does not probe /-/liveness or /-/readiness")
        tag = effective_tag(self.values, self.app_version)
        self.assertGreaterEqual(
            version(tag), HEALTH_ROUTES_SINCE,
            f"chart probes {sorted(chart_probe_paths(self.deployment))} but the exporter "
            f"image is {tag}; those routes exist only from 17.2.0 (drop the pin in {VALUES})")


class Helpers(unittest.TestCase):
    def test_version_accepts_both_spellings(self):
        self.assertEqual(version("v16.8.0"), (16, 8, 0))
        self.assertEqual(version("18.1.0"), (18, 1, 0))

    def test_version_rejects_floating_tags(self):
        with self.assertRaises(AssertionError):
            version("master")

    def test_probe_paths_found_only_for_http_probes(self):
        self.assertEqual(chart_probe_paths("path: /-/liveness\n  path: /-/readiness"),
                         {"/-/liveness", "/-/readiness"})
        self.assertEqual(chart_probe_paths("exec:\n  command: [pgrep]"), set())

    def test_pin_wins_over_app_version(self):
        pinned = {"gitlab": {"gitlab-exporter": {"image": {"tag": "v16.8.0"}}}}
        self.assertEqual(effective_tag(pinned, "18.1.0"), "v16.8.0")
        self.assertEqual(effective_tag({"gitlab": {"gitlab-exporter": {"image": {}}}}, "18.1.0"), "18.1.0")
        self.assertEqual(effective_tag({}, "18.1.0"), "18.1.0")


if __name__ == "__main__":
    unittest.main()
