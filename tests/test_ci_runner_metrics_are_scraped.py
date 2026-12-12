"""The CI runners' own metrics reach VictoriaMetrics (infra-22b4a.11).

The cloud runners (Hetzner, Exoscale) and the home spot fallback expose job and autoscaler
metrics on :9252, but nothing scraped them. On 2026-12-09 the Hetzner autoscaler counted
11 instances against a cap of 8 and kept re-creating servers while paused; the
fleeting_provisioner_* series would have shown it at once. The cost and capacity decisions
(which provider, how many servers) are made on these series.
"""
from __future__ import annotations

import unittest

from tests.fleetlib import load_docs, repo_root

RUNNERS = {"gitlab-runner-hetzner", "gitlab-runner-exoscale", "gitlab-runner-spot-fallback"}


def _scrape() -> dict:
    return [d for d in load_docs("ci-runner-scrape/vmpodscrape.yml") if d["kind"] == "VMPodScrape"][0]


class TheRunnerMetricsAreScraped(unittest.TestCase):
    def test_the_scrape_lives_in_the_runner_namespace(self):
        self.assertEqual(_scrape()["metadata"]["namespace"], "gitlab-runner-builder")

    def test_it_selects_every_spot_runner_by_release(self):
        expr = _scrape()["spec"]["selector"]["matchExpressions"]
        self.assertEqual(expr, [{"key": "release", "operator": "In", "values": sorted(RUNNERS)}])

    def test_every_selected_release_is_a_real_bundle_with_metrics_on(self):
        import yaml
        for release in RUNNERS:
            bundle = release.removeprefix("gitlab-runner-")
            with self.subTest(release=release):
                fleet = yaml.safe_load((repo_root() / "gitlab-runner-builder" / bundle / "fleet.yaml").read_text())
                self.assertEqual(fleet["helm"]["releaseName"], release)
                values = yaml.safe_load((repo_root() / "gitlab-runner-builder" / bundle / "values.yml").read_text())
                self.assertTrue(values["metrics"]["enabled"])

    def test_it_scrapes_the_named_metrics_port(self):
        self.assertEqual(_scrape()["spec"]["podMetricsEndpoints"], [{"port": "metrics"}])

    def test_the_bundle_is_registered(self):
        paths = (repo_root() / "fleet-paths.txt").read_text().split()
        self.assertIn("ci-runner-scrape", paths)


if __name__ == "__main__":
    unittest.main()
