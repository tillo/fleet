"""Plex is exempt from ContainerCpuThrottling only because a viewer-facing alert replaces it.

o2 row infra-vywx1 (2026-12-07): pms-docker's throttle peaks were background library work
with no playback session, so the CPU limit had not hurt anyone. The user chose to exempt it
and alert on what a viewer feels instead: a transcode below real time while playing or
buffering (openobserve/scripts/oo-plex-alerts.py). The exemption must not outlive that alert.
"""

import importlib.util
import unittest

import yaml

from tests.fleetlib import repo_root


class PlexExemptionHasItsViewerAlert(unittest.TestCase):
    def test_exempt_label_and_slow_transcode_alert_go_together(self):
        docs = [d for d in yaml.safe_load_all((repo_root() / "tv" / "pms-docker-deploy.yml").read_text()) if d]
        deploy = next(d for d in docs if d.get("kind") == "Deployment")
        labels = deploy["spec"]["template"]["metadata"]["labels"]
        self.assertEqual(labels.get("monitoring.mdapi.ch/cpu-throttle-exempt"), "true")
        path = repo_root() / "openobserve" / "scripts" / "oo-plex-alerts.py"
        spec = importlib.util.spec_from_file_location("oo_plex_alerts", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sql = next(a for a in mod.ALERTS if a["name"] == "plex_transcode_slow")["query_condition"]["sql"]
        for needle in ("plex_now", "transcode_speed < 1", "'buffering'"):
            self.assertIn(needle, sql)


if __name__ == "__main__":
    unittest.main()
