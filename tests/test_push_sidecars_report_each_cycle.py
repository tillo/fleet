"""The rclone push sidecars say, every cycle, whether the push worked.

infra-ydify.4 (2026-12-07): the Home Assistant, Frigate and Paperless sidecars ran
`rclone ... || true` in a loop, so a broken credential or an unreachable bucket left the
container Running and silent forever. Each cycle now ends with exactly one line,
`SIDECAR_PUSH ok ...` or `SIDECAR_PUSH FAILED rc=<n> ...`, which the O2 alerts in
openobserve/scripts/oo-sidecar-push-alerts.py read: a FAILED line pages, and no `ok` line
for 3 h pages. That window is why every loop runs at most hourly: O2 keeps ~6 h of pod logs.
"""

import re
import unittest

import yaml

from tests.fleetlib import repo_root

SIDECARS = {  # (manifest, container) -> longest allowed sleep, seconds
    ("home-assistant/home-assistant-deploy.yml", "rclone-backups-s3"): 3600,
    ("frigate/frigate-deploy.yml", "rclone-recordings-s3"): 3600,
    ("paperless/paperless-deploy.yml", "library-pusher"): 3600,
}


def script_of(rel, name):
    for doc in yaml.safe_load_all((repo_root() / rel).read_text()):
        pod = (((doc or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        for c in pod.get("containers", []):
            if c["name"] == name:
                return "\n".join((c.get("command") or [])[2:] + (c.get("args") or []))
    raise AssertionError(f"{rel}: no container {name}")


class PushSidecarsReportEachCycle(unittest.TestCase):
    def test_each_cycle_reports_ok_or_failed(self):
        for (rel, name), max_sleep in SIDECARS.items():
            with self.subTest(container=name):
                s = script_of(rel, name)
                self.assertIn("SIDECAR_PUSH ok", s)
                self.assertIn("SIDECAR_PUSH FAILED rc=", s)
                self.assertNotRegex(s, r"rclone[^\n]*(\\\n[^\n]*)*\|\|\s*true",
                                    "rclone's exit status is swallowed")
                sleeps = [int(x) for x in re.findall(r"sleep\s+(\d+)", s)]
                self.assertTrue(sleeps and max(sleeps) <= max_sleep, sleeps)


if __name__ == "__main__":
    unittest.main()


class AlertsWatchTheSameSidecars(unittest.TestCase):
    def test_alert_script_names_every_sidecar_and_fits_o2_retention(self):
        import importlib.util
        path = repo_root() / "openobserve" / "scripts" / "oo-sidecar-push-alerts.py"
        spec = importlib.util.spec_from_file_location("oo_sidecar_push_alerts", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(set(mod.SIDECARS), {name for _rel, name in SIDECARS})
        silent = next(a for a in mod.ALERTS if a["name"] == "sidecar_push_silent")
        self.assertLessEqual(silent["trigger_condition"]["period"], 300)  # O2 keeps ~6 h
        self.assertGreaterEqual(silent["trigger_condition"]["period"],
                                2 * max(SIDECARS.values()) // 60)
