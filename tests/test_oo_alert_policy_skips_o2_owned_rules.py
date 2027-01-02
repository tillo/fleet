"""oo-alert-policy.py leaves out the alert rules O2 generates by itself.

O2 creates and deletes the RED errors/p95/rate detectors in its 'RED insights'
folder per traced service, with no destinations. They page nobody and are not ours
to version. On 2026-12-28 O2 dropped the litellm triple, and the Windmill probe
f/probe/openobserve_alert_policy_drift reported missing=3 that nobody could act on.
The probe skips that folder; this pins that the snapshot it compares against does
the same, so the next snapshot does not write the triples back.
"""
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "openobserve/scripts/oo-alert-policy.py"
SNAPSHOT = ROOT / "openobserve/o2-alert-policy.json"


def load_tool():
    spec = importlib.util.spec_from_file_location("oo_alert_policy", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SkipsO2OwnedRules(unittest.TestCase):
    def test_load_rules_skips_the_red_insights_folder(self):
        tool = load_tool()
        pages = {
            "/api/v2/default/alerts": {"list": [
                {"alert_id": "A1", "name": "a", "folder_name": "default"},
                {"alert_id": "R1", "name": "RED p95 · default · litellm",
                 "folder_name": "RED insights"}]},
            "/api/v2/default/alerts/A1": {"name": "a", "enabled": True},
        }
        tool.api = lambda method, path, hdr, body=None: dict(pages[path])
        self.assertEqual([r["name"] for r in tool.load_rules({})], ["a"])

    def test_the_committed_snapshot_holds_no_red_insights_detectors(self):
        names = [r["name"] for r in json.loads(SNAPSHOT.read_text())["rules"]]
        self.assertEqual([n for n in names if n.startswith("RED ")], [])


if __name__ == "__main__":
    unittest.main()
