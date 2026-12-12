"""Grafana Security / Supply chain shows Dependency-Track beside DefectDojo, counted
the same way (infra-7rog.43/.44).

f/security/dd_dt_bridge mirrors DefectDojo's decisions into DT and publishes how far
the two tools' OPEN findings agree (dd_dt_bridge_findings{set,kind}). The dashboard is
where that is read, so each set the bridge publishes must have a panel, and the
"decided in DefectDojo, open in DT" set must be visible (it should stay at 0).
"""
import json
import unittest
from pathlib import Path

DASH = Path(__file__).resolve().parent.parent / "monitoring-grafana/dashboards/Security/supply-chain.json"
SETS = ("both", "only_dd", "only_dt", "state_mismatch")


def panels():
    d = json.loads(DASH.read_text())
    out = []
    for p in d["panels"]:
        out.append(p)
        out.extend(p.get("panels", []))
    return out


def exprs(p):
    return " ".join(t.get("expr", "") for t in p.get("targets", []))


class SupplyChainShowsDependencyTrack(unittest.TestCase):
    def test_a_dependency_track_row_exists(self):
        self.assertTrue(any(p["type"] == "row" and "Dependency-Track" in p.get("title", "")
                            for p in panels()))

    def test_every_agreement_set_has_a_panel(self):
        text = " ".join(exprs(p) for p in panels())
        for s in SETS:
            with self.subTest(set=s):
                self.assertIn(f'dd_dt_bridge_findings{{set="{s}"', text)

    def test_known_exploited_open_in_dt_is_shown(self):
        self.assertTrue(any("dd_dt_bridge_kev_open" in exprs(p) for p in panels()))

    def test_the_inventory_freshness_is_shown(self):
        text = " ".join(exprs(p) for p in panels())
        self.assertIn("dependency_track_sync_last_run_timestamp_seconds", text)
        self.assertIn("dd_dt_bridge_last_run_timestamp_seconds", text)

    def test_no_text_calls_defectdojo_metrics_hourly(self):
        # it runs every 2 h since 2026-12-02 (windmill !402)
        for p in panels():
            content = (p.get("options") or {}).get("content", "")
            if "defectdojo_metrics" in content:
                self.assertNotIn("hourly", content)


if __name__ == "__main__":
    unittest.main()
