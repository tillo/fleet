"""The Akeyless gateway refusal table must say "nothing refused" rather than "No data".

infra-c2ftq (2026-12-22): a healthy gateway refuses nothing for days, so the
"Refused requests, last 24 h" table is empty most of the time. Without a
declared empty state (fieldConfig.defaults.noValue) the Windmill probe
f/probe/grafana_dashboard_health counts it as a broken panel, and
GrafanaDashboardPanelsBroken fires on the healthy state.
"""
import json
import pathlib
import unittest

BOARD = pathlib.Path(__file__).resolve().parent.parent / "monitoring-grafana/dashboards/Security/akeyless-gateway.json"
REFUSAL_ONLY_TABLE = "Refused requests, last 24 h"


def no_value(panel):
    return ((panel.get("fieldConfig") or {}).get("defaults") or {}).get("noValue")


class RefusalTableDeclaresEmptyState(unittest.TestCase):
    def test_refused_requests_table_declares_no_value(self):
        panels = {p.get("title"): p for p in json.loads(BOARD.read_text())["panels"]}
        self.assertIn(REFUSAL_ONLY_TABLE, panels)
        self.assertTrue(no_value(panels[REFUSAL_ONLY_TABLE]), "empty is the healthy state; declare noValue")


if __name__ == "__main__":
    unittest.main()
