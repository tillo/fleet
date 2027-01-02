"""Panels that are empty in the healthy state must say so, or the probe calls them broken.

infra-c2ftq (2026-12-22): f/probe/grafana_dashboard_health counts a panel whose every
query returns nothing, and which declares no fieldConfig.defaults.noValue, as broken;
GrafanaDashboardPanelsBroken then fires after a day of it. These three are empty
exactly when nothing is wrong:
  - no Longhorn replica is rebuilding,
  - VictoriaMetrics served no failing request in the window (the query keeps `> 0`),
  - no real browser loaded a RUM-instrumented site in the last hour (quiet nights),
  - the DNS exporter omits the ServerFailure row when there were no SERVFAILs; that
    stat must read 0 %, so its numerator falls back to vector(0) instead.
"""
import json
import pathlib
import unittest

DASHBOARDS = pathlib.Path(__file__).resolve().parent.parent / "monitoring-grafana/dashboards"

DECLARE_NO_VALUE = [
    ("Storage/storage.json", "Replica rebuild progress (%)"),
    ("Platform/victoriametrics.json", "Requests error rate ($instance)"),
    ("Platform/sites.json", "Sites seen by real browsers"),
]
ZERO_FALLBACK = [("Network/dns-queries.json", "SERVFAIL share")]


def panel(board, title):
    def walk(panels):
        for p in panels:
            yield p
            yield from walk(p.get("panels", []))

    found = [p for p in walk(json.loads((DASHBOARDS / board).read_text())["panels"]) if p.get("title") == title]
    assert len(found) == 1, f"{board}: expected one panel titled {title!r}, found {len(found)}"
    return found[0]


class EmptyWhenHealthy(unittest.TestCase):
    def test_declares_no_value(self):
        for board, title in DECLARE_NO_VALUE:
            with self.subTest(board=board, title=title):
                defaults = (panel(board, title).get("fieldConfig") or {}).get("defaults") or {}
                self.assertTrue(defaults.get("noValue"))

    def test_ratio_reads_zero_when_the_numerator_series_is_absent(self):
        for board, title in ZERO_FALLBACK:
            with self.subTest(board=board, title=title):
                exprs = [t.get("expr", "") for t in panel(board, title)["targets"]]
                self.assertTrue(all("or vector(0)" in e for e in exprs), exprs)


if __name__ == "__main__":
    unittest.main()
