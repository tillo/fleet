"""Three ways a healthy estate made GrafanaDashboardPanelsBroken fire (infra-c2ftq, 2026-12-31).

1. Home Assistant panels that read the latest state of one entity joined states_meta.
   Postgres cannot see the entity's metadata_id at plan time, so it walks the global
   ix_states_last_updated_ts index backwards until it meets that entity: 942k rows and
   100 s for sensor.ups_battery_charge, past the probe's 60 s timeout. A scalar subquery
   for metadata_id lets it use ix_states_metadata_id_last_updated_ts (0.24 ms).
2. "5xx per second by site" filters on > 0, so a window with no 5xx is empty: the healthy
   state must declare noValue.
3. rke2-ingress-nginx has had 0 pods since the eg-edge cutover (2026-12-29); a panel that
   selects its pods is dark forever.
"""
import json
import pathlib
import re
import unittest

DASH = pathlib.Path(__file__).resolve().parent.parent / "monitoring-grafana/dashboards"
SLOW_JOIN = re.compile(r"JOIN states_meta sm ON s\.metadata_id = sm\.metadata_id WHERE sm\.entity_id")


def walk(panels):
    for p in panels or []:
        yield p
        yield from walk(p.get("panels"))


def panels():
    for f in sorted(DASH.glob("*/*.json")):
        for p in walk(json.loads(f.read_text()).get("panels")):
            yield f.relative_to(DASH), p


def queries(p):
    for t in p.get("targets") or []:
        yield t.get("rawSql") or t.get("expr") or ""


class DashboardPanelsAnswerWhenHealthy(unittest.TestCase):
    def test_ha_latest_state_queries_use_the_per_entity_index(self):
        slow = [(str(f), p.get("title")) for f, p in panels() if any(SLOW_JOIN.search(q) for q in queries(p))]
        self.assertEqual(slow, [], "look metadata_id up in a scalar subquery, never a JOIN")

    def test_sites_5xx_panel_declares_its_healthy_empty_state(self):
        p = next(p for f, p in panels() if p.get("title") == "5xx per second by site")
        self.assertTrue(((p.get("fieldConfig") or {}).get("defaults") or {}).get("noValue"))

    def test_no_panel_selects_retired_ingress_nginx_pods(self):
        dead = [(str(f), p.get("title")) for f, p in panels() if any("rke2-ingress-nginx" in q for q in queries(p))]
        self.assertEqual(dead, [])


if __name__ == "__main__":
    unittest.main()
