"""Grafana Storage shows the health of every FusionIO card (2026-12-07).

f/probe/fio_card_wear pushes one series per card (node, card, model, sn) for reserves,
active media, rated-PBW remaining, erase counts, temperature and the ACTIVE WARNING
flag. Until now no dashboard read them, so the run-to-failure plan for quo fct1 was
watched only by its Pushover page. Each metric the probe publishes must reach a panel,
the warning flag must read as words (never colour alone), and the card-health row must
not reuse the stale `disk="fio-hot"` filter that misses every second card.
"""
import json
import unittest
from pathlib import Path

DASH = Path(__file__).resolve().parent.parent / "monitoring-grafana/dashboards/Storage/storage.json"
METRICS = ("fio_card_reserves_pct", "fio_card_active_media_pct", "fio_card_pbw_remaining_pct",
           "fio_card_erase_mean", "fio_card_erase_max", "fio_card_temp_celsius",
           "fio_card_warning", "fio_card_collect_ok")


def dashboard():
    return json.loads(DASH.read_text())


def flat(panels):
    for p in panels:
        yield p
        yield from flat(p.get("panels", []))


def row_panels(title_part):
    """Panels that sit under the row whose title contains title_part (collapsed or not)."""
    out, inside = [], False
    for p in dashboard()["panels"]:
        if p["type"] == "row":
            inside = title_part in p.get("title", "")
            out.extend(p.get("panels", []) if inside else [])
            continue
        if inside:
            out.append(p)
    return out


def exprs(p):
    return " ".join(t.get("expr", "") for t in p.get("targets", []))


class StorageShowsFioCardHealth(unittest.TestCase):
    def test_a_card_health_row_exists_with_panels(self):
        self.assertTrue(row_panels("FusionIO card health"))

    def test_every_probe_metric_reaches_a_panel(self):
        text = " ".join(exprs(p) for p in row_panels("FusionIO card health"))
        for m in METRICS:
            with self.subTest(metric=m):
                self.assertIn(m, text)

    def test_the_warning_flag_reads_as_words(self):
        maps = json.dumps([p.get("fieldConfig", {}) for p in row_panels("FusionIO card health")])
        self.assertIn("ACTIVE WARNING", maps)
        self.assertIn("FAILED", maps)

    def test_the_row_does_not_filter_on_one_disk_name(self):
        text = " ".join(exprs(p) for p in row_panels("FusionIO card health"))
        self.assertNotIn("fio-hot", text)

    def test_panel_ids_are_unique(self):
        ids = [p["id"] for p in flat(dashboard()["panels"])]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
