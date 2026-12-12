"""The Ceph OSDs dashboard names a slow DRIVE by its own commit time (infra-r9mzd.170).

ceph_osd_op_w_latency is measured on each PG primary and includes waiting for every
replica; on 2026-12-09 one DRAM-less SanDisk (osd.10) made healthy OSDs read 100-470 ms
on the old "Slowest OSDs - write" panel. The ranking panel must use BlueStore's own
transaction commit time, in the dashboard file and in the ConfigMap that ships it.
"""
import json
import unittest

import yaml

from tests.fleetlib import repo_root

DASH = repo_root() / "monitoring-grafana" / "dashboards" / "Ceph" / "ceph-osds.json"
CM = repo_root() / "monitoring-grafana" / "grafana-dashboards-cm.yml"


def ranking_panel(dashboard: dict) -> dict:
    return next(p for p in dashboard["panels"] if p.get("id") == 5)


def shipped() -> dict:
    for doc in yaml.safe_load_all(CM.read_text()):
        if doc and "ceph-osds.json" in (doc.get("data") or {}):
            return json.loads(doc["data"]["ceph-osds.json"])
    raise AssertionError("ceph-osds.json not in the dashboards ConfigMap")


class SlowDrivePanel(unittest.TestCase):
    def test_both_copies_rank_by_bluestore_commit_time(self):
        for name, dash in (("file", json.loads(DASH.read_text())), ("configmap", shipped())):
            with self.subTest(copy=name):
                expr = ranking_panel(dash)["targets"][0]["expr"]
                self.assertIn("ceph_bluestore_txc_commit_lat_sum", expr)
                self.assertNotIn("op_w_latency", expr)

    def test_the_copies_are_identical(self):
        self.assertEqual(ranking_panel(json.loads(DASH.read_text())), ranking_panel(shipped()))


if __name__ == "__main__":
    unittest.main()
