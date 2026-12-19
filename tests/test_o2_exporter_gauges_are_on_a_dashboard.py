"""Every o2_* gauge that openobserve/vm-exporter imports is read by a Grafana dashboard, and
every o2_* series a dashboard reads is one the exporter imports (infra-4b4ei).

The exporter exists only to feed the dashboards that replaced the OpenObserve ones. A query
renamed in queries.yaml silently blanks the panel that read the old name, and a query no panel
reads is load on OpenObserve for nothing. A family added to the exporter before its dashboard
exists goes in PENDING until the dashboard lands.
"""
import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "openobserve/vm-exporter/script.yml"
DASHES = ROOT / "monitoring-grafana/dashboards"
PENDING: set = set()   # every family is on a dashboard since infra-4b4ei.5


def exported():
    cm = next(d for d in yaml.safe_load_all(SCRIPT.read_text()) if d)
    qs = yaml.safe_load(cm["data"]["queries.yaml"])["queries"]
    return {f"o2_{q['name']}_{v}": q["name"].split("_")[0] for q in qs for v in q["values"]}


def read_by_dashboards():
    names = set()
    for f in DASHES.glob("*/*.json"):
        names |= set(re.findall(r"\bo2_(?!exporter_|incident_sync_)[a-z0-9_]*[a-z0-9]\b", f.read_text()))
    return names


class O2GaugesAreOnADashboard(unittest.TestCase):
    def test_every_exported_gauge_has_a_panel(self):
        read = read_by_dashboards()
        missing = sorted(m for m, fam in exported().items() if fam not in PENDING and m not in read)
        self.assertEqual(missing, [])

    def test_every_panel_reads_an_exported_gauge(self):
        unknown = sorted(read_by_dashboards() - set(exported()))
        self.assertEqual(unknown, [])

    def test_pending_families_are_still_exported(self):
        fams = set(exported().values())
        self.assertLessEqual(PENDING, fams)
