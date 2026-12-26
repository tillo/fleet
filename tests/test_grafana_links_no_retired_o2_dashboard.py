"""No Grafana dashboard links to an OpenObserve dashboard that was retired.

infra-4b4ei moved seven O2 dashboards to Grafana (DMARC, Estate logs, Ingress & RUM,
Media, Network flows, Sites at a glance, Technitium query log) and then deleted them
from O2 (infra-4b4ei.6). A link left behind would open an O2 "dashboard not found"
page. The NetworkPolicy learn-mode dashboard stays in O2 and may be linked.
"""
import re
import unittest
from pathlib import Path

DASHBOARDS = Path(__file__).resolve().parent.parent / "monitoring-grafana" / "dashboards"
CM = DASHBOARDS.parent / "grafana-dashboards-cm.yml"

RETIRED = {
    "7519390488034541568": "DMARC — aggregate reports",
    "7508645551005499392": "Estate logs — errors by workload",
    "7508646123746099200": "Ingress & RUM",
    "7508974515800506368": "Media — who's watching",
    "7526388870758268928": "Network flows — perimeter and inter-VLAN",
    "7508966702554546176": "Sites at a glance",
    "7461167006352408576": "Technitium — Query Log Analytics",
}
LINK = re.compile(r"logs\.mdapi\.ch/web/dashboards/view\?[^\"'\s]*dashboard=(\d+)")


def retired_links(text):
    return [i for i in LINK.findall(text) if i in RETIRED]


class NoRetiredO2Links(unittest.TestCase):
    def test_pattern_finds_a_retired_link(self):
        url = "https://logs.mdapi.ch/web/dashboards/view?org_identifier=default&dashboard=7461167006352408576&tab=default"
        self.assertEqual(retired_links(url), ["7461167006352408576"])

    def test_pattern_allows_the_kept_netpol_dashboard(self):
        url = "https://logs.mdapi.ch/web/dashboards/view?org_identifier=default&dashboard=7500663458241708032"
        self.assertEqual(retired_links(url), [])

    def test_no_dashboard_json_links_a_retired_o2_dashboard(self):
        bad = {str(p.relative_to(DASHBOARDS)): retired_links(p.read_text())
               for p in DASHBOARDS.rglob("*.json")}
        self.assertEqual({k: v for k, v in bad.items() if v}, {})

    def test_rendered_configmap_links_no_retired_o2_dashboard(self):
        self.assertEqual(retired_links(CM.read_text()), [])


if __name__ == "__main__":
    unittest.main()
