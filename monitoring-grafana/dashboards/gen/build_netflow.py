"""Network flows — who talks to whom, perimeter and inter-VLAN.  uid netflow, folder Network.

Rebuilt from the OpenObserve dashboard "Network flows — perimeter and inter-VLAN" (infra-4b4ei.4). Data:
openobserve/vm-exporter counts the bpi-r4 NetFlow/IPFIX stream (O2 stream netflow) into o2_netflow_*
gauges. Each gauge holds the count for its query's WINDOW: 5 min for the class split, 1 h for the
top-N tables. Counts are already multiplied by the sampling rate (NTP is sampled 1:100).
⚠ Byte counts of hardware-offloaded flows are inflated (memory netflow_pipeline_bpir4_cribl_openobserve):
read bytes as relative, not absolute. NTP and DNS are excluded from the tables (the NTP pool server alone
is most of the flows); the class split shows their volume.
Measured 2026-12-08 (5-min window): other 3.2 GB / ~25 k flows, dns 167 MB, ntp 25 MB / 180 k flows.
"""
import json
import sys

from gb import (BLUE, GREEN, RED, Layout, dashboard, stat, steps, table, target, timeseries)

W = 300  # seconds in the 5-min window of the class gauges

L = Layout()
L.row("Status")
L.add(stat("Traffic, NTP and DNS excluded", [target(f'sum(o2_netflow_class_bytes{{class="other"}}) * 8 / {W}',
                                                     instant=True)],
           desc="Average bit rate of all non-NTP, non-DNS flows over the last 5 min (both directions, all VLANs).",
           unit="bps", decimals=1, th=steps((None, BLUE))), 6, 4)
L.add(stat("Flows / s, NTP and DNS excluded", [target(f'sum(o2_netflow_class_flows{{class="other"}}) / {W}',
                                                      instant=True)],
           desc="New flows per second over the last 5 min.", decimals=0, th=steps((None, BLUE))), 6, 4)
L.add(stat("NTP + DNS share of flows", [target('sum(o2_netflow_class_flows{class=~"ntp|dns"}) / sum(o2_netflow_class_flows)',
                                               instant=True)],
           desc="Share of flows that are NTP (the pool server) or DNS. Usually most of them; that is why the "
                "tables below exclude both.", unit="percentunit", decimals=0, th=steps((None, BLUE))), 6, 4)
L.add(stat("Exporter", [target('min(o2_exporter_query_success{query=~"netflow_.*"})', instant=True)],
           desc="1 = every NetFlow query of openobserve/vm-exporter succeeded on its last run. 0 or no data = the "
                "panels here are stale.", decimals=0, th=steps((None, RED), (1, GREEN)), nov="no data"), 6, 4)

L.row("Over time")
L.add(timeseries("Bit rate by class", [target(f"sum by (class) (o2_netflow_class_bytes) * 8 / {W}", "{{class}}")],
                 desc="Average bit rate per 5-min window: NTP (sampled 1:100, scaled back), DNS, everything else.",
                 unit="bps", stack=True, decimals=1, calcs=("mean", "max")), 12, 8)
L.add(timeseries("Flows per second by class", [target(f"sum by (class) (o2_netflow_class_flows) / {W}", "{{class}}")],
                 desc="New flows per second per 5-min window.", stack=True, decimals=0, calcs=("mean", "max")), 12, 8)

BYTES_DESC = [{"displayName": "bytes", "desc": True}]


def top(title, metric_bytes, metric_flows, desc, w, h, rename):
    return L.add(table(title, [target(f"sort_desc({metric_bytes})", ref="A", instant=True, fmt="table"),
                               target(metric_flows, ref="B", instant=True, fmt="table")], desc=desc,
                       organize={"excludeByName": {"Time": True, "__name__": True, "Time 1": True, "Time 2": True,
                                                   "__name__ 1": True, "__name__ 2": True},
                                 "renameByName": {"Value #A": "bytes", "Value #B": "flows", **rename}},
                       sort=BYTES_DESC,
                       overrides=[{"matcher": {"id": "byName", "options": "bytes"},
                                   "properties": [{"id": "unit", "value": "decbytes"}]},
                                  {"matcher": {"id": "byName", "options": "flows"},
                                   "properties": [{"id": "decimals", "value": 0}]}]), w, h)


L.row("Last hour — NTP and DNS excluded")
top("Between networks (/24 → /24)", "o2_netflow_vlan_pair_bytes", "o2_netflow_vlan_pair_flows",
    "Traffic between /24 networks, by bytes. Internal VLAN pairs show the inter-VLAN policy at work; a "
    "public /24 is perimeter traffic.", 24, 10, {"src_net": "from", "dst_net": "to"})
top("Top internal talkers", "o2_netflow_top_talker_bytes", "o2_netflow_top_talker_flows",
    "Sources sending the most bytes.", 8, 10, {"source": "source"})
top("Top destinations", "o2_netflow_top_destination_bytes", "o2_netflow_top_destination_flows",
    "Destinations receiving the most bytes (internal or Internet).", 8, 10, {"destination": "destination"})
L.add(table("Top destination ports", [target("sort_desc(o2_netflow_top_port_flows)", ref="A", instant=True, fmt="table"),
                                      target("o2_netflow_top_port_bytes", ref="B", instant=True, fmt="table")],
            desc="protocol/port by number of flows (6 = TCP, 17 = UDP).",
            organize={"excludeByName": {"Time": True, "__name__": True, "Time 1": True, "Time 2": True,
                                        "__name__ 1": True, "__name__ 2": True},
                      "renameByName": {"Value #A": "flows", "Value #B": "bytes"}},
            sort=[{"displayName": "flows", "desc": True}],
            overrides=[{"matcher": {"id": "byName", "options": "bytes"},
                        "properties": [{"id": "unit", "value": "decbytes"}]}]), 8, 10)

d = dashboard("netflow", "Network flows — who talks to whom", L.panels,
              "bpi-r4 NetFlow/IPFIX, counted every 5 min by openobserve/vm-exporter (o2_netflow_* gauges). Replaces "
              "the OpenObserve dashboard 'Network flows — perimeter and inter-VLAN'. Bytes of hardware-offloaded "
              "flows are inflated: compare, don't add up.", ["mdapi", "network", "netflow"], time="now-24h",
              refresh="5m", links=[{"title": "bpi-r4", "type": "link", "url": "/d/bpi-r4-overview"}])
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
