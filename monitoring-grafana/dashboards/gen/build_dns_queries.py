"""DNS — what is being asked, and how it is answered.  uid dns-queries, folder Network.

Rebuilt from the OpenObserve dashboard "Technitium — Query Log Analytics" (infra-4b4ei.4), which nobody
opened because it lived in OpenObserve. The numbers come from openobserve/vm-exporter: every 5 min it
counts the Technitium query log (stream technitium_queries) into o2_dns_* gauges. A gauge holds the count
for its query's WINDOW (5 min for the rates, 1 h for the top-N tables), so a rate is value / 300.
Client addresses are already hashed by the Technitium log shipper; the table shows the hash.
Measured 2026-12-08 (5-min window): ~970 queries, NoError 90 %, SERVFAIL 66 (7 %), NXDOMAIN 25,
RTT p50 12 ms / p95 125 ms / p99 384 ms   -> SERVFAIL share amber 5 % red 15 %, p95 amber 250 red 1000 ms.
Server health, zones and backups stay on Network/technitium (the Technitium exporter).
"""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, dashboard, override, stat, steps, table, target, timeseries)

W = 300  # seconds in the 5-min window of the rate gauges

L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Queries / s", [target(f"sum(o2_dns_rcode_queries) / {W}", instant=True)],
           desc="All queries answered by Technitium over the last 5 min, per second (both servers' log).",
           unit="reqps", decimals=1, th=steps((None, BLUE))), 4, 4)
L.add(stat("SERVFAIL share", [target('sum(o2_dns_rcode_queries{rcode="ServerFailure"}) / sum(o2_dns_rcode_queries)',
                                     instant=True)],
           desc="Share of answers that were SERVFAIL: an upstream or a signed zone failed to resolve. A few % is "
                "normal (broken third-party zones); a jump means the forwarder chain is in trouble.",
           unit="percentunit", decimals=1, th=steps((None, GREEN), (0.05, AMBER), (0.15, RED))), 4, 4)
L.add(stat("NXDOMAIN share", [target('sum(o2_dns_rcode_queries{rcode="NxDomain"}) / sum(o2_dns_rcode_queries)',
                                     instant=True)],
           desc="Share of answers that were 'no such name'. Search-domain suffixes and blocklist probes cause most.",
           unit="percentunit", decimals=1, th=steps((None, GREEN), (0.2, AMBER), (0.5, RED))), 4, 4)
L.add(stat("Answer time p95", [target("o2_dns_rtt_p95_ms", instant=True)],
           desc="95th percentile of Technitium's response time over the last 5 min (cache hits are ~0 ms, so this "
                "is driven by recursive lookups).",
           unit="suffix: ms", decimals=0, th=steps((None, GREEN), (250, AMBER), (1000, RED))), 4, 4)
L.add(stat("Answered from cache", [target('sum(o2_dns_response_type_queries{responsetype="Cached"}) '
                                          '/ sum(o2_dns_response_type_queries)', instant=True)],
           desc="Share of queries answered from Technitium's cache without asking upstream.",
           unit="percentunit", decimals=0, th=steps((None, BLUE))), 4, 4)
L.add(stat("Exporter", [target('min(o2_exporter_query_success{query=~"dns_.*"})', instant=True)],
           desc="1 = every DNS query of openobserve/vm-exporter succeeded on its last run. 0 or no data = the "
                "panels here are stale (alert OpenObserveVmExporterQueryFailing).",
           decimals=0, th=steps((None, RED), (1, GREEN)), nov="no data"), 4, 4)

L.row("Over time")
L.add(timeseries("Queries per second by answer code", [
    target(f"sum by (rcode) (o2_dns_rcode_queries) / {W}", "{{rcode}}")],
    desc="Per-second rate of each response code, averaged over 5-min windows.",
    unit="reqps", stack=True, decimals=2, calcs=("mean", "max")), 12, 8)
L.add(timeseries("Answer time percentiles", [
    target("o2_dns_rtt_p50_ms", "p50"), target("o2_dns_rtt_p95_ms", "p95", "B"), target("o2_dns_rtt_p99_ms", "p99", "C")],
    desc="Technitium response time percentiles per 5-min window.",
    unit="suffix: ms", decimals=0, fill=0, calcs=("mean", "max")), 12, 8)
L.add(timeseries("Queries per second by protocol", [
    target(f"sum by (protocol) (o2_dns_rcode_queries) / {W}", "{{protocol}}")],
    desc="Udp / Tcp / Tls (DoT) / Https (DoH) / Quic, per second.",
    unit="reqps", stack=True, decimals=2, calcs=("mean", "max")), 12, 7)
L.add(timeseries("How queries were answered", [
    target(f"sum by (responsetype) (o2_dns_response_type_queries) / {W}", "{{responsetype}}")],
    desc="Authoritative (own zones), Recursive (asked upstream), Cached, Blocked, Dropped — per second.",
    unit="reqps", stack=True, decimals=2, calcs=("mean", "max")), 12, 7)

L.row("Top names and clients — last hour")
TOP_SORT = [{"displayName": "queries", "desc": True}]
for title, metric, desc in (
        ("Most-asked names", "o2_dns_top_qname_queries", "The 15 names asked most often in the last hour."),
        ("NXDOMAIN names", "o2_dns_top_nxdomain_queries",
         "Names answered 'does not exist' most often: misconfigured clients, search-suffix noise, DGA malware."),
        ("SERVFAIL names", "o2_dns_top_servfail_queries",
         "Names that failed to resolve most often: broken upstream zones or DNSSEC failures.")):
    L.add(table(title, [target(f"sort_desc({metric})", ref="A", instant=True, fmt="table")], desc=desc,
                organize={"excludeByName": {"Time": True, "__name__": True}, "renameByName": {"Value": "queries"}},
                sort=TOP_SORT), 8, 10)
L.add(table("Busiest clients", [target("sort_desc(o2_dns_top_client_queries)", instant=True, fmt="table")],
            desc="The 15 clients sending the most queries in the last hour. Addresses are hashed by the log shipper "
                 "(privacy); a hash is stable, so the same client keeps the same row.",
            organize={"excludeByName": {"Time": True, "__name__": True}, "renameByName": {"Value": "queries"}},
            sort=TOP_SORT), 24, 8)

d = dashboard("dns-queries", "DNS — what is being asked, and how it is answered", L.panels,
              "Technitium's query log, counted every 5 min by openobserve/vm-exporter (o2_dns_* gauges). Replaces "
              "the OpenObserve dashboard 'Technitium — Query Log Analytics'. Server health, zones and backups: "
              "Network/technitium.", ["mdapi", "dns", "network"], time="now-24h", refresh="5m",
              links=[{"title": "Technitium overview", "type": "link", "url": "/d/technitium-overview"}])
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
