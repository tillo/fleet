"""Kubernetes / etcd — is the control plane's store healthy?  uid k8s-etcd, folder Kubernetes.

etcd was visible only on the Rancher boards, retired 2026-12-03; the dashboard-health probe then
listed job monitoring/etcd-metrics-proxy as read by no dashboard. Measured 2026-12-03 (3 members):
  WAL fsync p99       1.4-1.8 ms now, 7-d worst 14.5 ms  -> amber 25 ms, red 100 ms (etcd: >10 ms is slow disk)
  backend commit p99  ~3.8 ms                            -> amber 50 ms, red 250 ms
  peer round trip p99 ~13 ms                             -> amber 50 ms, red 150 ms
  DB size             704 MB of the 2 GiB quota (33 %)   -> amber 70 %, red 85 % (at 100 % etcd goes read-only)
  leader changes      re-measured 2026-12-23 (infra-m08j4.8): 34 elections in 30 d, 0-9 per day, 22 of
                      them node reboots/etcd restarts, 12 a member stalled by a node load spike
                      -> amber 3, red 10 per 24 h
  failed proposals    0-3109 per day (median ~40), bursts on election days -> amber 200, red 500 per 24 h
Counters on this job pass through the etcd-metrics-proxy DaemonSet: its pods are replaced every few
days and VictoriaMetrics' increase() counts a new series' first sample in full, so a proxy rollout
read as 2-6 elections. DEDUP drops the pod label first; elections are the max across members per
5 min (each member sees every election; summing them tripled the count).
"""
import json
import sys

from gb import (hourly, AMBER, GREEN, RED, Layout, bargauge, dashboard, stat, steps, target, timeseries, vmap)

J = 'job="monitoring/etcd-metrics-proxy"'
FSYNC = f'histogram_quantile(0.99, sum by (instance, le) (rate(etcd_disk_wal_fsync_duration_seconds_bucket{{{J}}}[$__rate_interval]))) * 1000'
COMMIT = f'histogram_quantile(0.99, sum by (instance, le) (rate(etcd_disk_backend_commit_duration_seconds_bucket{{{J}}}[$__rate_interval]))) * 1000'


def dedup(metric):
    """The counter per member, with the proxy pod label gone, so increase() never sees a fresh series."""
    return f"(max by (instance) ({metric}{{{J}}}))"


def elections(window):
    """Elections in `window`, each counted once: max across members per 5 min, summed over the window."""
    return f"sum_over_time((max(increase({dedup('etcd_server_leader_changes_seen_total')}[5m:1m])))[{window}:5m])"


FAILED_24H = f"sum(increase({dedup('etcd_server_proposals_failed_total')}[24h:1m]))"
RTT = f'histogram_quantile(0.99, sum by (instance, le) (rate(etcd_network_peer_round_trip_time_seconds_bucket{{{J}}}[$__rate_interval]))) * 1000'

L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Members with a leader", [target(f"sum(etcd_server_has_leader{{{J}}})", instant=True)],
           desc="Members that currently see a leader. All 3 = quorum healthy; 2 = one member lost, still writable; "
                "fewer = the API server cannot write.", decimals=0, th=steps((None, RED), (2, AMBER), (3, GREEN))), 4, 4)
L.add(stat("Leader changes, 24 h", [target(elections("24h"), instant=True)],
           desc="Elections in the last 24 h. A node restart causes one or two; a steady stream means a slow disk or "
                "network is making members time out.", decimals=0, th=steps((None, GREEN), (3, AMBER), (10, RED))), 4, 4)
L.add(stat("Slowest disk sync (p99)", [target(f"max({FSYNC})", instant=True)],
           desc="WAL fsync p99 on the slowest member. etcd waits for this on every write; above ~10 ms the disk is "
                "the bottleneck, above 100 ms leaders time out.", unit="suffix: ms", decimals=1,
           th=steps((None, GREEN), (25, AMBER), (100, RED))), 4, 4)
L.add(stat("Database vs quota", [target(f"max(etcd_mvcc_db_total_size_in_bytes{{{J}}} / etcd_server_quota_backend_bytes{{{J}}})",
                                        instant=True)],
           desc="Largest member DB as a share of its quota (2 GiB). At 100 % etcd raises NOSPACE and goes read-only.",
           unit="percentunit", decimals=0, th=steps((None, GREEN), (0.7, AMBER), (0.85, RED))), 4, 4)
L.add(stat("Reclaimable by defrag", [target(
    f"max(1 - etcd_mvcc_db_total_size_in_use_in_bytes{{{J}}} / etcd_mvcc_db_total_size_in_bytes{{{J}}})", instant=True)],
    desc="Share of the DB file that is free pages after compaction. Only a defrag returns it to the quota.",
    unit="percentunit", decimals=0, th=steps((None, GREEN), (0.5, AMBER))), 4, 4)
L.add(stat("Failed proposals, 24 h", [target(FAILED_24H, instant=True)],
           desc="Writes the cluster could not commit, nearly all in-flight during an election. 30-d range 0-3109 per "
                "day (median ~40, bursts on election days); amber 200, red 500.",
           decimals=0, mappings=vmap({0: ("none", GREEN)}), th=steps((None, GREEN), (200, AMBER), (500, RED))), 4, 4)

L.row("Latency — what every Kubernetes write waits for")
for title, expr, desc, th in (
        ("Disk: WAL fsync p99", FSYNC, "Per member. Dashed: 25 ms / 100 ms.", steps((None, GREEN), (25, AMBER), (100, RED))),
        ("Disk: backend commit p99", COMMIT, "Per member. Dashed: 50 ms / 250 ms.", steps((None, GREEN), (50, AMBER), (250, RED))),
        ("Network: peer round trip p99", RTT, "Between members. Dashed: 50 ms / 150 ms.", steps((None, GREEN), (50, AMBER), (150, RED)))):
    L.add(timeseries(title, [target(expr, "{{instance}}")], desc=desc, unit="suffix: ms", decimals=1, th=th,
                     th_style="dashed", calcs=("mean", "max"), fill=0), 8, 8)

L.row("Size and load")
L.add(bargauge("Database size per member", [target(f"max by (instance) (etcd_mvcc_db_total_size_in_bytes{{{J}}})", "{{instance}}",
                                                   instant=True)],
               desc="On-disk DB per member against the 2 GiB quota.", unit="bytes", mx=2147483648,
               th=steps((None, GREEN), (1503238554, AMBER), (1825361100, RED))), 8, 7)
L.add(timeseries("Database size and live data", [
    target(f"max(etcd_mvcc_db_total_size_in_bytes{{{J}}})", "on disk"),
    target(f"max(etcd_mvcc_db_total_size_in_use_in_bytes{{{J}}})", "in use", "B")],
    desc="The gap between the two lines is what a defrag would reclaim.", unit="bytes", calcs=("lastNotNull", "max"),
    fill=0), 8, 7)
L.add(timeseries("Writes and leader changes", [
    target(f"sum(rate(etcd_server_proposals_committed_total{{{J}}}[$__rate_interval])) / count(etcd_server_has_leader{{{J}}})",
           "proposals committed /s"),
    target(elections("1h"), "leader changes /h", "B")],
    desc="Write throughput, and elections per hour (bars).", decimals=1, calcs=("mean", "max"), fill=0,
    overrides=[{"matcher": {"id": "byFrameRefID", "options": "B"},
                "properties": [{"id": "custom.drawStyle", "value": "bars"}, {"id": "custom.axisPlacement", "value": "right"},
                               {"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]}]), 8, 7)

for p in L.panels:
    hourly(p)

d = dashboard("k8s-etcd", "Kubernetes / etcd", L.panels,
              "The three etcd members behind the Kubernetes API: quorum, elections, disk and network latency that "
              "every write waits for, and database size against its quota.",
              ["mdapi", "kubernetes", "etcd"], time="now-24h", refresh="1m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
