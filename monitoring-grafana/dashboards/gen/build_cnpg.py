"""Postgres (CNPG) — one row per database cluster. uid cnpg-overview, folder Platform.

Every CNPG cluster on the estate (17 on 2026-12-03) is scraped by VictoriaMetrics, yet
no dashboard read any of it. The cluster key is the scrape `job` label
(<namespace>/<cluster>): it is the only label present on every cnpg_* family
(`cluster` exists on cnpg_collector_* only).

Thresholds measured 2026-12-03 over 7 d across all clusters:
  replication lag   p99 of hourly max ~0 s, worst 21 s (incident peak 6845 s)  -> 30 s / 300 s
  connections used  4..64 % of max_connections                               -> 80 % / 90 %
  xid age           <= 20 M; autovacuum_freeze_max_age 200 M; wrap 2.1 B     -> 200 M / 1 B
  WAL ready         always 0 (archive backlog)                               -> 5 / 50
  longest tx        <= 2 s                                                    -> 5 min / 1 h
  base backup age   daily                                                     -> 24 h / 26 h (CnpgBackupStale)
"""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, dashboard, stat, steps, table, target, timeseries)

BACKUP_TS = ('{__name__=~"cnpg_collector_last_available_backup_timestamp|'
             'barman_cloud_cloudnative_pg_io_last_available_backup_timestamp"}')
PRIMARY = 'cnpg_pg_replication_in_recovery == 0'
## PVCs are named <cluster>-<n>: rebuild job=<namespace>/<cluster> from them.
PVC_FILL = ('max by (job) (label_join(label_replace(kubelet_volume_stats_used_bytes{persistentvolumeclaim=~".+-[0-9]+"} '
            '/ kubelet_volume_stats_capacity_bytes, "c", "$1", "persistentvolumeclaim", "(.+)-[0-9]+"), '
            '"job", "/", "namespace", "c")) and on (job) max by (job) (cnpg_collector_up)')

COLS = [  # (ref, header, expr, unit, thresholds, cell kind)
    ("A", "Up", "sum by (job) (cnpg_collector_up)", "short", steps((None, RED), (2, GREEN)), "color-background"),
    ("B", "Replicas", "max by (job) (cnpg_pg_replication_streaming_replicas)", "short",
     steps((None, RED), (1, GREEN)), "color-background"),
    ("C", "Lag", "max by (job) (cnpg_pg_replication_lag)", "s", steps((None, GREEN), (30, AMBER), (300, RED)),
     "color-text"),
    ("D", "Connections", "sum by (job) (cnpg_backends_total and on (pod) " + PRIMARY + ") / max by (job) (cnpg_pg_settings_setting{name=\"max_connections\"})",
     "percentunit", steps((None, GREEN), (0.8, AMBER), (0.9, RED)), "gauge"),
    ("E", "Disk", PVC_FILL, "percentunit", steps((None, GREEN), (0.8, AMBER), (0.9, RED)), "gauge"),
    ("F", "Data size", "sum by (job) (max by (job, datname) (cnpg_pg_database_size_bytes))", "bytes", None, "auto"),
    ("G", "Commits/s", "sum by (job) (rate(cnpg_pg_stat_database_xact_commit[$__rate_interval]) and on (pod) " + PRIMARY + ")",
     "short", None, "auto"),
    ("H", "XID age", "max by (job) (cnpg_pg_database_xid_age) / 2^31", "percentunit",
     steps((None, GREEN), (0.093, AMBER), (0.466, RED)), "color-text"),
    ("I", "WAL backlog", "max by (job) (cnpg_collector_pg_wal_archive_status{value=\"ready\"})", "short",
     steps((None, GREEN), (5, AMBER), (50, RED)), "color-text"),
    ("J", "Longest tx", "max by (job) (cnpg_backends_max_tx_duration_seconds)", "s",
     steps((None, GREEN), (300, AMBER), (3600, RED)), "color-text"),
    ("K", "Backup age", f"(time() - max by (job) ({BACKUP_TS} > 0)) / 3600", "suffix: h",
     steps((None, GREEN), (24, AMBER), (26, RED)), "color-text"),
]

L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Clusters fully up", [target("count(sum by (job) (cnpg_collector_up) >= 2) / count(count by (job) (cnpg_collector_up))",
                                        instant=True)],
           desc="Share of CNPG clusters with both instances (primary + replica) reporting.",
           unit="percentunit", decimals=0, th=steps((None, RED), (0.999, GREEN))), 4, 4)
L.add(stat("Worst replication lag", [target("max(cnpg_pg_replication_lag)", instant=True)],
           desc="Largest replica lag behind its primary, any cluster. Normally 0 s; amber 30 s, red 5 min.",
           unit="s", decimals=0, th=steps((None, GREEN), (30, AMBER), (300, RED))), 4, 4)
L.add(stat("Busiest connection pool", [target(
    'max(sum by (job) (cnpg_backends_total and on (pod) ' + PRIMARY + ') / max by (job) (cnpg_pg_settings_setting{name="max_connections"}))',
    instant=True)], desc="Highest share of max_connections in use, any cluster. New connections are refused at 100 %.",
    unit="percentunit", decimals=0, th=steps((None, GREEN), (0.8, AMBER), (0.9, RED))), 4, 4)
L.add(stat("Fullest volume", [target(PVC_FILL.replace("max by (job) (", "max(max by (job) (", 1) + ")", instant=True)],
           desc="Fill of the fullest CNPG data volume. A full volume stops Postgres (2026-07-30 incident).",
           unit="percentunit", decimals=0, th=steps((None, GREEN), (0.8, AMBER), (0.9, RED))), 4, 4)
L.add(stat("WAL waiting to archive", [target('sum(cnpg_collector_pg_wal_archive_status{value="ready"})', instant=True)],
           desc="WAL segments not yet shipped to the barman store, all clusters. Point-in-time recovery stops at "
                "the last archived segment, so this is the data a restore would lose.",
           decimals=0, th=steps((None, GREEN), (5, AMBER), (50, RED))), 4, 4)
L.add(stat("Oldest base backup", [target(f"max((time() - max by (job) ({BACKUP_TS} > 0)) / 3600)", instant=True)],
           desc="Hours since the oldest cluster's last base backup (CnpgBackupStale fires at 26 h). "
                "Details: Storage → Backups.",
           unit="suffix: h", decimals=0, th=steps((None, GREEN), (24, AMBER), (26, RED))), 4, 4)

L.row("Every cluster at a glance")
tbl = table("Clusters", [target(e, "", r, instant=True, fmt="table") for r, _, e, _, _, _ in COLS],
            desc="One row per CNPG cluster (namespace/cluster). Hover a header for its meaning; colours use the same "
                 "thresholds as the status strip. Disk and connections are bars against their limit.")
tbl["transformations"] = [
    {"id": "joinByField", "options": {"byField": "job", "mode": "outer"}},
    {"id": "organize", "options": {
        "excludeByName": {"Time": True, **{f"Time {i}": True for i in range(1, 12)}},
        "renameByName": {"job": "Cluster", **{f"Value #{r}": h for r, h, *_ in COLS}},
        "indexByName": {"job": 0, **{f"Value #{r}": i + 1 for i, (r, *_) in enumerate(COLS)}}}},
    {"id": "sortBy", "options": {"sort": [{"field": "Cluster"}]}}]
ov = []
for _, h, _, unit, th, kind in COLS:
    props = [{"id": "unit", "value": unit}]
    if th:
        props += [{"id": "thresholds", "value": th}, {"id": "color", "value": {"mode": "thresholds"}}]
    if kind == "gauge":
        props += [{"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic", "valueDisplayMode": "text"}},
                  {"id": "min", "value": 0}, {"id": "max", "value": 1}]
    elif kind != "auto":
        props += [{"id": "custom.cellOptions", "value": {"type": kind}}]
    if unit == "s":
        props.append({"id": "decimals", "value": 0})
    if h in ("XID age",):
        props.append({"id": "description", "value": "Share of the 2^31 transaction-ID wraparound limit. "
                      "Autovacuum freezes at 200 M (9 %)."})
    ov.append({"matcher": {"id": "byName", "options": h}, "properties": props})
tbl["fieldConfig"]["defaults"]["mappings"] = [
    {"type": "special", "options": {"match": "null", "result": {"text": "no data", "color": "text", "index": 0}}}]
tbl["fieldConfig"]["defaults"]["custom"]["minWidth"] = 70
ov.append({"matcher": {"id": "byName", "options": "XID age"}, "properties": [{"id": "decimals", "value": 2}]})
ov.append({"matcher": {"id": "byName", "options": "Cluster"},
           "properties": [{"id": "custom.width", "value": 250}]})
tbl["fieldConfig"]["overrides"] = ov
L.add(tbl, 24, 19)

L.row("Trends")
L.add(timeseries("Transactions per second (primary)",
                 [target("sum by (job) (rate(cnpg_pg_stat_database_xact_commit[$__rate_interval]) and on (pod) " + PRIMARY + ")",
                         "{{job}}")],
                 desc="Committed transactions per second on each cluster's primary.", decimals=1,
                 calcs=("mean", "max"), placement="right"), 12, 9)
L.add(timeseries("Replication lag", [target("max by (job) (cnpg_pg_replication_lag)", "{{job}}")],
                 desc="Seconds each replica trails its primary. Dashed: 30 s / 5 min.", unit="s",
                 th=steps((None, GREEN), (30, AMBER), (300, RED)), th_style="dashed", calcs=("max",),
                 placement="right", fill=0), 12, 9)
L.add(timeseries("Connections in use", [target(
    'sum by (job) (cnpg_backends_total and on (pod) ' + PRIMARY + ') / max by (job) (cnpg_pg_settings_setting{name="max_connections"})', "{{job}}")],
    desc="Share of max_connections in use.", unit="percentunit", mn=0, decimals=0,
    th=steps((None, GREEN), (0.8, AMBER), (0.9, RED)), th_style="dashed", calcs=("max",), placement="right",
    fill=0), 12, 9)
L.add(timeseries("Data size", [target("sum by (job) (max by (job, datname) (cnpg_pg_database_size_bytes))", "{{job}}")],
                 desc="Total size of each cluster's databases.", unit="bytes", calcs=("lastNotNull",),
                 placement="right", fill=0), 12, 9)

d = dashboard("cnpg-overview", "Postgres (CNPG) — every database cluster", L.panels,
              "Health of every CloudNativePG cluster: replication, connections, disk, WAL archiving, wraparound "
              "and backups, one row per cluster. Backups in detail: Storage → Backups.",
              ["mdapi", "postgres", "cnpg", "platform"], time="now-24h", refresh="1m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
