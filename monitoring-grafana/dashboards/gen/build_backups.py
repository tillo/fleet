"""Backups — is every copy fresh?  (uid backup-landscape, folder Storage)

Built around the two-channel architecture (user decision 2026-09-19):
  offsite = client-side-encrypted restic -> Backblaze B2 (VolSync movers)
  local   = short-window PITR / granular restore on in-cluster Ceph RGW (barman, Longhorn)
plus the side copies (Ceph PVC snapshots, Rancher, Home Assistant, Time Machine).
Every threshold equals the alert that pages for it, so board colour and pager agree."""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, bargauge, dashboard, stat, steps, target, timeseries, vmap)

PG_LAST = ('max by (namespace) ({__name__=~"cnpg_collector_last_available_backup_timestamp|'
           'barman_cloud_cloudnative_pg_io_last_available_backup_timestamp"} > 0)')
OKFAIL = vmap({0: ("FAILED", RED), 1: ("OK", GREEN)})

L = Layout()
L.row("Is every copy fresh? — one tile per tier, colour = the alert's verdict")
L.add(stat("Offsite repos fresh", [target("count(restic_snapshot_age_hours <= 30) / count(restic_snapshot_age_hours)",
                                          instant=True)],
           desc="Share of restic repositories on Backblaze B2 whose newest snapshot is ≤ 30 h old "
                "(ResticSnapshotStale fires above 30 h). This is the disaster-recovery copy.",
           unit="percentunit", decimals=0, th=steps((None, RED), (0.999, GREEN))), 4, 4)
L.add(stat("VolSync failing", [target("sum(max by (obj_namespace, obj_name) (volsync_rs_latest_mover_failed))",
                                             instant=True)],
           desc="ReplicationSources whose latest mover run failed. Each one is a volume not reaching B2.",
           decimals=0, th=steps((None, GREEN), (1, RED))), 4, 4)
L.add(stat("Postgres fresh", [target(f"count((time() - {PG_LAST}) <= 93600) / count({PG_LAST})",
                                                  instant=True)],
           desc="Share of CNPG clusters whose last base backup is ≤ 26 h old (CnpgBackupStale). "
                "Base backups + WAL in Ceph RGW give point-in-time recovery.",
           unit="percentunit", decimals=0, th=steps((None, RED), (0.999, GREEN))), 4, 4)
L.add(stat("Longhorn missing", [target("sum(longhorn_backup_run_missing_total)", instant=True)],
           desc="Volume backups the recurring jobs should have produced but did not (completeness probe).",
           decimals=0, th=steps((None, GREEN), (1, RED))), 4, 4)
L.add(stat("Ceph PVC snapshots", [target("min(ceph_pvc_snapshot_last_run_success)", instant=True)],
           desc="Did the last snapshot run (Windmill ceph_pvc_snapshot) succeed for every enabled PVC?",
           mappings=OKFAIL, th=steps((None, RED), (1, GREEN))), 4, 4)
L.add(stat("Offsite restore drill", [target("min(rgw_offsite_restore_ok)", instant=True)],
           desc="Last drill restored data from the offsite copy and verified it byte-for-byte. "
                "Details: Security → Restore assurance.",
           mappings=OKFAIL, th=steps((None, RED), (1, GREEN))), 4, 4)

L.add(stat("Rancher backup age", [target("max(rancher_backup_last_snapshot_age_seconds) / 3600", instant=True)],
           desc="Hours since the rancher-backup operator's last snapshot. Daily, so it peaks near 24 h; amber at 25 h, red at 26 h (RancherBackupStale).",
           unit="suffix: h", decimals=0, th=steps((None, GREEN), (25, AMBER), (26, RED))), 4, 4)
L.add(stat("HA backup", [target('max(hass_binary_sensor_state{entity="binary_sensor.auto_backup_backup_status"})',
                                            instant=True)],
           desc="HA Auto Backup: last attempt healthy or failed (HomeAssistantBackupFailed).",
           mappings=vmap({0: ("OK", GREEN), 1: ("FAILED", RED)}), th=steps((None, GREEN))), 4, 4)
L.add(stat("HA backups kept", [target('max(hass_sensor_state{entity="sensor.auto_backup_monitored_backups"})',
                                      instant=True)],
           desc="Backups Home Assistant currently retains. A drop means retention is deleting faster than "
                "backups arrive.", decimals=0, th=steps((None, BLUE))), 4, 4)
L.add(stat("Time Machine", [target("max(timemachine_snapshot_age_seconds) / 3600", instant=True)],
           desc="Hours since mbp-mda's last Time Machine snapshot. The alert fires above 6 h, but only while "
                "the Mac is connected, so a value above 6 h with no alert means it is away.",
           unit="suffix: h", decimals=1, th=steps((None, GREEN), (2, AMBER), (6, RED))), 4, 4)
L.add(stat("Longhorn target", [target("max(longhorn_backup_target_status)", instant=True)],
           desc="Can Longhorn reach its backupstore (Ceph RGW bucket longhorn-backup)?",
           mappings=vmap({0: ("REACHABLE", GREEN), 1: ("DOWN", RED)}), th=steps((None, GREEN))), 4, 4)
L.add(stat("Restic repo integrity", [target("min(restic_snapshot_check_ok)", instant=True)],
           desc="restic check over the offsite repositories: structure and pack integrity.",
           mappings=OKFAIL, th=steps((None, RED), (1, GREEN))), 4, 4)

L.row("Offsite — restic snapshots to Backblaze B2 (disaster recovery)")
L.add(bargauge("Hours since last snapshot, per repository",
               [target("sort_desc(max by (repo) (restic_snapshot_age_hours))", "{{repo}}", instant=True)],
               desc="One bar per VolSync/restic repository, oldest first. Amber at 26 h, red at 30 h "
                    "(the ResticSnapshotStale alert). Hourly sources sit near 0; daily ones climb to ~24 h.",
               unit="suffix: h", decimals=1, mx=36, th=steps((None, GREEN), (26, AMBER), (30, RED))), 10, 11)
L.add(timeseries("Snapshot age over time",
                 [target("max by (repo) (restic_snapshot_age_hours)", "{{repo}}")],
                 desc="A healthy repository saw-tooths: it climbs and drops back at every snapshot. "
                      "A line that keeps climbing past the dashed 30 h line has stopped.",
                 unit="suffix: h", decimals=1, mn=0, th=steps((None, GREEN), (30, RED)), th_style="dashed",
                 calcs=("lastNotNull", "max"), legend="table", placement="right", fill=0), 14, 11)

L.row("Local — Postgres point-in-time recovery (barman → Ceph RGW)")
L.add(bargauge("Hours since last base backup, per cluster",
               [target(f"sort_desc((time() - {PG_LAST}) / 3600)", "{{namespace}}", instant=True)],
               desc="Daily base backups per CNPG cluster. Amber at 24 h, red at 26 h (CnpgBackupStale).",
               unit="suffix: h", decimals=1, mx=30, th=steps((None, GREEN), (24, AMBER), (26, RED))), 12, 11)
L.add(bargauge("Restore window — how far back can each database go?",
               [target("sort((time() - max by (namespace) (barman_cloud_cloudnative_pg_io_first_recoverability_point > 0)) "
                       "/ 86400)", "{{namespace}}", instant=True)],
               desc="Days between the oldest recoverability point and now: the PITR window the retention "
                    "policy keeps. Shorter than the policy means early backups are missing.",
               unit="suffix: d", decimals=1, color="fixed"), 12, 11)

L.row("Local — Longhorn volume backups (→ Ceph RGW) and snapshots")
L.add(bargauge("Backup runs per recurring job — expected vs missing",
               [target("sum by (recurring_job) (longhorn_backup_run_expected_total)", "{{recurring_job}} expected",
                       instant=True),
                target("sum by (recurring_job) (longhorn_backup_run_missing_total)", "{{recurring_job}} missing",
                       "B", instant=True)],
               desc="Expected = volumes each recurring job should have backed up in its last run; missing = "
                    "those it did not. Any non-zero 'missing' is red.",
               decimals=0, color="fixed"), 12, 7)
L.add(bargauge("Ceph PVC snapshot coverage",
               [target("max(ceph_pvc_snapshot_pvcs_enabled)", "PVCs snapshotted", instant=True),
                target("max(ceph_pvc_snapshot_snapshots_present)", "snapshots present", "B", instant=True),
                target("max(ceph_pvc_snapshot_snapshots_not_ready)", "snapshots not ready", "C", instant=True),
                target("max(ceph_pvc_snapshot_pvcs_volsync_only)", "PVCs covered by VolSync only", "D", instant=True),
                target("max(ceph_pvc_snapshot_pvcs_not_enabled)", "PVCs with no snapshot", "E", instant=True)],
               desc="Short-window granular-restore snapshots on Ceph. 'Not ready' and 'no snapshot' should be 0.",
               decimals=0, color="fixed"), 12, 7)

for p in L.panels:  # neutral colour for counts; the red-on-missing override is per-field below
    if p.get("type") == "bargauge" and p["fieldConfig"]["defaults"]["color"]["mode"] == "fixed":
        p["fieldConfig"]["defaults"]["color"]["fixedColor"] = "blue"
        p["options"]["displayMode"] = "basic"
    if p.get("title", "").startswith("Backup runs per recurring job"):
        p["options"]["namePlacement"] = "top"
        p["fieldConfig"]["overrides"] = [{"matcher": {"id": "byFrameRefID", "options": "B"},
                                          "properties": [{"id": "color", "value": {"mode": "thresholds"}},
                                                         {"id": "thresholds", "value": steps((None, GREEN), (1, RED))}]}]
    if p.get("title") == "Ceph PVC snapshot coverage":
        p["fieldConfig"]["overrides"] = [{"matcher": {"id": "byFrameRefID", "options": r},
                                          "properties": [{"id": "color", "value": {"mode": "thresholds"}},
                                                         {"id": "thresholds", "value": steps((None, GREEN), (1, RED))}]}
                                         for r in ("C", "E")]

d = dashboard("backup-landscape", "Backups — is every copy fresh?", L.panels,
              "Every backup tier on one page: offsite restic → B2 for disaster recovery, local barman/Longhorn → "
              "Ceph RGW for short-window restores, and the side copies. Thresholds match the paging alerts.",
              ["mdapi", "backup", "storage"], time="now-7d", refresh="5m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
