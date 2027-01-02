#!/usr/bin/env python3
"""
Pin or retire imported O2 Alert-Library rules whose library behaviour is wrong here.

  python3 openobserve/scripts/oo-lib-alert-queries.py verify   # exit 1 on drift
  python3 openobserve/scripts/oo-lib-alert-queries.py apply    # converge, then re-verify

The alert-library rules were imported once into O2's database (2026-09-24) and have
no other source of truth, so a query fixed by hand in the UI is untracked and lost on
any re-import. PINNED is the one place a library query is overridden on this estate;
oo-alert-policy.py owns the notification side (silence, destination priority).

A library rule that duplicates a vmalert rule goes in RETIRED (disabled) rather than
in PINNED: there is no unique signal left to narrow a query onto. The import's dedupe
step dropped 144 alerts covered by vmalert, but it compared METRIC NAMES — so a
duplicate whose count lives under a second name slipped through.

lib_etcd_peer_communication_failures (infra-ahql2, 2026-11-20)
---------------------------------------------------------------
Library: sum(rate(etcd_network_peer_sent_failures_total[5m])) by (To) > 0.01
Measured over 30 d (O2, 1-min steps): 946 firing-minutes in 22 episodes, and EVERY one
was peers failing to send to a member that was DOWN (planned node reboots, the 1.9
upgrade, a node crash). VictoriaMetrics agrees independently. That is a member-down
echo, which EtcdMemberMissing (vmalert) and lib_etcd_insufficient_members already page.
The alert's own meaning, a partition between LIVE members, never occurred.
Two defects:
  1. O2 stores the label lowercase (`to`), so `by (To)` collapsed all peers into one
     unlabeled series: the incident could never name the member.
  2. No gate on the target being up, and a single counter step (a rejoin) is echoed
     by the [5m] rate window for ~4 min.
Pinned query: failures to a member whose etcd_server_id was scraped in all 10 of the
last 10 minutes (one sample/min on the deduped O2 feed), sustained for 7 min. Backtest:
946 -> 1 firing-minute (10-26 07:40, a 4-sample rejoin tail). Today's three live members
all pass the gate, so the alert is not blinded. A sender-side gate was measured and
added nothing, so it is not here.

lib_etcd_insufficient_members (infra-x59r2, 2026-11-29)
-------------------------------------------------------
Library: count(etcd_server_id) % 2 == 0 — "the cluster should have an odd number of
members". On a 3-member cluster that is TRUE OF EVERY MEMBER LOSS, and an even count
is legal for etcd anyway (4 members are fine), so the premise is wrong; what it
actually measures is "one series is absent at this instant". With no `for`, a
one-minute blip is an incident.
Measured over 30 d (O2, 1-min steps): 20 episodes / 358 firing-minutes. At least one
was pure ingestion loss, not a member loss: 11-28 12:45, O2 count=1 while
VictoriaMetrics saw 3.
EtcdMemberMissing (vmalert, monitoring-rules/24-etcd-quorum.yml since 2026-06-11)
owns this state and is strictly better: `count(etcd_server_has_leader) < 3` with
`for: 10m`. Over the same 30 d it fired in 26 episodes / 383 minutes, and 8 of those
have NO O2 counterpart at all (10-31 03:20, 11-07 03:18, 11-08 08:23, 11-12 11:31,
11-14 03:25, 11-19 16:41, 11-21 03:32, 11-22 04:00) — so this rule also misses real
member losses. It reaches O2 anyway —
monitoring-vmalertmanager-config/o2-incidents-vmac.yml shadow-copies every team=mdapi
alert into O2 incidents. The 2026-09-24 dedupe missed the duplicate because it keyed
on the metric NAME (etcd_server_id vs etcd_server_has_leader).
Retired: `enabled: false`. Do not re-tune it — a 10-minute gate would only make it a
slower copy of the alert that already pages.

lib_cronjob_missed_schedule (ledger alert:OpenObserveAlertDeliveryFailing, 2026-12-01)
-------------------------------------------------------------------------------------
Library: (time() - kube_cronjob_next_schedule_time > 300) and (kube_cronjob_next_schedule_time > 0)
Recorded 2026-10-22 (ledger): it evaluated a healthy 15-min CronJob as ~2,100 years
late every 2 h, and its firings were the bulk of OpenObserveAlertDeliveryFailing.
Even with sane arithmetic it measures the wrong thing: "next scheduled time is in the
past" says nothing about whether a run SUCCEEDED.
CronJobStale (vmalert, monitoring-rules/batch-jobs/12-batch-jobs.yml) owns this state
and is strictly better: last SUCCESS older than about three of the job's own cron
periods, `for: 15m`, suspended CronJobs dropped, with CronJobNeverSucceeded and
CronJobFreshnessBlind covering the cases it cannot see. It reaches O2 through the same
team=mdapi shadow copy as EtcdMemberMissing. The 2026-09-24 dedupe missed it because
the metric NAMES differ (next_schedule_time vs status_last_successful_time).
Retired: `enabled: false`.

lib_job_backoff_limit_exceeded_events (infra-r9mzd.104, 2026-12-02)
-------------------------------------------------------------------
Library: any Warning BackoffLimitExceeded event, per namespace, 5-min window. That is a
catch-all with no owner, so every incident was a different Job and no fix ever "held"
(o2 row infra-osak0, triaged fix-not-holding). Measured over 7 d (O2 k8s_events):
141/2016 firing windows from 192 failed Jobs, nearly all runs of 18 CronJobs, in three
platform-wide bursts plus self-recovering runs.
A CronJob's failed run is CronJobStale's to report (vmalert, last success against the
job's own cadence; CronJobNeverSucceeded for one that never succeeded). Nothing in
vmalert watches a bare Job (no kube_job_* rule; BatchJobStale reads Pushgateway
timestamps), so this rule is pinned rather than retired: it drops Jobs whose name
carries the CronJob controller's scheduled-time suffix (`-<minutes since epoch>`, 8
digits today) and keeps the rest. Backtest: 141 -> 4 windows, all genuine bare-Job
failures (helm-install-rancher-logging, three rook detect-version Jobs). A Job created
by hand from a CronJob (`kubectl create job --from`) has no such suffix and still alerts.

lib_ceph_osd_reweighted (infra-n86cq, 2026-12-13)
-------------------------------------------------
Library: `ceph_osd_weight < 1`, satisfied by 1 of the last 2 one-minute evaluations,
and it creates an incident per episode. `ceph_osd_weight` is the OSD map's REWEIGHT
(1.0 = full), not the CRUSH weight, so the rule fires whenever any OSD's reweight is
not 1. Measured over 7 d (O2 triggers stream: 35 notification firings in 4 episodes;
one incident open since 12-10 13:27Z): every sub-1 sample was one of two states, and
neither is a fault.
  1. An OSD out of contact reads 0, so every node window empties the condition. On
     12-08 the qui OSDs sat at 0 for 01:51-02:12Z and the quo OSDs for 09:30-11:42Z,
     matching that day's node events. Down OSDs are CephOSDDown / CephOSDDownHigh's
     to report (vmalert, 30-ceph.yml), and the team=mdapi shadow copy reaches O2.
  2. A deliberate drain: f/heal/ceph_osd_stepped_fill moves an OSD's weight through
     0.x to 0. osd.10 (qua's failing consumer SSD) has read 0 since 12-08 and was
     marked out on 12-10 when its DB pilot failed, awaiting the capacity decision
     (infra-r9mzd.170), so the incident stays open for days with osd.10 as its only
     series.
No pin saves a signal here: excluding down OSDs leaves the whole drain firing, and
excluding 0 leaves every partial step of a fill. A reweight is an operator action;
the capacity outcome it hints at is CephOSDNearFull's to report.
Retired: `enabled: false`.

lib_admission_webhook_failures_high (infra-j3rd9, 2026-12-28)
-------------------------------------------------------------
Library: webhook rejections per (cluster, webhook) above 0.5/s, one 5-min evaluation.
Measured over 30 d (O2, 1-min steps): 9 episodes, all on one webhook,
rancher.cattle.io.clusters.management.cattle.io, all CREATE answered 503 at up to
10/s for 1-15 min. Every episode checked (12-07, 12-08, 12-26 x2, 12-27) sits inside
a burst of rancher + rancher-webhook restarts in VictoriaMetrics, three of them in
a node window (quarto, quo, qua cordoned). The embedded Rancher re-creates its own
management cluster while its webhook cannot finish the SubjectAccessReview / cache
lookups, and it stops once the control plane settles. Baseline between episodes: 0.
That is a restart echo, which the node and control-plane alerts already page.
Pinned query: the library expression held above the bar in every minute of 20.
Backtest (30 d, 5-min evaluations): 24 -> 1 firing evaluation (12-07 15:50, inside
the quarto drain). Positive control, same gate with the bar at 0.01: 8 webhooks
(longhorn, harvester, kubevirt validators) still match, so a webhook that keeps
rejecting is not hidden.
Retired 2027-01-01: the pin did not hold. On 12-31 the qua drain held the same echo
at 10/s for 30 min (23:25-23:55), past the 20-minute sustain. O2 has no node-cordon
metric, so no O2 query can tell a planned node window from a fault. The signal moved
to vmalert AdmissionWebhookRejecting (monitoring-rules/111-admission-webhook-rejecting.yml:
for 20m, unless estate:node_maintenance:holdback), whose 30-d backtest is 0 firings.

lib_ceph_pg_activation_long (infra-dmpn4, 2027-01-01)
-----------------------------------------------------
Library: `ceph_pg_activating > 0` in either of the last 2 one-minute evaluations, and it
creates an incident per episode. Nothing in it measures "long": any PG seen activating
once fires it. Measured over 20 d (VM, 1-min max_over_time): 11 episodes across 8 pools,
every one 1-2 min (12-31 pool 16 x2, 01-01 pool 17 x2, ...), i.e. the normal re-peer
after an OSD restart. O2 turned them into 5 incidents in 7 d. An activating PG is not
active: on 01-01 09:37Z the 3 activating PGs of pool 17 also read as 3 in
`ceph_pg_total - ceph_pg_active`. So vmalert CephPGsInactive (that expression, for 5m,
critical) already pages an activation that is actually long. The import's dedupe
missed it because it compared metric names, activating vs active.
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import pathlib
import sys

## The CLI's one-line description, kept out of the docstring so that editing the
## header above cannot silently change it.
_SUMMARY = ("Pin or retire imported O2 Alert-Library rules whose library "
            "behaviour is wrong here.")

_ETCD_TARGET_UP_10M = ('label_replace(count_over_time(etcd_server_id[10m]) >= 10, '
                       '"to", "$1", "server_id", "(.*)")')

## The name suffix the CronJob controller gives each run: its scheduled time in
## minutes since the epoch (8 digits until the year 2160).
CRONJOB_SPAWNED_JOB = "-[0-9]{8,}$"

_JOB_BACKOFF_SQL = (
    "SELECT count(*) as event_count, k8s_cluster, k8s_namespace_name FROM "
    "\"k8s_events\" WHERE k8s_resource_name = 'events' AND body_object_type = "
    "'Warning' AND str_match(body_object_reason, 'BackoffLimitExceeded') "
    f"AND NOT regexp_like(body_object_involvedobject_name, '{CRONJOB_SPAWNED_JOB}') "
    "GROUP BY k8s_cluster, k8s_namespace_name HAVING event_count > 0")

## Keyed by rule name; the value replaces the rule's query in the field its
## query_condition.type names (promql or sql).
PINNED: dict[str, str] = {
    "lib_etcd_peer_communication_failures":
        "min_over_time(("
        "sum by (to) (rate(etcd_network_peer_sent_failures_total[5m]))"
        f" and on (to) {_ETCD_TARGET_UP_10M}"
        ")[7m:1m])",
    "lib_job_backoff_limit_exceeded_events": _JOB_BACKOFF_SQL,
}

## Library rules whose premise is wrong here and that must stay OFF (see the
## docstring): either a duplicate of a vmalert rule, or a condition that is an
## operator action rather than a fault.
## A retired rule is disabled, never deleted: it has no source of truth, so deleting
## it only means the next re-import recreates it enabled.
RETIRED: dict[str, str] = {
    "lib_etcd_insufficient_members":
        "duplicate of vmalert EtcdMemberMissing (for 10m); its count%2 premise turns "
        "a 1-minute O2 ingestion gap into an incident, and 30 d show 8 real member "
        "losses it missed altogether",
    "lib_cronjob_missed_schedule":
        "duplicate of vmalert CronJobStale (last success vs the job's own cadence, "
        "for 15m); its next-schedule arithmetic misfired as ~2,100 years late and "
        "says nothing about whether a run succeeded",
    "lib_ceph_osd_reweighted":
        "ceph_osd_weight is the map's reweight, so it fires on every down OSD and "
        "every deliberate drain; osd.10 has read 0 since 12-08 and was marked out "
        "on 12-10 (infra-r9mzd.170), holding one incident open for days. Down OSDs "
        "are CephOSDDown's and capacity is CephOSDNearFull's; a reweight is an "
        "operator action, not a fault",
    "lib_admission_webhook_failures_high":
        "moved to vmalert AdmissionWebhookRejecting (infra-j3rd9): every episode "
        "was a node or control-plane restart echo, and O2 has no node-cordon metric "
        "to hold back a planned window, so the 20-minute pin broke on the 12-31 "
        "30-minute qua drain",
    "lib_ceph_pg_activation_long":
        "duplicate of vmalert CephPGsInactive (total - active > 0 for 5m): an "
        "activating PG is not active. The library rule has no duration, so every "
        "1-2 minute re-peer after an OSD restart became an incident (20 d: 11 "
        "episodes, none longer than 2 min)",
}


# ---------------------------------------------------------------- pure logic

def _query_field(rule: dict) -> str:
    """The query_condition key that holds this rule's query."""
    kind = (rule.get("query_condition") or {}).get("type")
    return "sql" if kind == "sql" else "promql"


def drift(rule: dict, want: str) -> str | None:
    """None when the rule already carries `want`, else the query it has now."""
    got = (rule.get("query_condition") or {}).get(_query_field(rule)) or ""
    return None if got == want else got


def patched(rule: dict, query: str) -> dict:
    """A copy of the rule with only its query (PromQL or SQL) replaced."""
    out = copy.deepcopy(rule)
    out.setdefault("query_condition", {})[_query_field(rule)] = query
    return out


def plan(rules: list[dict]) -> list[dict]:
    """The pinned rules whose live query differs, as {id, name, was, want}."""
    out = []
    for r in rules:
        want = PINNED.get(r.get("name"))
        if want is None:
            continue
        was = drift(r, want)
        if was is not None:
            out.append({"id": r["alert_id"], "name": r["name"], "was": was, "want": want})
    return out


def _absent(rules: list[dict], table: dict[str, str]) -> list[str]:
    """Names in `table` with no live rule."""
    names = {r.get("name") for r in rules}
    return sorted(n for n in table if n not in names)


def missing(rules: list[dict]) -> list[str]:
    """Pinned names with no live rule: a pin on nothing is a silent no-op."""
    return _absent(rules, PINNED)


def retire_drift(rule: dict) -> bool:
    """True when a retired rule is still enabled, i.e. still minting incidents."""
    return rule.get("name") in RETIRED and rule.get("enabled") is not False


def retired_copy(rule: dict) -> dict:
    """A copy of the rule with only `enabled` cleared."""
    out = copy.deepcopy(rule)
    out["enabled"] = False
    return out


def retire_plan(rules: list[dict]) -> list[dict]:
    """The retired rules that are still live, as {id, name}."""
    return [{"id": r["alert_id"], "name": r.get("name", "?")}
            for r in rules if retire_drift(r)]


def retire_missing(rules: list[dict]) -> list[str]:
    """Retired names with no live rule. The goal state is OFF, so this is not a
    failure — but an entry matching nothing is how this table silently rots."""
    return _absent(rules, RETIRED)


# ---------------------------------------------------------------------- I/O
## Auth and the alert listing are oo-alert-policy.py's; reuse, never copy.

def _policy():
    spec = importlib.util.spec_from_file_location(
        "oo_alert_policy", pathlib.Path(__file__).with_name("oo-alert-policy.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify(rules: list[dict]) -> int:
    bad = 0
    for n in missing(rules):
        print(f"MISSING {n}: pinned but not in O2")
        bad += 1
    for c in plan(rules):
        print(f"DRIFT {c['name']}:\n  live: {c['was']}\n  want: {c['want']}")
        bad += 1
    for c in retire_plan(rules):
        print(f"RETIRED {c['name']}: still enabled -- {RETIRED[c['name']]}")
        bad += 1
    for n in retire_missing(rules):
        print(f"GONE {n}: retired and not in O2")
    print(f"{len(PINNED)} pinned quer{'y' if len(PINNED) == 1 else 'ies'}, "
          f"{len(RETIRED)} retired; {bad} drift(s)")
    return 1 if bad else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=_SUMMARY)
    ap.add_argument("cmd", choices=["verify", "apply"])
    a = ap.parse_args(argv)

    pol = _policy()
    hdr = pol.auth()
    rules = pol.load_rules(hdr)
    if a.cmd == "verify":
        return verify(rules)
    for c in plan(rules):
        rule = next(r for r in rules if r["alert_id"] == c["id"])
        pol.api("PUT", f"/api/v2/{pol.ORG}/alerts/{c['id']}", hdr, patched(rule, c["want"]))
        print(f"set   {c['name']}")
    for c in retire_plan(rules):
        rule = next(r for r in rules if r["alert_id"] == c["id"])
        pol.api("PUT", f"/api/v2/{pol.ORG}/alerts/{c['id']}", hdr, retired_copy(rule))
        print(f"halt  {c['name']}")
    ## A 200 is not proof: re-read and judge with the same predicate.
    left = verify(pol.load_rules(hdr))
    print("converged" if not left else "STILL DRIFTED after apply")
    return left


if __name__ == "__main__":
    sys.exit(main())
