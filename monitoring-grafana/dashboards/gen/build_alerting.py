"""Alerting — does an alert reach a human?  uid alerting-pipeline, folder Platform.

The estate pages through vmalert -> vmalertmanager -> Pushover/webhook, fed partly by
Windmill probes via Pushgateway. None of it was on a dashboard. The board reads left to
right along that chain, so a break shows where it is.

Measured 2026-12-03 (7 d): notifications only via pushover (~510/d) and webhook
(~2070/d); vmalert->AM send errors only during vmsingle/AM restarts (11-27 upgrade,
12-02 23:03); rule-eval errors ~50 per group in bursts, each one a vmsingle restart.
"""
import json
import sys

from gb import (hourly, AMBER, BLUE, GREEN, RED, Layout, bargauge, dashboard, stat, steps, table, target,
                timeseries, vmap)

L = Layout()
L.row("The chain, left to right — 1 rules → 2 alerts → 3 Alertmanager → 4 people")
L.add(stat("1 · Rules failing to evaluate", [target(
    "sum(increase(vmalert_alerting_rules_errors_total[15m])) + sum(increase(vmalert_recording_rules_errors_total[15m]))",
    instant=True)],
    desc="Rule evaluations that errored in the last 15 min (a failing rule can never fire). Bursts during a "
         "VictoriaMetrics restart are expected; anything sustained is a broken expression.",
    decimals=0, th=steps((None, GREEN), (1, AMBER), (100, RED))), 5, 4)
crit = stat("2 · Alerts firing", [
    target('count(ALERTS{alertstate="firing", severity="critical"}) or vector(0)', "critical", instant=True),
    target('count(ALERTS{alertstate="firing", severity="warning"}) or vector(0)', "warning", "B", instant=True)],
    desc="Firing alerts that notify. Critical pages: red from 1. Warnings notify quietly; ~22 fire at any time "
         "(7-d median), so they turn amber only above 40. Info alerts are logged, never sent.",
    decimals=0, text_mode="value_and_name", th=steps((None, GREEN), (1, RED)))
crit["fieldConfig"]["overrides"] = [{"matcher": {"id": "byFrameRefID", "options": "B"},
                                     "properties": [{"id": "thresholds", "value": steps((None, BLUE), (40, AMBER))}]}]
L.add(crit, 5, 4)
L.add(stat("3 · Delivery to Alertmanager", [target(
    "sum(increase(vmalert_alerts_send_errors_total[15m]))", instant=True)],
    desc="Alerts vmalert failed to hand to Alertmanager in the last 15 min. Non-zero = alerts are being "
         "evaluated but nobody hears them (the WatchdogMdapi dead-man catches a full outage).",
    decimals=0, mappings=vmap({0: ("delivering", GREEN)}), th=steps((None, GREEN), (1, RED))), 5, 4)
L.add(stat("4 · Notifications failed, 24 h", [target(
    'sum(increase(alertmanager_notifications_failed_total{job="vmalertmanager-mdapi"}[24h]))', instant=True)],
    desc="Notifications Alertmanager could not deliver to Pushover / webhook in the last 24 h.",
    decimals=0, mappings=vmap({0: ("all delivered", GREEN)}), th=steps((None, GREEN), (1, RED))), 5, 4)
L.add(stat("Dead-man heartbeat", [target('max(ALERTS{alertname="WatchdogMdapi", alertstate="firing"})', instant=True)],
           desc="WatchdogMdapi fires permanently on purpose; an external service pages if it ever stops. "
                "BEATING means the whole chain works end to end.",
           mappings=vmap({1: ("BEATING", GREEN)}), th=steps((None, RED)), nov="STOPPED"), 4, 4)

L.row("What is firing now")
fir = table("Firing alerts that notify", [target(
    'sort_desc(max by (alertname, severity, namespace, service) (ALERTS{alertstate="firing", severity=~"critical|warning"}))',
    "", instant=True, fmt="table")],
    desc="Every firing alert that notifies (critical first, then warning). Info alerts are counted on the right.")
fir["transformations"] = [
    {"id": "organize", "options": {"excludeByName": {"Time": True, "Value": True},
                                   "indexByName": {"severity": 0, "alertname": 1, "namespace": 2, "service": 3},
                                   "renameByName": {"severity": "Severity", "alertname": "Alert",
                                                    "namespace": "Namespace", "service": "Service"}}},
    {"id": "sortBy", "options": {"sort": [{"field": "Severity"}]}}]
fir["fieldConfig"]["overrides"] = [{"matcher": {"id": "byName", "options": "Severity"}, "properties": [
    {"id": "mappings", "value": vmap({"critical": ("critical", RED), "warning": ("warning", AMBER),
                                      "info": ("info", BLUE)})},
    {"id": "custom.cellOptions", "value": {"type": "color-background"}}, {"id": "custom.width", "value": 110}]}]
L.add(fir, 14, 10)
sev = bargauge("Firing by severity", [
    target(f'count(ALERTS{{alertstate="firing", severity="{v}"}}) or vector(0)', v, chr(65 + i), instant=True)
    for i, v in enumerate(("critical", "warning", "info"))],
    desc="Count of firing alerts per severity.", decimals=0, color="fixed")
sev["fieldConfig"]["overrides"] = [{"matcher": {"id": "byFrameRefID", "options": r},
                                    "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
                                   for r, c in (("A", "red"), ("B", "orange"), ("C", "blue"))]
sev["options"]["displayMode"] = "basic"
L.add(sev, 10, 10)

L.row("Over time")
L.add(timeseries("Firing alerts by severity", [target(
    'sum by (severity) (ALERTS{alertstate="firing", severity=~"critical|warning|info"})', "{{severity}}")],
    desc="How many alerts fired at each severity over the period.", stack=True, decimals=0,
    calcs=("lastNotNull", "max"), overrides=[
        {"matcher": {"id": "byName", "options": n}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
        for n, c in (("critical", "red"), ("warning", "orange"), ("info", "blue"))]), 12, 8)
L.add(timeseries("Notifications sent, per hour", [target(
    'sum by (integration) (increase(alertmanager_notifications_total{job="vmalertmanager-mdapi"}[1h]) > 0)', "{{integration}}"),
    target('sum by (integration) (increase(alertmanager_notifications_failed_total{job="vmalertmanager-mdapi"}[1h]) > 0)',
           "{{integration}} FAILED", "B")],
    desc="Notifications Alertmanager delivered (and failed) per receiver integration.", decimals=0, draw="bars",
    calcs=("sum",), overrides=[{"matcher": {"id": "byRegexp", "options": ".*FAILED"},
                                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]}]),
      12, 8)
L.add(timeseries("Rule evaluation errors (each burst is usually a VictoriaMetrics restart)", [
    target("sum(increase(vmalert_alerting_rules_errors_total[5m]))", "alerting rules"),
    target("sum(increase(vmalert_recording_rules_errors_total[5m]))", "recording rules", "B"),
    target("sum(increase(vmalert_alerts_send_errors_total[5m]))", "sends to Alertmanager", "C")],
    desc="Errors per 5 min. A one-off burst lines up with a vmsingle or Alertmanager restart; errors that stay "
         "mean a broken rule — the table of failing groups is in the vmalert UI.", decimals=0, draw="bars",
    calcs=("sum", "max")), 12, 8)
L.add(timeseries("Rule evaluation time (p99)", [target('max(vmalert_iteration_duration_seconds{quantile="0.99"})', "p99")],
                 desc="Slowest rule-group evaluation. Above the 1 min evaluation interval, rules start skipping.",
                 unit="s", th=steps((None, GREEN), (30, AMBER), (60, RED)), th_style="dashed", calcs=("max",)), 12, 8)

L.row("Pushgateway — probes that report by pushing")
L.add(bargauge("Oldest pushes (hours since the job last pushed)", [target(
    "topk(15, (time() - max by (job) (push_time_seconds)) / 3600)", "{{job}}", instant=True)],
    desc="Pushgateway keeps a group forever, so a dead pusher looks alive by value. This is the honest age: "
         "BatchJobStale knows each job's cadence and fires for the late ones; groups of retired jobs should be "
         "deleted from the Pushgateway.", unit="suffix: h", decimals=0, th=steps((None, GREEN), (48, AMBER), (168, RED))),
      24, 10)

L.row("Dashboards — do the boards themselves still work?  (f/probe/grafana_dashboard_health, every 6 h)")
L.add(stat("Panels showing no data", [target("max(grafana_dashboard_panels_broken_total)", instant=True)],
           desc="Panels whose every query is empty or erroring and that do not declare an empty state, all "
                "dashboards. GrafanaDashboardPanelsBroken fires per dashboard after 24 h.",
           decimals=0, th=steps((None, GREEN), (1, AMBER)), nov="probe not run"), 6, 8)
L.add(bargauge("Broken panels per dashboard", [target(
    "sort_desc(max by (title) (grafana_dashboard_panels_broken) > 0)", "{{title}}", instant=True)],
    desc="Dashboards with at least one panel showing no data, and how many.", decimals=0,
    th=steps((None, AMBER)), nov="✓ every panel shows data"), 9, 8)
L.add(bargauge("Scrape jobs no dashboard reads", [target(
    "max by (scrape_job) (grafana_scrape_job_uncovered)", "{{scrape_job}}", instant=True)],
    desc="Scrape jobs whose own metrics appear on no dashboard: collected, stored, never looked at. "
         "Either build a view or stop scraping.", decimals=0, color="fixed", nov="✓ every job has a view"), 9, 8)
for p in L.panels:
    if p.get("title") == "Scrape jobs no dashboard reads":
        p["fieldConfig"]["defaults"]["color"]["fixedColor"] = "blue"
        p["options"].update({"displayMode": "basic", "valueMode": "hidden"})

for p in L.panels:
    hourly(p)

d = dashboard("alerting-pipeline", "Alerting — does an alert reach a human?", L.panels,
              "The alert delivery chain left to right: rules evaluate, alerts fire, vmalert hands them to "
              "Alertmanager, Alertmanager notifies Pushover/webhook. A break shows where it is.",
              ["mdapi", "alerting", "monitoring", "platform"], time="now-7d", refresh="1m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
