"""Sites and ingress — is every public site answering, fast, without errors?  uid sites, folder Platform.

Replaces three OpenObserve dashboards nobody opened (infra-4b4ei.3): "Sites at a glance",
"Ingress & RUM" and "Estate logs — errors by workload". Sources, none of them O2 at view time:
  * ingress_access_*  Cribl rollup of the ingress-nginx JSON access log (pipeline
                      ingress_access_metrics): requests per vhost/namespace/service/status class, and
                      cumulative latency buckets le_<s> (a Prometheus histogram in all but name).
  * pod_logs_lines_total  Cribl rollup of pod_logs: lines per namespace/level, per workload for
                      error/fatal/warn only (pipeline pod_logs_metrics).
  * o2_rum_*          openobserve/vm-exporter: page views, sessions, JS errors and Core Web Vitals p75.
  * probe_success     the blackbox probes (vmagent), unchanged.
Counters are cumulative per Cribl worker process (label cribl_worker) and reset when Cribl restarts,
so every panel uses rate()/increase() summed over the workers.
WebSocket upgrades (status 101, ~1 400/h on mdapi.ch's proxy socket, ~260 s each) are counted
as requests but kept out of the latency buckets; with them in, p99 read the 10 s cap.
Measured 2026-12-08: ~13.7 req/s through the ingress (nginx's own counter: 13.85), gitlab 8.8,
cloud 3.2; errors/s top: windmill-pg 0.18, o2-dbm-collector 0.13.
"""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, dashboard, steps, stat, table, target, timeseries)

R = "ingress_access_requests_total"
BUCKETS = ["0_05", "0_1", "0_25", "0_5", "1", "2_5", "5", "10"]


def p_latency(q, by="vhost", rng="5m"):
    """Linear interpolation inside the cumulative le_* buckets: the same maths as histogram_quantile,
    written out because the buckets are separate counters, not one series with an le label."""
    le = ",".join(f'label_replace(sum by ({by}) (rate(ingress_access_request_le_{b}_total[{rng}])), "le", '
                  f'"{b.replace("_", ".")}", "", "")' for b in BUCKETS)
    # +Inf = every request that HAS a latency (request_seconds_count), not requests_total: WebSocket
    # upgrades (1xx) are counted as requests but kept out of the buckets (their request_time is
    # the socket's whole lifetime).
    inf = f'label_replace(sum by ({by}) (rate(ingress_access_request_seconds_count[{rng}])), "le", "+Inf", "", "")'
    return f"histogram_quantile({q}, union({le}, {inf}))"


L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Public probes up", [target('count(probe_success{instance=~"https://.*"} == 1) '
                                       '/ count(probe_success{instance=~"https://.*"})', instant=True)],
           desc="Share of the blackbox HTTPS probes answering right now (every public site and API).",
           unit="percentunit", decimals=1, th=steps((None, RED), (0.95, AMBER), (0.999, GREEN))), 4, 4)
L.add(stat("Requests / s", [target(f"sum(rate({R}[5m]))", instant=True)],
           desc="Requests through the ingress over the last 5 min.", unit="reqps", decimals=1,
           th=steps((None, BLUE))), 4, 4)
L.add(stat("5xx share", [target(f'sum(rate({R}{{status_class="5xx"}}[15m])) / sum(rate({R}[15m]))', instant=True)],
           desc="Share of requests answered 5xx (by nginx or the backend) over 15 min.",
           unit="percentunit", decimals=2, th=steps((None, GREEN), (0.01, AMBER), (0.05, RED))), 4, 4)
L.add(stat("p95 latency", [target(p_latency(0.95, by="le", rng="15m").replace("sum by (le)", "sum"), instant=True)],
           desc="95th percentile of request time through the ingress, all sites, over 15 min (upper bound of the "
                "bucket it falls in, interpolated).", unit="s", decimals=2,
           th=steps((None, GREEN), (1, AMBER), (5, RED))), 4, 4)
L.add(stat("Errors logged / min", [target('sum(rate(pod_logs_lines_total{level=~"error|fatal"}[5m])) * 60', instant=True)],
           desc="error and fatal log lines per minute, every pod in the estate.", decimals=0,
           th=steps((None, GREEN), (60, AMBER), (600, RED))), 4, 4)
L.add(stat("JS errors, 1 h", [target("sum(o2_rum_site_js_errors)", instant=True)],
           desc="Browser JavaScript errors reported by real users (OpenObserve RUM) in the last hour.",
           decimals=0, th=steps((None, GREEN), (5, AMBER), (50, RED)), nov="0"), 4, 4)

L.row("Ingress")
L.add(timeseries("Requests per second by site", [target(f"topk(12, sum by (vhost) (rate({R}[5m])))", "{{vhost}}")],
                 desc="The 12 busiest virtual hosts.", unit="reqps", stack=True, decimals=2, calcs=("mean", "max"),
                 legend="table", placement="right"), 12, 9)
L.add(timeseries("5xx per second by site", [target(f'sum by (vhost) (rate({R}{{status_class="5xx"}}[5m])) > 0', "{{vhost}}")],
                 desc="Server errors by virtual host — the shape that hides a crash loop.", unit="reqps", decimals=3,
                 calcs=("mean", "max"), legend="table", placement="right"), 12, 9)
L.add(timeseries("Latency p50 / p95 / p99 — all sites", [
    target(p_latency(0.5, by="le").replace("sum by (le)", "sum"), "p50"),
    target(p_latency(0.95, by="le").replace("sum by (le)", "sum"), "p95", "B"),
    target(p_latency(0.99, by="le").replace("sum by (le)", "sum"), "p99", "C")],
    desc="Request time percentiles through the ingress (buckets 50 ms … 10 s; anything slower reads 10 s). "
         "WebSocket upgrades are left out: their time is the whole connection's lifetime.",
    unit="s", decimals=2, fill=0, calcs=("mean", "max")), 12, 8)
L.add(timeseries("Responses by class", [target(f"sum by (status_class) (rate({R}[5m]))", "{{status_class}}")],
                 desc="2xx/3xx/4xx/5xx per second. 4xx is mostly bots and expired sessions.", unit="reqps",
                 stack=True, decimals=2, calcs=("mean", "max")), 12, 8)
L.add(table("Per site, last 24 h", [
    target(f"sort_desc(sum by (vhost) (increase({R}[24h])))", ref="A", instant=True, fmt="table"),
    target(f'sum by (vhost) (increase({R}{{status_class="5xx"}}[24h]))', ref="B", instant=True, fmt="table"),
    target(f'sum by (vhost) (increase({R}{{status_class="4xx"}}[24h]))', ref="C", instant=True, fmt="table"),
    target(p_latency(0.95, rng="24h"), ref="D", instant=True, fmt="table")],
    desc="Volume, errors and p95 latency per virtual host over 24 h.",
    organize={"excludeByName": {"Time": True, "Time 1": True, "Time 2": True, "Time 3": True, "Time 4": True,
                                "le": True},
              "renameByName": {"Value #A": "requests", "Value #B": "5xx", "Value #C": "4xx", "Value #D": "p95 s"}},
    sort=[{"displayName": "requests", "desc": True}],
    overrides=[{"matcher": {"id": "byName", "options": "p95 s"}, "properties": [{"id": "decimals", "value": 2}]},
               {"matcher": {"id": "byRegexp", "options": "requests|5xx|4xx"},
                "properties": [{"id": "decimals", "value": 0}]}]), 24, 10)

L.row("Real users (RUM)")
L.add(table("Sites seen by real browsers", [
    target("sort_desc(o2_rum_site_views)", ref="A", instant=True, fmt="table"),
    target("o2_rum_site_sessions", ref="B", instant=True, fmt="table"),
    target("o2_rum_site_js_errors", ref="C", instant=True, fmt="table")],
    desc="Last hour, from the OpenObserve RUM SDK on the sites that load it.",
    organize={"excludeByName": {"Time": True, "Time 1": True, "Time 2": True, "Time 3": True, "__name__": True,
                                "__name__ 1": True, "__name__ 2": True, "__name__ 3": True},
              "renameByName": {"Value #A": "views", "Value #B": "sessions", "Value #C": "JS errors"}},
    sort=[{"displayName": "views", "desc": True}]), 10, 8)
L.add(table("Core Web Vitals, p75, last 24 h", [
    target("o2_rum_web_vitals_lcp_ms", ref="A", instant=True, fmt="table"),
    target("o2_rum_web_vitals_inp_ms", ref="B", instant=True, fmt="table"),
    target("o2_rum_web_vitals_cls", ref="C", instant=True, fmt="table"),
    target("o2_rum_web_vitals_fcp_ms", ref="D", instant=True, fmt="table"),
    target("o2_rum_web_vitals_views", ref="E", instant=True, fmt="table")],
    desc="Google's thresholds: LCP good < 2500 ms, INP good < 200 ms, CLS good < 0.1.",
    organize={"excludeByName": {**{f"Time {i}": True for i in range(1, 6)}, **{f"__name__ {i}": True for i in range(1, 6)},
                                "Time": True, "__name__": True},
              "renameByName": {"Value #A": "LCP ms", "Value #B": "INP ms", "Value #C": "CLS", "Value #D": "FCP ms",
                               "Value #E": "views"}},
    sort=[{"displayName": "views", "desc": True}],
    overrides=[{"matcher": {"id": "byName", "options": "LCP ms"},
                "properties": [{"id": "decimals", "value": 0},
                               {"id": "thresholds", "value": steps((None, GREEN), (2500, AMBER), (4000, RED))},
                               {"id": "custom.cellOptions", "value": {"type": "color-text"}}]},
               {"matcher": {"id": "byName", "options": "INP ms"},
                "properties": [{"id": "decimals", "value": 0},
                               {"id": "thresholds", "value": steps((None, GREEN), (200, AMBER), (500, RED))},
                               {"id": "custom.cellOptions", "value": {"type": "color-text"}}]},
               {"matcher": {"id": "byName", "options": "CLS"},
                "properties": [{"id": "decimals", "value": 3},
                               {"id": "thresholds", "value": steps((None, GREEN), (0.1, AMBER), (0.25, RED))},
                               {"id": "custom.cellOptions", "value": {"type": "color-text"}}]}]), 14, 8)

L.row("Estate logs — errors by workload")
L.add(timeseries("Error and warning lines per minute — every pod", [
    target('sum(rate(pod_logs_lines_total{level=~"error|fatal"}[5m])) * 60', "error + fatal"),
    target('sum(rate(pod_logs_lines_total{level="warn"}[5m])) * 60', "warn", "B")],
    desc="Log lines at error/fatal and warn level, per minute, the whole estate.", decimals=0,
    calcs=("mean", "max"), fill=0,
    overrides=[{"matcher": {"id": "byName", "options": "error + fatal"},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]},
               {"matcher": {"id": "byName", "options": "warn"},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]}]), 12, 8)
L.add(timeseries("Log volume per minute by namespace — top 10", [
    target("topk(10, sum by (k8s_namespace) (rate(pod_logs_lines_total[5m])) * 60)", "{{k8s_namespace}}")],
    desc="All levels. A namespace that suddenly logs 10× is worth a look even if it says 'info'.",
    decimals=0, calcs=("mean", "max"), legend="table", placement="right"), 12, 8)
for title, lv, desc in (("Top ERROR workloads, last 24 h", "error|fatal",
                         "Workloads logging error/fatal lines. The single events are in OpenObserve pod_logs."),
                        ("Top WARN workloads, last 24 h", "warn", "Workloads logging warnings.")):
    L.add(table(title, [target(f'topk(25, sum by (k8s_namespace, workload) '
                               f'(increase(pod_logs_lines_total{{level=~"{lv}"}}[24h])) > 0)',
                               instant=True, fmt="table")], desc=desc,
                organize={"excludeByName": {"Time": True},
                          "renameByName": {"k8s_namespace": "namespace", "Value": "lines"}},
                sort=[{"displayName": "lines", "desc": True}],
                overrides=[{"matcher": {"id": "byName", "options": "lines"},
                            "properties": [{"id": "decimals", "value": 0}]}]), 12, 10)
L.add(stat("DATA QUALITY — lines no service could be named for, 1 h",
           [target('sum(increase(pod_logs_lines_total{attributed="no"}[1h])) or vector(0)', instant=True)],
           desc="Lines the pod_logs parse could not attribute to a service (service_name empty). Must stay 0: "
                "anything else means a shipper or parser change broke attribution. Lines without a namespace "
                "are normal (kubelet/journald) and are counted under namespace '(none)'.",
           decimals=0, th=steps((None, GREEN), (1, RED))), 24, 3)

d = dashboard("sites", "Sites and ingress — is every public site answering, fast, without errors?", L.panels,
              "Blackbox probes, the ingress access log (Cribl rollup), real-user monitoring (OpenObserve RUM via "
              "openobserve/vm-exporter) and log-line error counts per workload (Cribl rollup). Replaces the "
              "OpenObserve dashboards 'Sites at a glance', 'Ingress & RUM' and 'Estate logs'. The individual "
              "requests and log lines stay in OpenObserve.", ["mdapi", "sites", "ingress", "logs"],
              time="now-24h", refresh="1m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
