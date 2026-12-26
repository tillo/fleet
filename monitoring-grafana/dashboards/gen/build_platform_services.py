"""Platform services — the scraped services that had no board.  uid platform-services, folder Platform.

infra-m08j4.7: f/probe/grafana_dashboard_health listed 16 scrape jobs whose own metrics no dashboard
read. One row per service, each with the numbers that say whether it is doing its job.
Measured 2026-12-26 (instant values / 5-min rates):
  zot          ~0.8 GET/s + ~0.8 HEAD/s, p95 latency ~50 ms per method, scheduler queue 0, GC deleted 0/h
  GitLab       Sidekiq queues 0, retry set 0, dead set 7585 (the 10 k-capped graveyard: trend, not level),
               queue latency 0 s; sidekiq-cron SLI ~5 workers, a few per hour
  external-dns last sync ~150 s ago (interval 1 m + work), 99 owned records (96 A), 0 errors
  goldpinger   4 healthy peers per node; one quarto -> pod path at 100 % loss; peer p95 ~5 ms
  Kyverno      reports controller ~10 reconciles/s, background ~0, cleanup ~0.01;
               validating results pass 2.5/s, fail 0.75/s, skip 0.5/s; image results error 0.003/s
  PolicyReport 447 fail results (audit-mode findings)
  ntfy-relay   up 1, ~4 notifications/h, 0 gate errors
  OpenFGA      ~0.1 req/s
  Pushgateway  push ~0.3/s, all 200
  fluent-bit   ~795 records/s in = out, 0 errors, 0 dropped
  fluentd      buffer queue 0, ~17 MB buffered, retry_count 424 (cumulative per output)
  prom-operator ready 1, reconcile errors 0, workqueue depth 0
  MetalLB      prod-pool 27 of 59, split-horizon 1 of 1; bootstrap runner 177 jobs/24 h, 16 system + 3 script failures
  eg-edge      https-10443 ~0.65 req/s, 4xx ~0.1/s, 15 active downstream connections, 3 live Envoys
"""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, bargauge, dashboard, hourly, stat, steps, target, targets, timeseries,
                vmap)

UP = vmap({0: ("DOWN", RED), 1: ("UP", GREEN)})
L = Layout()


def ok_stat(title, expr, desc, th, unit=None, decimals=0, nov=None, mappings=None):
    return L.add(stat(title, [target(expr, instant=True)], desc=desc, unit=unit, decimals=decimals,
                      th=th, nov=nov, mappings=mappings), 4, 4)


def ts(title, pairs, desc, unit=None, w=12, h=8, stack=False, decimals=None, calcs=("lastNotNull", "max")):
    return L.add(timeseries(title, targets(*pairs), desc=desc, unit=unit, stack=stack, decimals=decimals,
                            calcs=calcs), w, h)


L.row("zot registry")
ok_stat("zot scheduler queue", "sum(zot_scheduler_tasksqueue_length)",
        "Tasks waiting for a zot scheduler worker (scrub, GC, sync). A queue that does not drain means the "
        "workers are stuck or starved.", steps((None, GREEN), (10, AMBER), (100, RED)))
ok_stat("zot GC deleted, 24 h", "sum(increase(zot_gc_deleted_total[24h]))",
        "Blobs and manifests garbage collection removed in the last 24 h.", steps((None, BLUE)))
ts("zot requests by method", [("sum by (method) (rate(zot_http_requests_total[5m]))", "{{method}}")],
   "Registry API requests per second. Pulls are GET (blobs, manifests) and HEAD (existence checks).",
   unit="reqps", w=8, decimals=2)
ts("zot p95 latency by method",
   [("histogram_quantile(0.95, sum by (le, method) (rate(zot_http_method_latency_seconds_bucket[5m])))",
     "{{method}}")],
   "95th percentile response time per HTTP method.", unit="s", w=8, decimals=3)

L.row("GitLab Sidekiq")
ok_stat("Sidekiq queued", "sum(sidekiq_queue_size)",
        "Jobs waiting in every Sidekiq queue. Normally 0: jobs are picked up within seconds.",
        steps((None, GREEN), (100, AMBER), (1000, RED)))
ok_stat("Sidekiq retry set", "max(sidekiq_jobs_retry_size)",
        "Jobs that failed and wait for an automatic retry.", steps((None, GREEN), (50, AMBER), (500, RED)))
ok_stat("Sidekiq queue latency", "max(sidekiq_queue_latency_seconds)",
        "Age of the oldest job in the slowest queue.", steps((None, GREEN), (60, AMBER), (600, RED)),
        unit="s")
ok_stat("Sidekiq dead set", "max(sidekiq_jobs_dead_size)",
        "Jobs that exhausted their retries. Sidekiq caps the set at 10 000 and prunes after 6 months, so "
        "read the growth on the graph, not the level.", steps((None, BLUE)))
ts("Sidekiq queue size and dead set",
   [("sum by (queue) (sidekiq_queue_size)", "queued {{queue}}"), ("max(sidekiq_jobs_dead_size)", "dead set"),
    ("max(sidekiq_jobs_retry_size)", "retry set")],
   "Queue sizes over time. A rising dead set means jobs are failing for good.", w=12, decimals=0)
L.add(hourly(timeseries("sidekiq-cron executions per hour",
                        targets(("sum by (worker) (increase(gitlab_sli_sidekiq_execution_total[1h]))",
                                 "{{worker}}")),
                        desc="Cron worker executions per hour (GitLab SLI counter on the sidekiq-cron pod).",
                        draw="bars", stack=True, decimals=0, calcs=("sum",))), 12, 8)

L.row("external-dns")
ok_stat("Since last sync", "time() - max(external_dns_controller_last_sync_timestamp_seconds)",
        "Seconds since external-dns last synced its records with the provider. It syncs every minute; "
        "past 10 min the records no longer follow the cluster.", steps((None, GREEN), (300, AMBER), (600, RED)),
        unit="s")
ok_stat("Owned records", "sum(external_dns_registry_records)",
        "DNS records external-dns owns in the provider, all types.", steps((None, BLUE)))
ok_stat("Errors, 1 h",
        "sum(increase(external_dns_registry_errors_total[1h])) + sum(increase(external_dns_source_errors_total[1h]))",
        "Registry (provider) and source (Kubernetes) errors in the last hour.", steps((None, GREEN), (1, RED)))
ts("Owned records by type", [("sum by (record_type) (external_dns_registry_records)", "{{record_type}}")],
   "Records external-dns owns, per type.", w=12, h=4, decimals=0)

L.row("Pod network (goldpinger)")
ok_stat("Unhealthy peer reports", 'sum(goldpinger_nodes_health_total{status="unhealthy"})',
        "Peers that each goldpinger pod failed to reach on its last round, summed over every node.",
        steps((None, GREEN), (1, RED)))
ok_stat("Worst peer loss", "max(goldpinger_peers_loss_pct)",
        "Highest packet loss from any node to any peer pod, in percent.",
        steps((None, GREEN), (5, AMBER), (50, RED)), unit="percent")
ts("Peer loss by path", [("max by (goldpinger_instance, pod_ip) (goldpinger_peers_loss_pct) > 0",
                          "{{goldpinger_instance}} -> {{pod_ip}}")],
   "Paths with any loss. Empty when every node reaches every peer.", unit="percent", w=8, decimals=0)
L.panels[-1]["fieldConfig"]["defaults"]["noValue"] = "no loss"
ts("Peer response time p95",
   [("histogram_quantile(0.95, sum by (le, goldpinger_instance) (rate(goldpinger_peers_response_time_s_bucket[5m])))",
     "from {{goldpinger_instance}}")],
   "95th percentile HTTP round trip from each node's goldpinger to its peers.", unit="s", w=8, decimals=3)

L.row("Kyverno")
ts("Reconciles by controller", [("sum by (job) (rate(kyverno_controller_reconcile_total[5m]))", "{{job}}")],
   "Reconcile rate of every Kyverno controller (admission, background, cleanup, reports).", unit="ops",
   w=8, decimals=2)
ts("Policy results", [("sum by (result) (rate(kyverno_validating_policy_results_total[1h]))", "validating {{result}}"),
                      ("sum by (result) (rate(kyverno_image_validating_policy_results_total[1h]))",
                       "image {{result}}")],
   "ValidatingPolicy and ImageValidatingPolicy evaluations per second, by result. An image 'error' is a "
   "signature check that could not run.", unit="ops", w=8, decimals=3)
ts("Background update requests and PolicyReport results",
   [("sum by (resource_namespace) (rate(kyverno_updaterequest_total[1h]))",
     "update requests {{resource_namespace}}"),
    ("sum by (status) (policy_report_result)", "reports {{status}}")],
   "Background-controller update requests per second, and the PolicyReport results policy-reporter "
   "counts (audit findings, by status).", w=8, decimals=0)

L.row("Notifications and authorization")
ok_stat("ntfy upstream", "min(ntfy_relay_ntfy_up)",
        "1 = ntfy-relay reaches ntfy. 0 = notifications are not delivered.", steps((None, RED), (1, GREEN)),
        mappings=UP, nov="no data")
ok_stat("ntfy gate errors, 24 h", "sum(increase(ntfy_relay_gate_errors_total[24h]))",
        "Requests the relay's gate refused or failed in the last 24 h.", steps((None, GREEN), (1, AMBER)))
L.add(hourly(timeseries("ntfy notifications per hour",
                        targets(("sum(increase(ntfy_relay_notifications_total[1h]))", "notifications")),
                        desc="Notifications relayed to ntfy per hour.", draw="bars", decimals=0,
                        calcs=("sum",))), 8, 4)
ts("OpenFGA requests", [("sum by (grpc_method) (rate(openfga_request_duration_ms_count[5m]))", "{{grpc_method}}")],
   "Authorization API requests per second, by method.", unit="reqps", w=4, h=4, decimals=2)
ts("OpenFGA p95", [("histogram_quantile(0.95, sum by (le) (rate(openfga_request_duration_ms_bucket[5m])))", "p95")],
   "95th percentile request duration.", unit="ms", w=4, h=4, decimals=0)

L.row("Log pipeline (rancher-logging)")
ok_stat("fluent-bit dropped, 1 h", "sum(increase(fluentbit_output_dropped_records_total[1h]))",
        "Records fluent-bit gave up on after its retries. Each one is a lost log line.",
        steps((None, GREEN), (1, RED)))
ok_stat("fluent-bit output errors, 1 h", "sum(increase(fluentbit_output_errors_total[1h]))",
        "Failed flushes to fluentd in the last hour. They are retried; see dropped for the lost ones.",
        steps((None, GREEN), (1, AMBER), (100, RED)))
ok_stat("fluentd buffer queue", "sum(fluentd_output_status_buffer_queue_length)",
        "Chunks waiting to be flushed to the outputs. A growing queue means an output is not keeping up.",
        steps((None, GREEN), (10, AMBER), (100, RED)))
ok_stat("fluentd errors, 1 h", "sum(increase(fluentd_output_status_num_errors[1h]))",
        "Output write errors in fluentd in the last hour.", steps((None, GREEN), (1, AMBER), (100, RED)))
ts("fluent-bit records in and out", [("sum(rate(fluentbit_input_records_total[5m]))", "in"),
                                     ("sum(rate(fluentbit_output_proc_records_total[5m]))", "out")],
   "Log records per second read by fluent-bit and forwarded to fluentd. In and out track each other.",
   unit="cps", w=12, decimals=0)
ts("fluentd buffer", [("sum(fluentd_output_status_buffer_total_bytes)", "buffered bytes"),
                      ("sum(rate(fluentd_output_status_retry_count[5m])) * 300", "retries per 5 min")],
   "Bytes held in fluentd output buffers, and output retries. retry_count is a per-output counter.",
   w=12, decimals=0)

L.row("Monitoring plumbing")
ok_stat("prometheus-operator ready", "min(prometheus_operator_ready)",
        "1 = the rancher-monitoring prometheus-operator is ready.", steps((None, RED), (1, GREEN)),
        mappings=UP, nov="no data")
ok_stat("Operator reconcile errors, 1 h", "sum(increase(prometheus_operator_reconcile_errors_total[1h]))",
        "Failed reconciles of monitoring resources in the last hour.", steps((None, GREEN), (1, AMBER), (10, RED)))
ok_stat("Operator workqueue", "sum(prometheus_operator_workqueue_depth)",
        "Objects waiting for the operator.", steps((None, GREEN), (10, AMBER), (100, RED)))
ts("Pushgateway requests", [('sum by (handler, code) (rate(pushgateway_http_requests_total{handler=~"push|delete"}[5m]))',
                             "{{handler}} {{code}}")],
   "Pushes and deletes per second, by status code. A non-200 code is a writer losing its result.",
   unit="reqps", w=6, h=4, decimals=2)
ts("Pushgateway push p90", [('max(pushgateway_http_push_duration_seconds{quantile="0.9"})', "p90")],
   "90th percentile push duration (the summary exports 0.1, 0.5 and 0.9).", unit="s", w=6, h=4, decimals=3)

L.row("Load balancer pools and the bootstrap runner")
L.add(bargauge("MetalLB pool usage",
               [target("sum by (pool) (metallb_allocator_addresses_in_use_total) / "
                       "sum by (pool) (metallb_allocator_addresses_total)", "{{pool}}", instant=True)],
               desc="Share of each MetalLB pool's addresses handed to Services. split-horizon is 1 of 1 by "
                    "design; MetalLBPoolNearlyExhausted pages above 85 % on the larger pools.",
               unit="percentunit", th=steps((None, GREEN), (0.75, AMBER), (0.85, RED)), mx=1, decimals=0), 8, 4)
ts("MetalLB addresses in use", [("sum by (pool) (metallb_allocator_addresses_in_use_total)", "{{pool}} in use"),
                                ("sum by (pool) (metallb_allocator_addresses_total)", "{{pool}} total")],
   "Addresses allocated per pool against its size.", w=8, h=4, decimals=0)
ts("Bootstrap runner jobs", [('sum by (state) (gitlab_runner_jobs{job="bootstrap/gitlab-bootstrap-runner"})',
                              "{{state}}"),
                             ('max(gitlab_runner_concurrent{job="bootstrap/gitlab-bootstrap-runner"})', "concurrent")],
   "Jobs on the in-cluster bootstrap runner by state, against its concurrency limit.", w=4, h=4, decimals=0)
L.add(hourly(timeseries("Bootstrap runner failures per hour",
                        targets(('sum by (failure_reason) (increase(gitlab_runner_failed_jobs_total'
                                 '{job="bootstrap/gitlab-bootstrap-runner"}[1h]))', "{{failure_reason}}")),
                        desc="Failed jobs per hour by reason. runner_system_failure is the runner or the cluster; "
                             "script_failure is the job itself.", draw="bars", stack=True, decimals=0,
                        calcs=("sum",))), 4, 4)

L.row("Edge proxy (Envoy Gateway eg-edge)")
ok_stat("Live Envoys", 'sum(envoy_server_live{job="eg-edge/edge-proxy"})',
        "Edge Envoy pods reporting live.", steps((None, RED), (2, AMBER), (3, GREEN)))
ok_stat("Active client connections", 'sum(envoy_http_downstream_cx_active{job="eg-edge/edge-proxy", '
                                      'envoy_http_conn_manager_prefix=~"https?-.*"})',
        "Open downstream connections on the public listeners.", steps((None, BLUE)))
ts("Edge responses by class",
   [('sum by (envoy_http_conn_manager_prefix, envoy_response_code_class) (rate(envoy_http_downstream_rq_xx'
     '{job="eg-edge/edge-proxy", envoy_http_conn_manager_prefix=~"https?-.*"}[5m]))',
     "{{envoy_http_conn_manager_prefix}} {{envoy_response_code_class}}xx")],
   "Responses per second on the public listeners, by status class.", unit="reqps", w=8, decimals=2)
ts("Upstream responses by class",
   [('sum by (envoy_response_code_class) (rate(envoy_cluster_upstream_rq_xx{job="eg-edge/edge-proxy"}[5m]))',
     "{{envoy_response_code_class}}xx")],
   "Responses Envoy received from the backends, by status class.", unit="reqps", w=8, decimals=2)

d = dashboard("platform-services", "Platform services — registry, Sidekiq, DNS, mesh, policy, logs", L.panels,
              "The scraped services that had no board of their own (infra-m08j4.7): zot, GitLab Sidekiq, "
              "external-dns, goldpinger, Kyverno, ntfy-relay, OpenFGA, the rancher-logging pipeline, "
              "prometheus-operator, Pushgateway, MetalLB pools, the bootstrap runner and the eg-edge Envoys.",
              ["mdapi", "platform"], time="now-24h", refresh="1m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
