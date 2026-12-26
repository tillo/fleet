"""Every scrape job f/probe/grafana_dashboard_health listed as uncovered on 2026-12-26 is read
by a dashboard (infra-m08j4.7).

The probe counts a job as covered when a dashboard reads at least one of the job's own metrics
(anything but up/scrape_*/go_*/process_*/promhttp_*/*_build_info). The names below were
measured in VictoriaMetrics per job; a panel that drops its job's last metric re-opens the gap
here, before the probe sees it six hours after the merge.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHES = ROOT / "monitoring-grafana/dashboards"

## job -> a sample of its own metric names (measured 2026-12-26, count by (__name__) ({job=...}))
JOB_METRICS = {
    "bootstrap/gitlab-sidekiq-cron": {"gitlab_sli_sidekiq_execution_total"},
    "eg-edge/edge-proxy": {"envoy_http_downstream_rq_xx", "envoy_cluster_upstream_rq_xx",
                           "envoy_http_downstream_cx_active", "envoy_server_live"},
    "external-dns": {"external_dns_controller_last_sync_timestamp_seconds", "external_dns_registry_records",
                     "external_dns_registry_errors_total", "external_dns_source_errors_total"},
    "gitlab-gitlab-exporter": {"sidekiq_queue_size", "sidekiq_jobs_dead_size", "sidekiq_jobs_retry_size",
                               "sidekiq_queue_latency_seconds"},
    "goldpinger/goldpinger": {"goldpinger_nodes_health_total", "goldpinger_peers_loss_pct",
                              "goldpinger_peers_response_time_s_bucket"},
    "kyverno-background-controller-metrics": {"kyverno_controller_reconcile_total", "kyverno_updaterequest_total"},
    "kyverno-cleanup-controller-metrics": {"kyverno_controller_reconcile_total"},
    "kyverno-reports-controller-metrics": {"kyverno_controller_reconcile_total",
                                           "kyverno_validating_policy_results_total",
                                           "kyverno_image_validating_policy_results_total"},
    "ntfy-relay": {"ntfy_relay_ntfy_up", "ntfy_relay_notifications_total", "ntfy_relay_gate_errors_total"},
    "openfga": {"openfga_request_duration_ms_count", "openfga_request_duration_ms_bucket"},
    "policy-reporter": {"policy_report_result"},
    "pushgateway": {"pushgateway_http_requests_total", "pushgateway_http_push_duration_seconds"},
    "rancher-logging-root-fluentbit-monitor": {"fluentbit_input_records_total", "fluentbit_output_proc_records_total",
                                               "fluentbit_output_errors_total",
                                               "fluentbit_output_dropped_records_total"},
    "rancher-logging-root-fluentd-metrics": {"fluentd_output_status_buffer_queue_length",
                                             "fluentd_output_status_buffer_total_bytes",
                                             "fluentd_output_status_retry_count",
                                             "fluentd_output_status_num_errors"},
    "rancher-monitoring-operator": {"prometheus_operator_reconcile_errors_total",
                                    "prometheus_operator_workqueue_depth", "prometheus_operator_ready"},
    ## scraped since 2026-12-26 (16be0c75, 63c09329)
    "bootstrap/gitlab-bootstrap-runner": {"gitlab_runner_jobs", "gitlab_runner_failed_jobs_total"},
    "metallb-system/metallb-controller": {"metallb_allocator_addresses_in_use_total",
                                          "metallb_allocator_addresses_total"},
    "zot/zot": {"zot_http_requests_total", "zot_http_method_latency_seconds_bucket",
                "zot_scheduler_tasksqueue_length", "zot_gc_deleted_total"},
}


def names_read_by_dashboards():
    names = set()
    for f in DASHES.glob("*/*.json"):
        names |= set(re.findall(r"\b[a-z_][a-z0-9_]*\b", f.read_text()))
    return names


class PlatformServicesBoardReadsEveryScrapeJob(unittest.TestCase):
    def test_every_listed_job_has_a_metric_on_a_dashboard(self):
        read = names_read_by_dashboards()
        uncovered = sorted(job for job, metrics in JOB_METRICS.items() if not metrics & read)
        self.assertEqual(uncovered, [])


if __name__ == "__main__":
    unittest.main()
