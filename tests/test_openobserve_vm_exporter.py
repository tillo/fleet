"""openobserve/vm-exporter: OpenObserve SQL -> VictoriaMetrics gauges (infra-4b4ei.1).

The code under test is the ConfigMap the CronJob mounts (script.yml), not a copy.

The exporter runs each configured OpenObserve SQL over its window and turns the result
rows into Prometheus text for vmauth's /api/v1/import/prometheus. What a user of the
metrics sees, and what these tests pin:
  * each value column of a query becomes one gauge o2_<query>_<column>, one sample per row,
    labelled by the query's label columns;
  * label values are escaped, cut to a bounded length, and a NULL label reads "";
  * a NULL or non-numeric value is skipped, never written as 0 (0 would be a lie on a
    dashboard);
  * a query whose rows exceed its max_series is truncated to max_series and flagged, so
    cardinality cannot run away;
  * every query reports o2_exporter_query_success / _rows / _duration_seconds, and a failed
    query never stops the others;
  * the config is validated where it enters: names, label/value column sets, LIMIT
    present and <= max_series, window bounds.
"""

from __future__ import annotations

import json
import unittest

import yaml

import sys
import types

import fleetlib

SCRIPT = "openobserve/vm-exporter/script.yml"


def _cm():
    return next(d for d in fleetlib.load_docs(SCRIPT) if d)


def _load():
    mod = types.ModuleType("o2_vm_exporter")
    sys.modules[mod.__name__] = mod  # dataclasses resolve their module through sys.modules
    exec(compile(_cm()["data"]["exporter.py"], "exporter.py", "exec"), mod.__dict__)
    return mod


ex = _load()

CFG = {
    "queries": [
        {
            "name": "ingress_vhost",
            "help": "ingress requests per vhost",
            "window": "5m",
            "max_series": 50,
            "labels": ["vhost"],
            "values": ["requests", "errors_5xx"],
            "sql": 'SELECT vhost, count(*) AS requests, 0 AS errors_5xx FROM "ingress_access" GROUP BY vhost LIMIT 50',
        }
    ]
}


class ConfigIsValidatedAtTheBoundary(unittest.TestCase):
    def test_a_good_config_parses(self):
        qs = ex.parse_config(CFG)
        self.assertEqual([q.name for q in qs], ["ingress_vhost"])
        self.assertEqual(qs[0].window_s, 300)

    def bad(self, **change):
        q = dict(CFG["queries"][0], **change)
        with self.assertRaises(ValueError):
            ex.parse_config({"queries": [q]})

    def test_name_must_be_a_metric_token(self):
        self.bad(name="Ingress-Vhost")

    def test_sql_needs_a_limit(self):
        self.bad(sql='SELECT vhost, count(*) AS requests FROM "x" GROUP BY vhost')

    def test_limit_may_not_exceed_max_series(self):
        self.bad(sql='SELECT vhost, count(*) AS requests FROM "x" GROUP BY vhost LIMIT 51')

    def test_window_is_bounded(self):
        self.bad(window="91d")
        self.bad(window="soon")

    def test_values_are_required_and_disjoint_from_labels(self):
        self.bad(values=[])
        self.bad(values=["vhost"])

    def test_duplicate_names_are_refused(self):
        with self.assertRaises(ValueError):
            ex.parse_config({"queries": [CFG["queries"][0], CFG["queries"][0]]})

    def test_windows_parse(self):
        self.assertEqual(ex.parse_window("90s"), 90)
        self.assertEqual(ex.parse_window("1h"), 3600)
        self.assertEqual(ex.parse_window("90d"), 90 * 86400)
        with self.assertRaises(ValueError):
            ex.parse_window("91d")


class RowsBecomeGauges(unittest.TestCase):
    def setUp(self):
        self.q = ex.parse_config(CFG)[0]

    def test_each_value_column_is_one_gauge_per_row(self):
        rows = [{"vhost": "a.ch", "requests": 10, "errors_5xx": 1},
                {"vhost": "b.ch", "requests": 3, "errors_5xx": 0}]
        samples, truncated = ex.rows_to_samples(self.q, rows)
        self.assertFalse(truncated)
        self.assertIn(("o2_ingress_vhost_requests", {"vhost": "a.ch"}, 10.0), samples)
        self.assertIn(("o2_ingress_vhost_errors_5xx", {"vhost": "b.ch"}, 0.0), samples)
        self.assertEqual(len(samples), 4)

    def test_null_or_text_value_is_skipped_not_zeroed(self):
        rows = [{"vhost": "a.ch", "requests": None, "errors_5xx": "n/a"}]
        samples, _ = ex.rows_to_samples(self.q, rows)
        self.assertEqual(samples, [])

    def test_numeric_strings_count(self):
        samples, _ = ex.rows_to_samples(self.q, [{"vhost": "a", "requests": "7.5", "errors_5xx": 2}])
        self.assertIn(("o2_ingress_vhost_requests", {"vhost": "a"}, 7.5), samples)

    def test_null_label_is_empty_and_long_label_is_cut(self):
        rows = [{"vhost": None, "requests": 1, "errors_5xx": 0},
                {"vhost": "x" * 500, "requests": 2, "errors_5xx": 0}]
        samples, _ = ex.rows_to_samples(self.q, rows)
        labels = [s[1]["vhost"] for s in samples if s[0].endswith("requests")]
        self.assertEqual(labels[0], "")
        self.assertEqual(len(labels[1]), ex.MAX_LABEL_LEN)

    def test_rows_beyond_max_series_are_dropped_and_flagged(self):
        rows = [{"vhost": str(i), "requests": i, "errors_5xx": 0} for i in range(60)]
        samples, truncated = ex.rows_to_samples(self.q, rows)
        self.assertTrue(truncated)
        self.assertEqual(len({s[1]["vhost"] for s in samples}), 50)


class PrometheusText(unittest.TestCase):
    def test_escaping_and_format(self):
        text = ex.to_prometheus_text([("m", {"a": 'x"y\\z\nw'}, 1.5), ("n", {}, 2.0)])
        self.assertIn('m{a="x\\"y\\\\z\\nw"} 1.5\n', text)
        self.assertIn("n 2\n", text)

    def test_labels_are_sorted_for_stable_series(self):
        text = ex.to_prometheus_text([("m", {"b": "2", "a": "1"}, 1.0)])
        self.assertEqual(text, 'm{a="1",b="2"} 1\n')


class OneQueryFailingDoesNotStopTheRest(unittest.TestCase):
    def test_run_all_reports_each_query(self):
        cfg = {"queries": [CFG["queries"][0], dict(CFG["queries"][0], name="second")]}
        qs = ex.parse_config(cfg)

        def search(sql, start_us, end_us):
            if "second" in calls:
                raise RuntimeError("HTTP 500")
            calls.append("second")
            self.assertEqual(end_us - start_us, 300 * 10**6)
            return [{"vhost": "a", "requests": 1, "errors_5xx": 0}]

        calls: list[str] = []
        samples = ex.run_all(qs, search, now_us=10**15, clock=iter([0.0, 0.25, 1.0, 1.5]).__next__)
        ok = {s[1]["query"]: s[2] for s in samples if s[0] == "o2_exporter_query_success"}
        self.assertEqual(ok, {"ingress_vhost": 1.0, "second": 0.0})
        rows = {s[1]["query"]: s[2] for s in samples if s[0] == "o2_exporter_query_rows"}
        self.assertEqual(rows, {"ingress_vhost": 1.0})
        dur = {s[1]["query"]: s[2] for s in samples if s[0] == "o2_exporter_query_duration_seconds"}
        self.assertEqual(dur, {"ingress_vhost": 0.25, "second": 0.5})
        self.assertIn(("o2_ingress_vhost_requests", {"vhost": "a"}, 1.0), samples)
        trunc = {s[1]["query"]: s[2] for s in samples if s[0] == "o2_exporter_query_truncated"}
        self.assertEqual(trunc, {"ingress_vhost": 0.0})

    def test_last_run_timestamp_is_reported(self):
        qs = ex.parse_config(CFG)
        samples = ex.run_all(qs, lambda *a: [], now_us=5 * 10**6, clock=iter([0.0, 0.0]).__next__)
        self.assertIn(("o2_exporter_last_run_timestamp_seconds", {}, 5.0), samples)


BUNDLE = "openobserve/vm-exporter/"


def _doc(name, kind):
    return next(d for d in fleetlib.load_docs(BUNDLE + name) if d and d["kind"] == kind)


class Manifests(unittest.TestCase):
    """The job runs the mounted code, with its own credentials, and can reach nothing else."""

    def setUp(self):
        self.cj = _doc("cronjob.yml", "CronJob")
        self.pod = self.cj["spec"]["jobTemplate"]["spec"]["template"]
        self.c = self.pod["spec"]["containers"][0]

    def test_runs_the_mounted_exporter_with_the_json_queries(self):
        self.assertEqual(self.c["command"], ["python3", "/script/exporter.py"])
        env = {e["name"]: e.get("value") for e in self.c["env"]}
        self.assertEqual(env["CONFIG"], "/script/queries.json")
        vol = next(v for v in self.pod["spec"]["volumes"] if v["name"] == "script")
        self.assertEqual(vol["configMap"]["name"], _cm()["metadata"]["name"])

    def test_writes_only_through_the_vmauth_import_path_as_its_own_user(self):
        env = {e["name"]: e for e in self.c["env"]}
        self.assertEqual(env["VM_IMPORT_URL"]["value"],
                         "http://vmauth-vmsingle.monitoring.svc.cluster.local:8427/api/v1/import/prometheus")
        self.assertEqual(env["VM_USER"]["value"], "o2-exporter")
        self.assertEqual(env["VM_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"], "vmauth-o2-exporter")

    def test_one_run_at_a_time_and_it_cannot_outlive_its_slot(self):
        spec = self.cj["spec"]
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")
        self.assertLessEqual(spec["jobTemplate"]["spec"]["activeDeadlineSeconds"], 300)

    def test_pod_is_locked_down(self):
        sc = self.c["securityContext"]
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertIs(self.pod["spec"]["automountServiceAccountToken"], False)

    def test_egress_allows_o2_vmauth_and_dns_then_denies(self):
        np = _doc("netpol.yml", "NetworkPolicy")["spec"]
        self.assertEqual(np["selector"], 'app.kubernetes.io/name == "openobserve-vm-exporter"')
        self.assertEqual(self.pod["metadata"]["labels"]["app.kubernetes.io/name"], "openobserve-vm-exporter")
        rules = np["egress"]
        self.assertEqual(rules[-1], {"action": "Deny"})
        ports = sorted(p for r in rules[:-1] for p in r["destination"]["ports"])
        self.assertEqual(ports, [53, 53, 5080, 8427])
        vm = next(r for r in rules if 8427 in r["destination"].get("ports", []))
        self.assertIn('app.kubernetes.io/instance == "vmsingle"', vm["destination"]["selector"])

    def test_secrets_come_from_the_namespace_store(self):
        for d in fleetlib.load_docs(BUNDLE + "secrets-es.yml"):
            if d:
                self.assertEqual(d["spec"]["secretStoreRef"], {"kind": "SecretStore", "name": "akeyless"})


def render() -> None:
    """Rewrite queries.json in script.yml from its queries.yaml (keeps the file's layout)."""
    import yaml as y
    path = fleetlib.repo_root() / SCRIPT
    text = path.read_text()
    cm = _cm()
    new = json.dumps(y.safe_load(cm["data"]["queries.yaml"]), indent=1, ensure_ascii=False) + "\n"
    old_block = "  queries.json: |\n" + "".join("    " + ln if ln.strip() else ln
                                               for ln in cm["data"]["queries.json"].splitlines(True))
    new_block = "  queries.json: |\n" + "".join("    " + ln if ln.strip() else ln for ln in new.splitlines(True))
    assert old_block in text, "queries.json block not found where expected"
    path.write_text(text.replace(old_block, new_block))


if __name__ == "__main__":
    if "--render" in sys.argv:
        render()
    else:
        unittest.main()


class MainRunsEndToEnd(unittest.TestCase):
    """main() with the network replaced: what goes to O2 and what reaches vmauth."""

    def test_queries_o2_and_imports_the_text(self):
        import io, os, tempfile, contextlib, base64 as b64
        posted = []

        class Resp(io.BytesIO):
            status = 204

        def post(url, body, headers, timeout):
            posted.append((url, body, headers))
            if "_search" in url:
                return Resp(json.dumps({"hits": [{"vhost": "a.ch", "requests": 4, "errors_5xx": 1}]}).encode())
            return Resp(b"")

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(CFG, f)
        env = {"CONFIG": f.name, "O2_URL": "http://o2/", "O2_USER": "u", "O2_TOKEN": "t",
               "VM_IMPORT_URL": "http://vm/api/v1/import/prometheus", "VM_USER": "w", "VM_PASSWORD": "p"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ex.main(env, post, now=lambda: 1000.0), 0)
        os.unlink(f.name)
        search_url, search_body, search_hdr = posted[0]
        self.assertEqual(search_url, "http://o2/api/default/_search?type=logs")
        q = json.loads(search_body)["query"]
        self.assertEqual((q["start_time"], q["end_time"], q["size"]), (700 * 10**6, 1000 * 10**6, 50))
        self.assertEqual(search_hdr["Authorization"], "Basic " + b64.b64encode(b"u:t").decode())
        vm_url, vm_body, vm_hdr = posted[1]
        self.assertEqual(vm_url, "http://vm/api/v1/import/prometheus")
        self.assertIn(b'o2_ingress_vhost_requests{vhost="a.ch"} 4\n', vm_body)
        self.assertEqual(vm_hdr["Authorization"], "Basic " + b64.b64encode(b"w:p").decode())
        self.assertIn("HTTP 204", out.getvalue())

    def test_failed_queries_are_named(self):
        samples = [("o2_exporter_query_success", {"query": "a"}, 1.0),
                   ("o2_exporter_query_success", {"query": "b"}, 0.0),
                   ("x", {"query": "c"}, 0.0)]
        self.assertEqual(ex.failed_queries(samples), ["b"])


class Boundaries(unittest.TestCase):
    """Edges the mutation run showed were unpinned."""

    def test_a_bool_value_is_not_a_number(self):
        q = ex.parse_config(CFG)[0]
        samples, _ = ex.rows_to_samples(q, [{"vhost": "a", "requests": True, "errors_5xx": False}])
        self.assertEqual(samples, [])

    def test_max_series_is_required(self):
        q = {k: v for k, v in CFG["queries"][0].items() if k != "max_series"}
        with self.assertRaises(ValueError):
            ex.parse_config({"queries": [dict(q, sql='SELECT a, 1 AS requests FROM "x" LIMIT 1', labels=["a"], values=["requests"])]})

    def test_limit_zero_is_refused_and_limit_one_is_fine(self):
        base = dict(CFG["queries"][0], labels=["vhost"], values=["requests"])
        with self.assertRaises(ValueError):
            ex.parse_config({"queries": [dict(base, sql='SELECT vhost, 1 AS requests FROM "x" LIMIT 0')]})
        ok = ex.parse_config({"queries": [dict(base, sql='SELECT vhost, 1 AS requests FROM "x" LIMIT 1')]})
        self.assertEqual(len(ok), 1)

    def test_limit_equal_to_max_series_is_fine(self):
        self.assertEqual(ex.parse_config(CFG)[0].max_series, 50)

    def test_window_zero_is_refused_and_exactly_90d_is_fine(self):
        with self.assertRaises(ValueError):
            ex.parse_window("0s")
        self.assertEqual(ex.parse_window("1s"), 1)
        self.assertEqual(ex.parse_window("2160h"), ex.MAX_WINDOW_S)

    def test_exactly_max_series_rows_is_not_truncated(self):
        q = ex.parse_config(CFG)[0]
        rows = [{"vhost": str(i), "requests": i, "errors_5xx": 0} for i in range(50)]
        _, truncated = ex.rows_to_samples(q, rows)
        self.assertFalse(truncated)

    def test_search_asks_o2_from_the_first_row(self):
        import io
        seen = []

        def post(url, body, headers, timeout):
            seen.append(json.loads(body)["query"])
            return io.BytesIO(b'{"hits": []}')

        ex.o2_search("http://o2", {}, post)('SELECT a FROM "x" LIMIT 7', 1, 2)
        self.assertEqual((seen[0]["from"], seen[0]["size"]), (0, 7))

    def test_duration_is_end_minus_start(self):
        qs = ex.parse_config(CFG)
        samples = ex.run_all(qs, lambda *a: [], now_us=10**6, clock=iter([10.0, 12.5]).__next__)
        dur = [s[2] for s in samples if s[0] == "o2_exporter_query_duration_seconds"]
        self.assertEqual(dur, [2.5])


class ShippedQueries(unittest.TestCase):
    """queries.yaml as deployed: valid, bounded, and free of hosted-domain lists."""

    def setUp(self):
        import yaml as y
        self.raw = _cm()["data"]["queries.yaml"]
        self.qs = ex.parse_config(y.safe_load(self.raw))

    def test_every_query_parses_and_names_are_unique(self):
        self.assertGreaterEqual(len(self.qs), 20)

    def test_total_series_stay_bounded(self):
        total = sum(q.max_series * len(q.values) for q in self.qs)
        self.assertLessEqual(total, 2000)

    def test_no_window_exceeds_a_week(self):
        self.assertLessEqual(max(q.window_s for q in self.qs), 7 * 86400)

    def test_no_query_reads_the_per_request_streams(self):
        # ingress_access and pod_logs are Cribl rollups (infra-4b4ei.2): a 5-min re-scan of
        # the busiest streams is exactly the load the O2 search rules forbid.
        for q in self.qs:
            self.assertNotRegex(q.sql, r'"(pod_logs|ingress_access)"', q.name)

    def test_the_shipped_json_is_the_yaml(self):
        # the image has no PyYAML; queries.json is rendered from queries.yaml (--render)
        import yaml as y
        self.assertEqual(json.loads(_cm()["data"]["queries.json"]), y.safe_load(self.raw))

    def test_the_exporter_needs_only_the_stdlib(self):
        self.assertNotRegex(_cm()["data"]["exporter.py"], r"(?m)^(import|from) yaml")

    def test_no_hosted_domain_list_in_a_public_repo(self):
        # fleet is mirrored publicly; group by the domain column instead of naming domains.
        self.assertNotRegex(self.raw, r"IN \('[a-z0-9-]+\.[a-z]{2,}'")
