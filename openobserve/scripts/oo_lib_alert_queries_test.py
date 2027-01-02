#!/usr/bin/env python3
"""Tests for oo-lib-alert-queries.py (loaded by path: the name has hyphens).

    cd ~/fleet && python3 -m unittest discover -s openobserve/scripts -p '*_test.py'
"""
import contextlib
import importlib.util
import io
import pathlib
import re
import unittest

_spec = importlib.util.spec_from_file_location(
    "oo_lib_alert_queries",
    pathlib.Path(__file__).with_name("oo-lib-alert-queries.py"))
q = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(q)

ETCD = "lib_etcd_peer_communication_failures"
LIBRARY_QUERY = "sum(rate(etcd_network_peer_sent_failures_total[5m])) by (To)"


def alert(name=ETCD, promql=LIBRARY_QUERY, alert_id="id-1"):
    return {"alert_id": alert_id, "name": name, "enabled": True,
            "query_condition": {"type": "promql", "promql": promql,
                          "promql_condition": {"column": "value",
                                               "operator": ">",
                                               "value": 0.01}},
            "trigger_condition": {"period": 2, "silence": 120}}


JOB = "lib_job_backoff_limit_exceeded_events"
JOB_LIBRARY_SQL = (
    "SELECT count(*) as event_count, k8s_cluster, k8s_namespace_name FROM "
    "\"k8s_events\" WHERE k8s_resource_name = 'events' AND body_object_type = "
    "'Warning' AND str_match(body_object_reason, 'BackoffLimitExceeded') "
    "GROUP BY k8s_cluster, k8s_namespace_name HAVING event_count > 0")


def sql_alert(name=JOB, sql=JOB_LIBRARY_SQL, alert_id="id-j"):
    return {"alert_id": alert_id, "name": name, "enabled": True,
            "query_condition": {"type": "sql", "sql": sql, "promql": None},
            "trigger_condition": {"period": 5, "silence": 120}}


def pinned_rules():
    """An O2 in which every pinned rule already carries its pinned query."""
    out = []
    for i, (name, want) in enumerate(sorted(q.PINNED.items())):
        if name == JOB:
            out.append(sql_alert(sql=want, alert_id=f"id-p{i}"))
        else:
            out.append(alert(name=name, promql=want, alert_id=f"id-p{i}"))
    return out


class JobBackoffQuery(unittest.TestCase):
    """infra-r9mzd.104: a CronJob's failed run is CronJobStale's to report."""

    def setUp(self):
        self.sql = q.PINNED[JOB]

    def spawned(self, name):
        return re.search(q.CRONJOB_SPAWNED_JOB, name) is not None

    def test_a_cronjob_run_is_left_to_cronjobstale(self):
        for name in ("mail-reconciler-29935950", "snapshotcleanup-29936070",
                     "joplin-owner-share-sync-29935065"):
            self.assertTrue(self.spawned(name), name)

    def test_a_bare_job_still_alerts(self):
        for name in ("helm-install-rancher-logging", "rook-ceph-detect-version",
                     "ceph-object-controller-detect-version",
                     "daily-manual-r9mzd104"):
            self.assertFalse(self.spawned(name), name)

    def test_the_query_excludes_by_that_pattern(self):
        self.assertIn("NOT regexp_like(body_object_involvedobject_name, "
                      f"'{q.CRONJOB_SPAWNED_JOB}')", self.sql)

    def test_keeps_the_library_filter_and_the_row_template_columns(self):
        self.assertTrue(self.sql.startswith(JOB_LIBRARY_SQL.split(" GROUP BY")[0]))
        self.assertTrue(self.sql.endswith(
            " GROUP BY k8s_cluster, k8s_namespace_name HAVING event_count > 0"))


class EtcdPeerQuery(unittest.TestCase):
    """The pinned query's SHAPE is what keeps the alert from echoing a down member."""

    def setUp(self):
        self.pq = q.PINNED[ETCD]

    def test_groups_by_the_label_o2_actually_stores(self):
        ## O2 lowercases labels: `by (To)` collapses every peer into one
        ## unlabeled series, which is why the RCA could not name the member.
        self.assertIn("by (to)", self.pq)
        self.assertNotIn("To)", self.pq)

    def test_requires_the_target_member_continuously_up(self):
        self.assertIn('label_replace(count_over_time(etcd_server_id[10m]) >= 10, '
                      '"to", "$1", "server_id", "(.*)")', self.pq)

    def test_requires_failures_sustained_not_a_single_counter_step(self):
        self.assertTrue(self.pq.startswith("min_over_time(("))
        self.assertTrue(self.pq.endswith(")[7m:1m])"))

    def test_brackets_balance(self):
        self.assertEqual(self.pq.count("("), self.pq.count(")"))
        self.assertEqual(self.pq.count("["), self.pq.count("]"))


class Drift(unittest.TestCase):
    def test_library_query_is_drift(self):
        self.assertEqual(q.drift(alert(), q.PINNED[ETCD]), LIBRARY_QUERY)

    def test_pinned_query_is_not_drift(self):
        self.assertIsNone(q.drift(alert(promql=q.PINNED[ETCD]), q.PINNED[ETCD]))

    def test_missing_condition_is_drift(self):
        a = alert()
        del a["query_condition"]
        self.assertEqual(q.drift(a, "x"), "")

    def test_an_sql_rule_is_judged_on_its_sql(self):
        self.assertEqual(q.drift(sql_alert(), q.PINNED[JOB]), JOB_LIBRARY_SQL)
        self.assertIsNone(q.drift(sql_alert(sql=q.PINNED[JOB]), q.PINNED[JOB]))


class Patched(unittest.TestCase):
    def test_replaces_only_the_promql(self):
        a = alert()
        out = q.patched(a, "NEW")
        self.assertEqual(out["query_condition"]["promql"], "NEW")
        self.assertEqual(out["query_condition"]["promql_condition"],
                         a["query_condition"]["promql_condition"])
        self.assertEqual(out["trigger_condition"], a["trigger_condition"])
        self.assertEqual(out["name"], ETCD)

    def test_does_not_mutate_the_input(self):
        a = alert()
        q.patched(a, "NEW")
        self.assertEqual(a["query_condition"]["promql"], LIBRARY_QUERY)

    def test_replaces_only_the_sql_of_an_sql_rule(self):
        out = q.patched(sql_alert(), "NEW")
        self.assertEqual(out["query_condition"]["sql"], "NEW")
        self.assertIsNone(out["query_condition"]["promql"])
        self.assertEqual(out["trigger_condition"], sql_alert()["trigger_condition"])

    def test_is_idempotent(self):
        once = q.patched(alert(), "NEW")
        self.assertEqual(q.patched(once, "NEW"), once)


class Plan(unittest.TestCase):
    def test_lists_only_drifted_pinned_alerts(self):
        rules = [alert(),
                 alert(name="other", alert_id="id-2"),
                 alert(name=ETCD, alert_id="id-3", promql=q.PINNED[ETCD])]
        self.assertEqual([(c["id"], c["name"]) for c in q.plan(rules)],
                         [("id-1", ETCD)])

    def test_missing_pinned_alert_is_reported(self):
        self.assertEqual(q.missing([alert(name="other")]), sorted(q.PINNED))

    def test_present_pinned_alert_is_not_missing(self):
        self.assertEqual(q.missing(pinned_rules()), [])

    def test_each_pinned_alert_absent_alone_is_named(self):
        for gone in q.PINNED:
            rest = [r for r in pinned_rules() if r["name"] != gone]
            self.assertEqual(q.missing(rest), [gone])


RETIRED = "lib_etcd_insufficient_members"


class Retire(unittest.TestCase):
    """A library rule whose premise does not hold here (a vmalert duplicate, or an
    operator action reported as a fault) is RETIRED, not re-tuned: it has no unique
    signal left to narrow a query onto."""

    def test_the_etcd_member_count_duplicate_is_retired(self):
        self.assertIn(RETIRED, q.RETIRED)

    def test_the_cronjob_lateness_duplicate_is_retired(self):
        # vmalert CronJobStale covers every CronJob against its own cadence.
        self.assertIn("lib_cronjob_missed_schedule", q.RETIRED)

    def test_the_ceph_osd_reweight_change_is_retired(self):
        # weight != 1 is a down OSD or a deliberate drain: an operator action,
        # not a fault, and its capacity outcome is CephOSDNearFull's to report.
        self.assertIn("lib_ceph_osd_reweighted", q.RETIRED)

    def test_the_ceph_pg_activation_duplicate_is_retired(self):
        # infra-dmpn4: an activating PG is not active, so vmalert CephPGsInactive
        # (total - active > 0 for 5m) already pages a long activation; the library
        # rule fires on any 1-minute re-peer after an OSD restart.
        self.assertIn("lib_ceph_pg_activation_long", q.RETIRED)
        self.assertNotIn("lib_ceph_pg_activation_long", q.PINNED)

    def test_the_admission_webhook_rule_moved_to_vmalert(self):
        # infra-j3rd9: O2 has no node-cordon metric, so only vmalert's
        # AdmissionWebhookRejecting can hold back a node window; no pin is left.
        self.assertIn("lib_admission_webhook_failures_high", q.RETIRED)
        self.assertNotIn("lib_admission_webhook_failures_high", q.PINNED)

    def test_enabled_retired_rule_is_drift(self):
        self.assertTrue(q.retire_drift(alert(name=RETIRED, alert_id="id-r")))

    def test_disabled_retired_rule_is_not_drift(self):
        a = alert(name=RETIRED, alert_id="id-r")
        a["enabled"] = False
        self.assertFalse(q.retire_drift(a))

    def test_enabled_rule_outside_the_table_is_not_drift(self):
        self.assertFalse(q.retire_drift(alert()))

    def test_halting_turns_it_off_and_changes_nothing_else(self):
        a = alert(name=RETIRED, alert_id="id-r")
        out = q.retired_copy(a)
        self.assertIs(out["enabled"], False)
        self.assertEqual(out["query_condition"], a["query_condition"])
        self.assertEqual(out["name"], RETIRED)

    def test_halting_does_not_mutate_the_input(self):
        a = alert(name=RETIRED, alert_id="id-r")
        q.retired_copy(a)
        self.assertIs(a["enabled"], True)

    def test_plan_lists_only_still_live_retired_rules(self):
        rules = [alert(name=RETIRED, alert_id="id-r"), alert()]
        self.assertEqual([c["id"] for c in q.retire_plan(rules)], ["id-r"])

    def test_a_retired_rule_absent_from_o2_is_not_a_failure(self):
        self.assertEqual(q.retire_missing([alert(name="other")]), sorted(q.RETIRED))
        present = [alert(name=n, alert_id=n) for n in q.RETIRED]
        self.assertEqual(q.retire_missing(present), [])


class FakeO2:
    """Stands in for oo-alert-policy.py: an O2 holding `rules`, recording PUTs."""
    ORG = "default"

    def __init__(self, rules, honour_put=True):
        self.rules, self.honour_put, self.puts = rules, honour_put, []

    def auth(self):
        return {"Authorization": "x"}

    def load_rules(self, hdr):
        return [dict(r) for r in self.rules]

    def api(self, method, path, hdr, body=None):
        self.puts.append((method, path, body))
        if self.honour_put:
            self.rules = [body if r["alert_id"] == body["alert_id"] else r
                          for r in self.rules]
        return {}


class Cli(unittest.TestCase):
    def run_main(self, fake, cmd):
        real = q._policy
        q._policy = lambda: fake
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = q.main([cmd])
        finally:
            q._policy = real
        return rc, out.getvalue()

    def test_verify_flags_drift(self):
        ## Drift alone, every other pin in place: the exit code must come from it.
        rest = [r for r in pinned_rules() if r["name"] != ETCD]
        rc, out = self.run_main(FakeO2([alert()] + rest), "verify")
        self.assertEqual(rc, 1)
        self.assertIn("DRIFT " + ETCD, out)
        self.assertNotIn("MISSING", out)

    def test_verify_flags_a_missing_pinned_rule(self):
        rc, out = self.run_main(FakeO2([alert(name="other")]), "verify")
        self.assertEqual(rc, 1)
        self.assertIn("MISSING " + ETCD, out)

    def test_verify_clean(self):
        rc, out = self.run_main(FakeO2(pinned_rules()), "verify")
        self.assertEqual(rc, 0)
        self.assertIn("0 drift(s)", out)

    def test_verify_writes_nothing(self):
        fake = FakeO2([alert()])
        self.run_main(fake, "verify")
        self.assertEqual(fake.puts, [])

    def test_apply_converges_and_writes_only_the_drifted_rule(self):
        fake = FakeO2([alert()] + [r for r in pinned_rules() if r["name"] != ETCD]
                      + [alert(name="other", alert_id="id-2")])
        rc, out = self.run_main(fake, "apply")
        self.assertEqual(rc, 0)
        self.assertIn("converged", out)
        self.assertEqual([(m, p) for m, p, _ in fake.puts],
                         [("PUT", "/api/v2/default/alerts/id-1")])
        self.assertEqual(fake.puts[0][2]["query_condition"]["promql"], q.PINNED[ETCD])

    def test_apply_writes_the_sql_of_a_drifted_sql_rule(self):
        fake = FakeO2([r for r in pinned_rules() if r["name"] != JOB] + [sql_alert()])
        rc, out = self.run_main(fake, "apply")
        self.assertEqual(rc, 0)
        self.assertEqual([p for _, p, _ in fake.puts], ["/api/v2/default/alerts/id-j"])
        self.assertEqual(fake.puts[0][2]["query_condition"]["sql"], q.PINNED[JOB])

    def test_apply_twice_writes_once(self):
        fake = FakeO2([alert()] + [r for r in pinned_rules() if r["name"] != ETCD])
        self.run_main(fake, "apply")
        self.run_main(fake, "apply")
        self.assertEqual(len(fake.puts), 1)

    def test_apply_reports_failure_when_the_write_did_not_land(self):
        rc, out = self.run_main(FakeO2([alert()], honour_put=False), "apply")
        self.assertEqual(rc, 1)
        self.assertIn("STILL DRIFTED", out)

    def test_verify_flags_a_retired_rule_that_is_still_enabled(self):
        fake = FakeO2(pinned_rules() + [alert(name=RETIRED, alert_id="id-r")])
        rc, out = self.run_main(fake, "verify")
        self.assertEqual(rc, 1)
        self.assertIn("RETIRED " + RETIRED, out)

    def test_verify_clean_when_the_retired_rule_is_disabled(self):
        off = alert(name=RETIRED, alert_id="id-r")
        off["enabled"] = False
        rc, out = self.run_main(FakeO2(pinned_rules() + [off]), "verify")
        self.assertEqual(rc, 0)
        self.assertIn("0 drift(s)", out)

    def test_apply_disables_the_retired_rule(self):
        fake = FakeO2(pinned_rules() + [alert(name=RETIRED, alert_id="id-r")])
        rc, out = self.run_main(fake, "apply")
        self.assertEqual(rc, 0)
        self.assertIn("converged", out)
        self.assertEqual([(m, p) for m, p, _ in fake.puts],
                         [("PUT", "/api/v2/default/alerts/id-r")])
        self.assertIs(fake.puts[0][2]["enabled"], False)

    def test_apply_leaves_an_already_disabled_retired_rule_alone(self):
        off = alert(name=RETIRED, alert_id="id-r")
        off["enabled"] = False
        fake = FakeO2(pinned_rules() + [off])
        self.run_main(fake, "apply")
        self.assertEqual(fake.puts, [])

    def test_verify_counts_a_single_pin_in_the_singular(self):
        real = dict(q.PINNED)
        q.PINNED.clear()
        q.PINNED[ETCD] = real[ETCD]
        try:
            _, out = self.run_main(FakeO2([alert(promql=real[ETCD])]), "verify")
        finally:
            q.PINNED.clear()
            q.PINNED.update(real)
        self.assertIn("1 pinned query,", out)

    def test_verify_reports_both_table_sizes(self):
        rc, out = self.run_main(FakeO2(pinned_rules()), "verify")
        self.assertIn(f"{len(q.PINNED)} pinned queries", out)
        self.assertIn(f"{len(q.RETIRED)} retired", out)

    def test_verify_reports_a_gone_retired_rule_without_failing(self):
        rc, out = self.run_main(FakeO2(pinned_rules()), "verify")
        self.assertEqual(rc, 0)
        self.assertIn("GONE " + RETIRED, out)

    def test_the_help_names_what_the_tool_does(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit):
                q.main(["--help"])
        self.assertIn("Pin or retire imported", out.getvalue())


if __name__ == "__main__":
    unittest.main()
