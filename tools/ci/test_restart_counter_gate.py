"""Tests for the restart-counter gate (infra-r9mzd.245).

Run from the repo root:  python3 -m unittest discover -s tools/ci -p 'test_restart_counter_gate.py'
"""

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import restart_counter_gate as g  # noqa: E402

M = "kube_pod_container_status_restarts_total"


class CounterCalls(unittest.TestCase):
    def test_increase_over_the_counter_is_found(self):
        self.assertEqual(g.counter_calls(f'increase({M}{{namespace="x"}}[15m]) > 0'), ["increase"])

    def test_rate_inside_a_subquery_is_found(self):
        expr = f"rate((max without (instance) ({M}))[1h:1m]) * 3600 > 3"
        self.assertEqual(g.counter_calls(expr), ["rate"])

    def test_every_counter_function_is_found(self):
        for fn in ("increase", "rate", "irate", "delta", "idelta", "changes", "resets"):
            with self.subTest(fn=fn):
                self.assertEqual(g.counter_calls(f"{fn}({M}[5m])"), [fn])

    def test_the_gap_proof_shape_is_allowed(self):
        expr = f"max without (instance) ({M}) - max without (instance) (last_over_time({M}[1d] offset 1h))"
        self.assertEqual(g.counter_calls(expr), [])

    def test_a_function_over_another_metric_is_ignored(self):
        expr = f"increase(alertmanager_notifications_failed_total[15m]) > 0 and on () {M} > 0"
        self.assertEqual(g.counter_calls(expr), [])

    def test_the_records_are_allowed(self):
        self.assertEqual(g.counter_calls("ksm_container:restarts:delta1h > 3"), [])

    def test_unclosed_call_still_reads_to_the_end(self):
        self.assertEqual(g.counter_calls(f"increase({M}[5m]"), ["increase"])

    def test_function_name_suffix_is_not_a_call(self):
        self.assertEqual(g.counter_calls(f"my_rate({M})"), [])


class Verdict(unittest.TestCase):
    RULES = [
        ("a.yml", "Old", f"rate({M}[15m]) > 0"),
        ("b.yml", "Clean", "ksm_container:restarts:delta15m > 0"),
    ]

    def test_exempt_offender_passes(self):
        self.assertEqual(g.verdict(self.RULES, {("a.yml", "Old")}), ([], []))

    def test_new_offender_fails(self):
        self.assertEqual(g.verdict(self.RULES, set()), ([("a.yml", "Old", ["rate"])], []))

    def test_stale_exemption_fails(self):
        self.assertEqual(g.verdict(self.RULES, {("a.yml", "Old"), ("b.yml", "Clean")}),
                         ([], [("b.yml", "Clean")]))

    def test_exemption_for_a_vanished_rule_is_stale(self):
        self.assertEqual(g.verdict(self.RULES, {("a.yml", "Old"), ("c.yml", "Gone")}),
                         ([], [("c.yml", "Gone")]))


class RulesOf(unittest.TestCase):
    def test_reads_alerts_and_records_from_prometheusrule_docs(self):
        text = (
            "kind: PrometheusRule\nspec:\n  groups:\n  - name: g\n    rules:\n"
            "    - alert: A\n      expr: up == 0\n    - record: r:x\n      expr: sum(up)\n"
            "---\nkind: ConfigMap\ndata: {}\n"
        )
        self.assertEqual(g.rules_of("f.yml", text), [("f.yml", "A", "up == 0"), ("f.yml", "r:x", "sum(up)")])


class Report(unittest.TestCase):
    def test_report_names_each_problem(self):
        lines = g.report([("a.yml", "Old", ["rate"])], [("b.yml", "Clean")])
        self.assertEqual(len(lines), 2)
        self.assertIn("a.yml Old: rate()", lines[0])
        self.assertIn("b.yml Clean", lines[1])

    def test_clean_report_is_empty(self):
        self.assertEqual(g.report([], []), [])


RULE_FILE = (
    "kind: PrometheusRule\nspec:\n  groups:\n  - name: g\n    rules:\n"
    "    - alert: Old\n      expr: rate(" + M + "[15m]) > 0\n"
)


class Main(unittest.TestCase):
    def repo(self, exempt: str) -> pathlib.Path:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "monitoring-rules").mkdir()
        (root / "monitoring-rules" / "x.yml").write_text(RULE_FILE)
        (root / "ex.yaml").write_text(exempt)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        return root

    def run_main(self, root):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = g.main(root, root / "ex.yaml")
        return rc, out.getvalue()

    def test_exit_code_and_summary(self):
        cases = [
            ("exempt: []\n", 1, ["monitoring-rules/x.yml Old: rate()", "1 rules, 0 exempt, 1 problem(s)"]),
            ("exempt:\n- file: monitoring-rules/x.yml\n  rule: Old\n", 0, ["1 rules, 1 exempt, 0 problem(s)"]),
        ]
        for exempt, want_rc, want_lines in cases:
            with self.subTest(exempt=exempt):
                rc, out = self.run_main(self.repo(exempt))
                self.assertEqual(rc, want_rc)
                for line in want_lines:
                    self.assertIn(line, out)

    def test_outside_a_git_repo_is_an_error_not_a_pass(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "ex.yaml").write_text("exempt: []\n")
        with self.assertRaises(subprocess.CalledProcessError):
            g.load(root, root / "ex.yaml")


if __name__ == "__main__":
    unittest.main()
