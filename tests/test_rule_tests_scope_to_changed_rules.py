#!/usr/bin/env python3
"""The rule tests run only where a change can reach a rule.

WHY (measured 2026-12-11): fleet-validate runs 106 vmalert-tool rule tests
(`tests/rules/*.test.yml`), 250 s at 4 workers, and they are the job's largest CPU
consumer. Most merge requests change nothing they can break: a test names the
`monitoring-rules/*.yml` files it exercises in `rule_files`, so a change to one of
those files (or to a test, or to the harness) is the only thing that can make the
gate's verdict stale. Main keeps the full run.

⛔ The scoping must never turn "I could not tell what changed" into "nothing to
run": a missing diff base or a failed diff runs every test, and an empty
`tests/rules/` is an error, not a pass.
"""

from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent
_spec = importlib.util.spec_from_file_location("rule_tests", ROOT / "tools" / "ci" / "rule-tests.py")
rt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rt)


def write_test(directory: Path, name: str, rule_files: list[str]) -> Path:
    p = directory / name
    p.write_text(yaml.safe_dump({"rule_files": rule_files}), encoding="utf-8")
    return p


class Scope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rules = self.root / "tests" / "rules"
        self.rules.mkdir(parents=True)
        self.alpha = write_test(self.rules, "alpha.test.yml", ["monitoring-rules/10-alpha.yml"])
        self.beta = write_test(self.rules, "beta.test.yml", ["monitoring-rules/20-beta.yml"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_changed_rule_file_runs_only_the_tests_that_exercise_it(self):
        picked, reason = rt.tests_for_change(["monitoring-rules/10-alpha.yml"], self.root)
        self.assertEqual(picked, [self.alpha])
        self.assertIn("1 test file(s)", reason)

    def test_a_changed_test_file_runs_itself(self):
        picked, _ = rt.tests_for_change(["tests/rules/beta.test.yml"], self.root)
        self.assertEqual(picked, [self.beta])

    def test_a_rule_file_named_by_two_tests_runs_both(self):
        gamma = write_test(self.rules, "gamma.test.yml", ["monitoring-rules/10-alpha.yml"])
        picked, _ = rt.tests_for_change(["monitoring-rules/10-alpha.yml"], self.root)
        self.assertEqual(picked, [self.alpha, gamma])

    def test_an_unrelated_change_runs_nothing_and_prints_the_reason(self):
        picked, reason = rt.tests_for_change(["apps/foo/values.yml"], self.root)
        self.assertEqual(picked, [])
        self.assertIn("no rule file changed", reason)
        self.assertIn("1 path(s)", reason)

    def test_a_harness_change_runs_every_test(self):
        for path in ("tools/ci/rule-tests.py", "tools/ci/promql-rules.py", ".gitlab-ci.yml"):
            with self.subTest(path=path):
                picked, reason = rt.tests_for_change([path, "apps/foo/values.yml"], self.root)
                self.assertEqual(picked, [self.alpha, self.beta])
                self.assertIn("harness", reason)

    def test_an_empty_tests_directory_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as empty:
            (Path(empty) / "tests" / "rules").mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                rt.tests_for_change(["anything"], Path(empty))

    def test_a_deleted_rule_file_still_runs_its_tests(self):
        write_test(self.rules, "delta.test.yml", ["monitoring-rules/deleted.yml"])
        picked, _ = rt.tests_for_change(["monitoring-rules/deleted.yml"], self.root)
        self.assertEqual([p.name for p in picked], ["delta.test.yml"])


class ChangedPaths(unittest.TestCase):
    def test_a_base_the_clone_does_not_hold_is_unknown_not_empty(self):
        self.assertIsNone(rt.diff_paths("0123456789abcdef0123456789abcdef01234567", ROOT))

    def test_the_range_lists_the_changed_paths(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            run = lambda *a: subprocess.run(a, cwd=repo, check=True, capture_output=True)
            run("git", "init", "-q")
            run("git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q",
                "--allow-empty", "-m", "base")
            (repo / "a.yml").write_text("a: 1", encoding="utf-8")
            run("git", "add", "a.yml")
            run("git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "add a")
            self.assertEqual(rt.diff_paths("HEAD~1", repo), ["a.yml"])


class ScopeNames(unittest.TestCase):
    def test_no_base_runs_every_test(self):
        self.assertIsNone(rt.scope_names(None))
        self.assertIsNone(rt.scope_names(""))

    def test_a_range_that_cannot_be_read_runs_every_test(self):
        with mock.patch.object(rt, "diff_paths", return_value=None):
            self.assertIsNone(rt.scope_names("deadbeef"))

    def test_an_unrelated_change_selects_nothing(self):
        with mock.patch.object(rt, "diff_paths", return_value=["apps/x.yml"]):
            self.assertEqual(rt.scope_names("abc123"), [])


class Main(unittest.TestCase):
    def test_an_empty_scope_exits_zero_without_running_a_test(self):
        with mock.patch.object(rt, "scope_names", return_value=[]), \
             mock.patch.object(rt, "run_all", side_effect=AssertionError("ran tests")):
            self.assertEqual(rt.main(["--changed-since", "abc123"]), 0)

    def test_a_missing_tests_directory_fails_the_job(self):
        with mock.patch.object(rt, "run_all", side_effect=FileNotFoundError("none")):
            self.assertEqual(rt.main([]), 1)

    def test_a_failed_test_file_fails_the_job(self):
        with mock.patch.object(rt, "run_all", return_value=(["t"], "log", 1)):
            self.assertEqual(rt.main([]), 1)

    def test_a_green_run_exits_zero(self):
        with mock.patch.object(rt, "run_all", return_value=([], "log", 3)):
            self.assertEqual(rt.main([]), 0)


class TheJobWiresTheScopeOnlyForMergeRequests(unittest.TestCase):
    def setUp(self):
        ci = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))["fleet-validate"]
        start = [s for s in ci["script"] if isinstance(s, str) and "> /tmp/rule-tests.pid" in s]
        self.assertEqual(len(start), 1, "the rule tests need exactly one background start")
        self.start = start[0]

    def test_the_scope_is_guarded_by_the_merge_request_variable(self):
        self.assertIn("CI_MERGE_REQUEST_IID", self.start)
        self.assertIn("--changed-since", self.start)

    def test_the_diff_base_is_deepened_before_the_scope_is_computed(self):
        self.assertIn("--deepen", self.start)

    def test_the_runner_is_still_the_pinned_binary(self):
        self.assertIn("VMALERT_TOOL=", self.start)
        self.assertIn("tools/ci/rule-tests.py", self.start)


if __name__ == "__main__":
    unittest.main()
