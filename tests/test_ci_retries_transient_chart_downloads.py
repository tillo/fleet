"""CI retries a chart download that failed for a transient upstream reason.

fleet-validate renders every bundle and pulls each Helm chart from its upstream
(mostly GitHub release assets). From 2026-11-30 21:00Z GitHub's release edge
answered the CI runners `618 jwt:expired` for a random few of ~200 charts per
run: 18 of 19 fleet-validate runs failed overnight, every MR, while the same
URLs answered 200 from the seat. The curl downloads in .gitlab-ci.yml already
retry (--retry 20); `helm pull`/`helm template` and `fleet apply` ran once.

A transient failure is retried with backoff; anything else (a wrong version, a
missing chart, a template error) still fails on the first attempt, because
retrying a real error only hides it for longer.
"""
from __future__ import annotations

import importlib.util
import subprocess
import unittest
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "tools" / "ci" / "transient.py"
_spec = importlib.util.spec_from_file_location("transient", _PATH)
transient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(transient)


def result(rc: int, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["x"], rc, stdout="out" if rc == 0 else "", stderr=stderr)


GH_618 = ('Error: failed to fetch https://github.com/x/y/releases/download/v1/y-1.tgz '
          ': 618 jwt:expired')
FLEET_618 = ('./openbao: retrieving file from "https://github.com/x/y.tgz": downloading '
             '"https://github.com/x/y.tgz": unexpected status 618')
GH_504 = "Error: failed to fetch https://github.com/x/y.tgz : 504 Gateway Timeout"
RESET = "Error: Get \"https://github.com/x\": read tcp 1.2.3.4:5->6.7.8.9:443: connection reset by peer"
NOT_FOUND = "Error: failed to fetch https://github.com/x/y.tgz : 404 Not Found"
BAD_TEMPLATE = "Error: template: y/templates/a.yaml:3:5: executing ... nil pointer evaluating"


class Classifier(unittest.TestCase):
    def test_github_edge_failures_are_transient(self):
        for err in (GH_618, FLEET_618, GH_504, RESET):
            self.assertTrue(transient.is_transient(err), err)

    def test_real_errors_are_not(self):
        for err in (NOT_FOUND, BAD_TEMPLATE, "", "no stderr"):
            self.assertFalse(transient.is_transient(err), err)


class Retry(unittest.TestCase):
    def run_with(self, results, attempts=5):
        calls, sleeps = [], []
        it = iter(results)

        def runner():
            calls.append(1)
            return next(it)

        res = transient.retry(runner, attempts=attempts, sleep=sleeps.append)
        return res, len(calls), sleeps

    def test_a_transient_failure_is_retried_until_it_succeeds(self):
        res, calls, sleeps = self.run_with([result(1, GH_618), result(1, FLEET_618), result(0)])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(calls, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertLess(sleeps[0], sleeps[1], "backoff grows")

    def test_a_real_error_is_not_retried(self):
        res, calls, sleeps = self.run_with([result(1, NOT_FOUND), result(0)])
        self.assertEqual(res.returncode, 1)
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])

    def test_success_needs_no_retry(self):
        res, calls, _ = self.run_with([result(0)])
        self.assertEqual((res.returncode, calls), (0, 1))

    def test_it_gives_up_after_the_last_attempt_with_the_last_error(self):
        res, calls, sleeps = self.run_with([result(1, GH_618)] * 4, attempts=4)
        self.assertEqual((res.returncode, calls, len(sleeps)), (1, 4, 3))
        self.assertIn("618", res.stderr)


class BothCallersUseIt(unittest.TestCase):
    """The two scripts that download charts must go through the retry."""

    def test_render_bundles_and_bundle_gate_retry_their_downloads(self):
        root = _PATH.parents[2]
        for rel in ("tools/ci/render-bundles.py", "tools/ci/bundle-gate.py"):
            src = (root / rel).read_text()
            self.assertIn("transient.py", src, f"{rel} does not load the retry helper")
            self.assertIn(".retry(", src, f"{rel} does not retry its downloads")


if __name__ == "__main__":
    unittest.main()
