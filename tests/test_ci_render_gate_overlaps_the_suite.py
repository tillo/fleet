#!/usr/bin/env python3
"""The render/bundle-gate block runs UNDER the Python suite, not after it.

WHY (measured 2026-12-10): `fleet-validate` was 376 of the estate's 457 spot
runner-hours a week, and the phases inside it do not read each other's output: the
1454-test Python suite (~390 s), the vmalert-tool rule tests (~250 s) and the
render/gate block (~180 s: `fleet apply` every bundle offline, `helm template` every
chart, schema-check the result). Serial they summed; with the rule tests overlapped at
4 workers the job fell from 852 to 618 s, which is why this file pins the same shape
for the render/gate block instead of trusting a comment.

The arrangement the measurement chose: both slow independent phases start in the
background BEFORE the suite, the suite runs at normal priority (the background work is
niced), and each background phase is joined by its own pid so its exit code still
fails the job. A parallel phase whose failure nobody checks is a green pipeline over a
broken bundle.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib

JOB = "fleet-validate"
SUITE = "python3 -m unittest discover -s tests"


def script_entries(job: dict) -> list[str]:
    return [entry if isinstance(entry, str) else str(entry) for entry in job["script"]]


class RenderGateOverlapsTheSuite(unittest.TestCase):
    def setUp(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        self.script = script_entries(ci[JOB])

    def only(self, needle: str) -> int:
        hits = [i for i, entry in enumerate(self.script) if needle in entry]
        self.assertEqual(len(hits), 1, f"expected exactly one script entry with {needle!r}, got {hits}")
        return hits[0]

    def test_render_gate_block_starts_in_the_background(self):
        block = self.script[self.only("> /tmp/render-gate.pid")]
        self.assertIn("/tmp/render-gate.log", block)
        self.assertTrue(any(line.rstrip().endswith("&") for line in block.splitlines()),
                        "the render/gate block must be started with '&', not run in the foreground")

    def test_render_gate_block_starts_before_the_python_suite(self):
        self.assertLess(self.only("> /tmp/render-gate.pid"), self.only(SUITE),
                        "starting the renderer after the suite overlaps nothing")

    def test_rule_tests_still_start_before_the_python_suite(self):
        self.assertLess(self.only("> /tmp/rule-tests.pid"), self.only(SUITE))

    def test_the_suite_keeps_normal_priority(self):
        suite = self.script[self.only(SUITE)]
        self.assertNotIn("nice", suite,
                         "the long pole runs at normal priority; the background phases are the ones niced")

    def test_background_phases_run_at_lower_priority(self):
        for marker in ("> /tmp/rule-tests.pid", "> /tmp/render-gate.pid"):
            self.assertIn("nice -n 10", self.script[self.only(marker)])

    def test_every_gate_still_runs_in_order_under_one_failure_flag(self):
        block = self.script[self.only("render-bundles.py")]
        gates = ["bundle-gate.py", "render-bundles.py", "validate-manifests.py"]
        positions = [block.find(gate) for gate in gates]
        for gate, pos in zip(gates, positions):
            self.assertNotEqual(pos, -1, f"{gate} must run inside the overlapped block")
        self.assertEqual(positions, sorted(positions), "the gates must keep their order: build, render, validate")
        self.assertIn("&&", block, "a failed gate must stop the chain, not be lost in a pipe")

    def test_the_join_replays_the_log_and_propagates_the_exit_code(self):
        joined = [i for i, entry in enumerate(self.script)
                  if 'wait "$(cat /tmp/render-gate.pid)"' in entry]
        self.assertEqual(len(joined), 1, "the render/gate block needs exactly one join")
        entry = self.script[joined[0]]
        self.assertIn("cat /tmp/render-gate.log", entry, "a silent background failure hides the reason")
        self.assertIn("exit $rc", entry, "a parallel gate whose exit code is dropped is not a gate")

    def test_the_join_is_the_last_thing_before_after_script(self):
        wait_at = [i for i, entry in enumerate(self.script)
                   if 'wait "$(cat /tmp/render-gate.pid)"' in entry][0]
        self.assertGreater(wait_at, self.only("image-platforms.py"),
                           "collecting early throws away overlap; the block is joined at the end")


if __name__ == "__main__":
    unittest.main()
