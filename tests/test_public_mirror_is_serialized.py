#!/usr/bin/env python3
"""The public mirror is a single-writer resource.

WHY (measured 2026-12-10): two main pipelines ran public-mirror at the same time and
GitHub rejected the loser with
`cannot lock ref 'refs/heads/main': is at f1e1645... but expected 2674346...`.
The credentials were fine — the race was the bug. The job force-pushes an ORPHAN
snapshot (history is rebuilt every run), so two pushes must never overlap, and a
pipeline auto-cancel must not kill one mid-push. `resource_group` serialises the
jobs, and GitLab serves a resource_group FIFO by creation order, so the newest
snapshot is the last to land.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib

JOB = "public-mirror"


class PublicMirrorIsSerialized(unittest.TestCase):
    def setUp(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        self.job = ci[JOB]

    def test_serialises_with_a_resource_group(self):
        self.assertEqual(self.job.get("resource_group"), JOB)

    def test_a_newer_pipeline_cannot_interrupt_a_push(self):
        self.assertIs(self.job.get("interruptible"), False)

    def test_still_runs_on_main(self):
        rules = self.job.get("rules") or []
        self.assertTrue(any("main" in str(r.get("if", "")) for r in rules if isinstance(r, dict)))


if __name__ == "__main__":
    unittest.main()
