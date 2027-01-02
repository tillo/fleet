"""The in-cluster CI runner's JOB pods must never preempt a user-facing service.

Measured 2026-12-12 (o2 row infra-tjscj, hand bead infra-r9mzd.180): the job-pod
spec carried no priorityClassName, so job pods ran at the globalDefault
mdapi-default (1000) and preempted PriorityClass mdapi-low workloads. paperless
(documents.mdapi.ch: 1 replica, Recreate, one RWO Longhorn PVC and a ~3 min boot)
was preempted 10 times in six days -- 7 of them by these runner pods -- and every
preemption was a 2-20 min 503 that paged SyntheticProbeFailing.

The tier criteria put batch work in mdapi-low. A CI job that cannot schedule
should queue or be the one preempted; it must not take the document archive down
to build an image.
"""
from __future__ import annotations

import tomllib
import unittest

import yaml

from tests.fleetlib import load_docs, repo_root


def _job_pod_spec() -> dict:
    values = yaml.safe_load((repo_root() / "gitlab" / "values.yaml").read_text())
    config = tomllib.loads(values["gitlab-runner"]["runners"]["config"])
    return config["runners"][0]["kubernetes"]


def _priority_class(name: str) -> dict:
    for doc in load_docs("priority-classes/priority-classes.yml"):
        if doc["metadata"]["name"] == name:
            return doc
    raise AssertionError(f"PriorityClass {name} is not defined")


class JobPodsNeverOutrankAService(unittest.TestCase):
    def test_job_pods_run_at_the_low_tier(self):
        self.assertEqual(_job_pod_spec().get("priority_class_name"), "mdapi-low")

    def test_the_low_tier_cannot_preempt_anything(self):
        low = _priority_class("mdapi-low")
        self.assertEqual(low["preemptionPolicy"], "Never")
        self.assertLess(low["value"], _priority_class("mdapi-default")["value"])


if __name__ == "__main__":
    unittest.main()
