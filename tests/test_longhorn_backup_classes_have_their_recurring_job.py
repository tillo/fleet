"""Every backup class the estate uses has its Longhorn RecurringJob declared in git.

mdapi.ch/backup-class maps onto Longhorn groups (f/heal/backup_label_enforcer): default
(monthly), weekly, daily, nobackup. Until 2026-12-07 the `weekly` and `default` jobs, the
two that back up ~85 volumes, existed only in the cluster (infra-ydify.4): a Longhorn
reinstall or an edit in the UI would have changed or dropped them with no trace in git.
"""

import unittest

import yaml

from tests.fleetlib import repo_root

REQUIRED = {"default": "backup", "weekly": "backup", "daily": "backup", "nobackup": "snapshot-cleanup"}


def recurring_jobs():
    jobs = {}
    for path in sorted((repo_root() / "longhorn").glob("recurringjob-*.yml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if doc and doc.get("kind") == "RecurringJob":
                jobs[doc["metadata"]["name"]] = doc["spec"]
    return jobs


class LonghornBackupClassesHaveTheirRecurringJob(unittest.TestCase):
    def test_every_class_group_has_a_job_of_the_right_task(self):
        jobs = recurring_jobs()
        for group, task in REQUIRED.items():
            with self.subTest(group=group):
                owners = [s for s in jobs.values() if group in (s.get("groups") or [])]
                self.assertTrue(owners, f"no RecurringJob serves group {group!r}")
                self.assertIn(task, {s["task"] for s in owners})


if __name__ == "__main__":
    unittest.main()
