"""Long security scans run on their own Windmill worker group, `scan` (infra-voktr).

Measured 2026-11-30 to 12-02: defectdojo_metrics, dependency_track_sync,
pod_image_cve_scan and defectdojo_grype_sync held ~16 slot-hours a day of the three
`default` slots, and each morning all three slots were scans at once. The 5-minute
probes then queued for more than 20 minutes, so IngressVipProbeSilent fired and
BatchJobStale went pending. Those four scripts carry the worker tag `scan` and run here.

`long` is not used for them. It has one slot, it holds the ~5 h nightly offsite
backup, and its account has no kube-API token, which pod_image_cve_scan needs.

So this group reuses the `default` group's read-only account `windmill`. Moving a job
here must not change what it is allowed to do.
"""

import os
import unittest

import yaml

VALUES = os.path.join(os.path.dirname(__file__), "..", "windmill", "values.yml")


def groups():
    with open(VALUES) as f:
        values = yaml.safe_load(f)
    return {g["name"]: g for g in values["windmill"]["workerGroups"]}


def worker_tags(group):
    for env in group.get("extraEnv") or []:
        if env["name"] == "WORKER_TAGS":
            return env["value"].split(",")
    return None


class ScanWorkerGroup(unittest.TestCase):
    def setUp(self):
        self.groups = groups()
        self.scan = self.groups.get("scan")
        self.assertIsNotNone(self.scan, "no `scan` worker group in windmill/values.yml")

    def test_serves_only_the_scan_tag(self):
        self.assertEqual(worker_tags(self.scan), ["scan"])

    def test_default_does_not_serve_scan(self):
        self.assertNotIn("scan", worker_tags(self.groups["default"]) or [])

    def test_runs_with_the_default_groups_read_only_account(self):
        self.assertEqual(self.scan["serviceAccountName"],
                         self.groups["default"]["serviceAccountName"])
        self.assertNotEqual(self.scan.get("automountServiceAccountToken"), False,
                            "pod_image_cve_scan lists pods through the kube API")

    def test_unprivileged_non_root(self):
        self.assertIs(self.scan["privileged"], False)
        self.assertIs(self.scan["podSecurityContext"]["runAsNonRoot"], True)
        self.assertEqual(self.scan["containerSecurityContext"]["capabilities"]["drop"], ["ALL"])

    def test_declares_request_and_limit(self):
        res = self.scan["resources"]
        self.assertIn("memory", res["requests"])
        self.assertIn("memory", res["limits"])

    def test_two_slots_so_one_long_scan_does_not_hold_every_other(self):
        # infra-lyd8r, 2026-12-03: with one slot, pod_image_cve_scan (>= 1 h) held
        # defectdojo_metrics, dependency_track_sync, dd_dt_bridge and a manual run
        # queued behind it for 83 min. Same-script overlap is still prevented by each
        # schedule's no_flow_overlap, so two slots only let DIFFERENT scans run together.
        self.assertEqual(self.scan["replicas"], 2)


if __name__ == "__main__":
    unittest.main()
