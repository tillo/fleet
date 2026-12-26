"""The Ceph OSD priority tuner stays the thing that makes an OSD win CPU under contention.

An OSD pod requests 250m CPU, so the kernel sets its cgroup cpu.weight from that number; an
8-core CI job gets ~30x the weight. When a host saturates, OSD threads lose the scheduler and
every RBD client on that node stalls — the 12-04 and 12-09 wedges both began with storage
latency, not client IO. The tuner (the etcd-priority pattern, proved since 2026-06) pins the
weight back. Each assertion here is a property whose loss makes it silently useless:

  * it must watch the host's processes (hostPID) and be able to write their cgroups
    (privileged) — without either the loop reports "none found" forever and nothing looks
    wrong in the pod's status;
  * its namespace must accept a privileged pod (PodSecurity), or the DaemonSet never runs;
  * it must match the process by the NAME the OSD really runs as, and re-apply, because
    cgroup cpu.weight is recreated by kubelet on every pod restart;
  * it must be listed in fleet-paths.txt, or Fleet never sees the bundle at all.
"""
import json
import unittest

import fleetlib


def docs(rel):
    return [d for d in fleetlib.load_docs(rel) if d]


def by_kind(rel):
    return {d["kind"]: d for d in docs(rel)}


def script() -> str:
    return by_kind("ceph-osd-priority/ceph-osd-priority-ds.yml")["ConfigMap"]["data"]["prioritize.sh"]


class OsdPriorityTuner(unittest.TestCase):
    def test_the_bundle_is_registered_with_fleet(self):
        paths = (fleetlib.repo_root() / "fleet-paths.txt").read_text()
        listed = [line.strip() for line in paths.splitlines()]
        self.assertIn("ceph-osd-priority", listed)

    def test_it_runs_on_every_node_bound_to_the_host_pid_namespace(self):
        ds = by_kind("ceph-osd-priority/ceph-osd-priority-ds.yml")["DaemonSet"]["spec"]["template"]["spec"]
        self.assertIs(ds.get("hostPID"), True)
        # No nodeSelector: quarto runs no OSD and the loop says so; assuming a storage label
        # that does not exist would silently skip every node instead.
        self.assertNotIn("nodeSelector", ds)
        self.assertEqual(ds["priorityClassName"], "system-node-critical")

    def test_it_can_write_a_host_cgroup_and_needs_no_api_access(self):
        fs = by_kind("ceph-osd-priority/ceph-osd-priority-ds.yml")["DaemonSet"]["spec"]["template"]["spec"]
        self.assertIs(fs["automountServiceAccountToken"], False)
        container = fs["containers"][0]
        self.assertIs(container["securityContext"]["privileged"], True)
        mounts = {m["mountPath"] for m in container["volumeMounts"]}
        self.assertIn("/sys/fs/cgroup", mounts)

    def test_the_namespace_admits_a_privileged_pod(self):
        labels = docs("ceph-osd-priority/fleet.yaml")[0]["namespaceLabels"]
        self.assertEqual(labels["pod-security.kubernetes.io/enforce"], "privileged")

    def test_it_matches_the_name_the_osd_process_runs_as(self):
        self.assertIn('= "ceph-osd" ]', script())

    def test_it_sets_the_weight_and_reapplies(self):
        self.assertIn("WEIGHT=10000", script())
        self.assertIn("cpu.weight", script())
        self.assertIn("sleep 30", script())

    def test_it_logs_what_it_changed(self):
        # The weight is not readable from inside the OSD container, so the pod log is the
        # only proof of what the tuner did; a silent loop is indistinguishable from a broken
        # one that matches nothing.
        self.assertIn("cpu.weight ${cur:-?} -> $WEIGHT", script())

    def test_the_whole_thing_renders_as_valid_yaml_with_one_daemonset(self):
        kinds = [d["kind"] for d in docs("ceph-osd-priority/ceph-osd-priority-ds.yml")]
        self.assertEqual(sorted(kinds), ["ConfigMap", "DaemonSet"])


if __name__ == "__main__":
    unittest.main()
