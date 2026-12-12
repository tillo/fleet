"""ceph-volume-inventory: the hourly Ceph image/subvolume listing (infra-b2bz6.1.1).

WHY THIS FILE EXISTS (2026-12-07)
User decision: any volume no PersistentVolume references must alert. Longhorn is covered by
f/probe/pv_reclaim_policy_analysis directly; Ceph is not reachable from Windmill, so a CronJob
in rook-ceph writes the inventory to a ConfigMap the probe reads.

WHAT IS ASSERTED
- the script (embedded in ceph-volume-inventory/script.yml) derives RBD pools and CephFS
  filesystems from Ceph instead of pinning names, and writes one line per volume;
- the job runs the same Ceph image as the toolbox, so the two move together under Renovate;
- the cephx identity is read-only.
"""
from __future__ import annotations

import json
import types
import unittest

import fleetlib

BUNDLE = "ceph-volume-inventory/"


def script_module():
    cm = next(d for d in fleetlib.load_docs(BUNDLE + "script.yml") if d)
    mod = types.ModuleType("inventory")
    exec(compile(cm["data"]["inventory.py"], "inventory.py", "exec"), mod.__dict__)
    return mod


POOLS = json.dumps([
    {"pool_name": ".mgr", "application_metadata": {"mgr": {}}},
    {"pool_name": "ceph-blockpool", "application_metadata": {"rbd": {}}},
    {"pool_name": "ceph-filesystem-data0", "application_metadata": {"cephfs": {}}},
])
FS = json.dumps([{"name": "ceph-filesystem"}])
GROUPS = json.dumps([{"name": "csi"}, {"name": "_nogroup"}])


class Inventory(unittest.TestCase):
    def setUp(self):
        self.m = script_module()

    def test_rbd_pools_come_from_application_metadata(self):
        self.assertEqual(self.m.rbd_pools(POOLS), ["ceph-blockpool"])

    def test_filesystems_and_groups_are_parsed(self):
        self.assertEqual(self.m.names(FS), ["ceph-filesystem"])
        self.assertEqual(self.m.names(GROUPS), ["csi", "_nogroup"])

    def test_collect_writes_pool_slash_image_and_fs_slash_group_slash_subvolume(self):
        calls = {
            ("ceph", "osd", "pool", "ls", "detail", "--format", "json"): POOLS,
            ("rbd", "ls", "-p", "ceph-blockpool"): "csi-vol-a\ncsi-snap-b\n",
            ("ceph", "fs", "ls", "--format", "json"): FS,
            ("ceph", "fs", "subvolumegroup", "ls", "ceph-filesystem", "--format", "json"): GROUPS,
            ("ceph", "fs", "subvolume", "ls", "ceph-filesystem", "csi", "--format", "json"):
                json.dumps([{"name": "csi-vol-c"}]),
            ("ceph", "fs", "subvolume", "ls", "ceph-filesystem", "_nogroup", "--format", "json"): "[]",
        }
        out = self.m.collect(lambda *argv: calls[argv], now=1765000000)
        self.assertEqual(out, {
            "rbd": "ceph-blockpool/csi-snap-b\nceph-blockpool/csi-vol-a\n",
            "cephfs": "ceph-filesystem/csi/csi-vol-c\n",
            "generated": "1765000000",
        })

    def test_an_empty_listing_is_written_as_empty_not_skipped(self):
        calls = {("ceph", "osd", "pool", "ls", "detail", "--format", "json"): "[]",
                 ("ceph", "fs", "ls", "--format", "json"): "[]"}
        out = self.m.collect(lambda *argv: calls[argv], now=1)
        self.assertEqual(out, {"rbd": "", "cephfs": "", "generated": "1"})

    def test_a_failing_ceph_command_aborts_the_run(self):
        def boom(*argv):
            raise RuntimeError("ceph down")
        with self.assertRaises(RuntimeError):
            self.m.collect(boom, now=1)


class Bundle(unittest.TestCase):
    def test_job_image_is_the_toolbox_image(self):
        values = fleetlib.load_docs("rook-ceph-cluster/values.yml")[0]
        cron = next(d for d in fleetlib.load_docs(BUNDLE + "cronjob.yml") if d)
        image = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["image"]
        self.assertEqual(image, values["toolbox"]["image"])

    def test_cephx_identity_is_read_only(self):
        client = next(d for d in fleetlib.load_docs(BUNDLE + "cephclient.yml") if d)
        caps = client["spec"]["caps"]
        self.assertEqual(caps["mon"], "allow r")
        self.assertEqual(caps["mgr"], "allow r")
        self.assertEqual(caps["osd"], "profile rbd-read-only")


if __name__ == "__main__":
    unittest.main()
