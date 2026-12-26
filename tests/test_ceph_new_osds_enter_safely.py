"""A new Ceph OSD must enter the cluster holding no data, with discard on, on a stable 80% partition.

infra-3lnxw (user policy 2026-11-06, quarto SanDisk x3 deployed 2026-12-02):

* `osd_crush_initial_weight = 0`: Ceph otherwise gives a new OSD its full size as CRUSH weight
  the moment it boots, and every PG that maps to it starts backfilling at once. On DRAM-less
  consumer SSDs that is the stall trigger of 2026-11-04. At weight 0 an OSD holds nothing until
  Windmill `ceph_osd_stepped_fill` raises it in steps. It only applies when an OSD is first
  created; existing OSDs keep their weight across restarts.
* `bdev_enable_discard = true` + `bdev_async_discard_threads >= 1`: BlueStore never TRIMs by
  default, so a freed block stays mapped and the drive drifts to 100% mapped. On the P420i LDs
  (`discard_max_bytes=0`) it is a no-op.
* quarto's drives sit on a TRIM-capable passthrough path and are given to Ceph as an 80%
  partition (the never-written 20% tail is the spare area). They are named by `wwn-…-part1`,
  never `/dev/sdX`, which re-enumerates.

These must be in `configOverride` (ceph.conf), not the mon config-db: ceph-volume runs mkfs with
`--no-mon-config`, and a value in this file beats the mon db on daemon start.
"""

from __future__ import annotations

import configparser
import re
import unittest

import yaml

from tests.fleetlib import repo_root

WWN_PART1 = re.compile(r"^/dev/disk/by-id/wwn-0x[0-9a-f]{16}-part1$")


def values() -> dict:
    return yaml.safe_load((repo_root() / "rook-ceph-cluster" / "values.yml").read_text())


def osd_conf(override: str) -> dict[str, str]:
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.read_string(override)
    return dict(cp["osd"]) if cp.has_section("osd") else {}


def conf_problems(osd: dict[str, str]) -> list[str]:
    out = []
    if osd.get("osd_crush_initial_weight") != "0":
        out.append("osd_crush_initial_weight is not 0: a new OSD would take its full share at once")
    if osd.get("bdev_enable_discard") != "true":
        out.append("bdev_enable_discard is not true")
    threads = osd.get("bdev_async_discard_threads", "0")
    if not threads.isdigit() or int(threads) < 1:
        out.append("bdev_async_discard_threads < 1: discard would run synchronously in the write path")
    return out


def device_problems(devices: list[dict]) -> list[str]:
    paths = [d.get("fullpath", "") for d in devices]
    out = [f"{p}: not /dev/disk/by-id/wwn-…-part1" for p in paths if not WWN_PART1.match(p)]
    out += [f"{p}: listed {paths.count(p)} times" for p in sorted(set(paths)) if paths.count(p) > 1]
    return out


def quarto_devices_of_class(device_class: str) -> list[dict]:
    nodes = values()["cephClusterSpec"]["storage"]["nodes"]
    quarto = next((n for n in nodes if n["name"] == "quarto"), None)
    assert quarto is not None, "quarto is not a Ceph storage node"
    return [d for d in quarto["devices"] if d.get("config", {}).get("deviceClass") == device_class]


class NewOsdsEnterSafely(unittest.TestCase):
    def test_new_osds_start_empty_and_discard(self):
        self.assertEqual(conf_problems(osd_conf(values()["configOverride"])), [])

    def test_quarto_gives_ceph_three_stable_partitions(self):
        ssd = quarto_devices_of_class("ssd")
        self.assertEqual(len(ssd), 3)
        self.assertEqual(device_problems(ssd), [])

    def test_quarto_gives_the_fio_class_one_100g_partition_like_its_peers(self):
        # 2026-12-07: PX600 2.6 TB, GPT label quarto-fio2 (fiob1, 100 GiB), same shape as
        # qui/quo/qua-fio2. by-partlabel because fioaN/fiobN flip between the two cards.
        fio = [d["fullpath"] for d in quarto_devices_of_class("fio")]
        self.assertEqual(fio, ["/dev/disk/by-partlabel/quarto-fio2"])
        self.assertNotIn("ceph", fio[0].rsplit("/", 1)[-1])  # ceph-volume rejects such labels

    def test_conf_problems_catches_each_failure_mode(self):
        good = {"osd_crush_initial_weight": "0", "bdev_enable_discard": "true",
                "bdev_async_discard_threads": "1"}
        self.assertEqual(conf_problems(good), [])
        for key, bad in [("osd_crush_initial_weight", "-1"), ("bdev_enable_discard", "false"),
                         ("bdev_async_discard_threads", "0"), ("bdev_async_discard_threads", "x")]:
            with self.subTest(key=key, bad=bad):
                self.assertEqual(len(conf_problems({**good, key: bad})), 1)
        self.assertEqual(len(conf_problems({})), 3)

    def test_device_problems_catches_each_failure_mode(self):
        ok = "/dev/disk/by-id/wwn-0x5001b448c6c7d9a8-part1"
        self.assertEqual(device_problems([{"fullpath": ok}]), [])
        self.assertEqual(len(device_problems([{"fullpath": "/dev/sda1"}])), 1)
        self.assertEqual(len(device_problems([{"fullpath": ok[:-6]}])), 1)  # whole disk, no partition
        self.assertEqual(len(device_problems([{"fullpath": ok}, {"fullpath": ok}])), 1)


if __name__ == "__main__":
    unittest.main()
