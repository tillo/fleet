"""system.slice must outrank pod IO while a Ceph OSD saturates the shared controller.

infra-tmore.11 (2026-12-10): the OS logical volume shares the P420i/P408i controller with
every Ceph OSD (measured in infra-tmore.5), so a pod burst can starve kubelet, containerd
and journald on the OS disk. That is the first link of the 12-09 cascade — the node stops
answering before anything about Ceph looks wrong. The p420i queue cap bounds how many
slots one OSD may hold; this CR decides who wins the slots that remain, by raising
system.slice's cgroup v2 io.weight from the default 100.

The test pins the properties that make that true and nothing that makes it brittle:

* every managed node gets it (the match selector, not a node list);
* the weight is written as a systemd slice drop-in that survives a reboot, and applied at
  runtime so the boot does not need a second one;
* only system.slice is touched: a drop-in on kubepods.slice would instead CAP the pods,
  which is a different (and unproven) policy;
* the file name does not collide with another CloudInit in the same bundle, because two
  CRs writing one filename is a silent last-writer-wins.
"""

from __future__ import annotations

import pathlib
import unittest

import yaml

from tests.fleetlib import repo_root

BUNDLE = "harvester-node-config"
CR_FILE = f"{BUNDLE}/system-slice-io-weight.yml"
DROPIN_DIR = "/etc/systemd/system/system.slice.d/"


def load_cr() -> dict:
    return yaml.safe_load((repo_root() / CR_FILE).read_text())


def load_contents(cr: dict) -> dict:
    return yaml.safe_load(cr["spec"]["contents"])


def boot_stage(contents: dict) -> dict:
    stages = contents.get("stages") or {}
    boot = stages.get("boot") or []
    if len(boot) != 1:
        raise AssertionError(f"expected exactly one boot stage, got {len(boot)}")
    return boot[0]


def dropin_files(contents: dict) -> list[dict]:
    files = boot_stage(contents).get("files") or []
    return [f for f in files if str(f.get("path", "")).startswith(DROPIN_DIR)]


class SystemSliceIoWeight(unittest.TestCase):
    def setUp(self) -> None:
        self.cr = load_cr()
        self.contents = load_contents(self.cr)

    def test_selects_every_managed_node(self) -> None:
        self.assertEqual(self.cr["kind"], "CloudInit")
        self.assertEqual(self.cr["spec"]["matchSelector"],
                         {"harvesterhci.io/managed": "true"})

    def test_filename_does_not_collide_with_another_cloudinit(self) -> None:
        bundle = repo_root() / BUNDLE
        name = self.cr["spec"]["filename"]
        others = []
        for path in bundle.glob("*.y*ml"):
            if path.name == pathlib.Path(CR_FILE).name:
                continue
            for doc in yaml.safe_load_all(path.read_text()):
                if isinstance(doc, dict) and doc.get("kind") == "CloudInit":
                    others.append(doc["spec"].get("filename"))
        self.assertNotIn(name, others, f"{name} is already written by another CloudInit")

    def test_writes_exactly_one_system_slice_dropin(self) -> None:
        files = dropin_files(self.contents)
        self.assertEqual(len(files), 1, "exactly one system.slice drop-in expected")
        f = files[0]
        self.assertTrue(f["path"].endswith(".conf"))
        # node-manager takes permissions as DECIMAL: 420 == 0o644, the same mode the
        # p420i udev rule uses.
        self.assertEqual(int(f["permissions"]), 420)
        self.assertEqual(int(f["owner"]), 0)
        self.assertEqual(int(f["group"]), 0)

    def test_dropin_is_a_slice_weight(self) -> None:
        text = dropin_files(self.contents)[0]["content"]
        self.assertIn("[Slice]", text)
        weights = [ln.split("=", 1)[1].strip() for ln in text.splitlines()
                   if ln.strip().startswith("IOWeight=")]
        self.assertEqual(len(weights), 1, "one IOWeight line expected")
        weight = int(weights[0])
        self.assertGreaterEqual(weight, 200, "below 200 the host services barely gain")
        self.assertLessEqual(weight, 10000, "systemd's maximum makes pods unserviceable")

    def test_touches_only_system_slice(self) -> None:
        for f in boot_stage(self.contents).get("files") or []:
            self.assertIn("system.slice", f["path"],
                          f"unexpected file target {f['path']}")

    def test_reloads_systemd_and_applies_without_reboot(self) -> None:
        cmds = [str(c) for c in boot_stage(self.contents).get("commands") or []]
        joined = "\n".join(cmds)
        self.assertIn("systemctl daemon-reload", joined)
        self.assertRegex(joined, r"set-property\s+system\.slice\s+IOWeight=\d+")


if __name__ == "__main__":
    unittest.main()
