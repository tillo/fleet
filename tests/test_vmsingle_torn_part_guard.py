"""vmsingle must not need a hand repair after an unclean stop (infra-ufnp6.5).

2026-10-03 and 2026-12-08: after a node reset, vmsingle panicked on start, once on a torn
`data/small/<month>/parts.json` and once on listed parts whose metadata.json counted rows
over empty timestamps.bin/values.bin (187 of them, accumulated since June). Both times the
fix was by hand, with vmsingle scaled to 0. The torn-guard initContainer
(monitoring-vm/vmsingle-torn-guard-cm.yml, wired in monitoring-vm/vmsingle.yml) now does
that repair before every start. These tests run the shipped script on synthetic trees:
it may move only what vmsingle cannot read, and it must never stop vmsingle from starting.
"""

from __future__ import annotations

import fcntl
import json
import os
import pathlib
import tempfile
import types
import unittest
import unittest.mock

import fleetlib

REPO = pathlib.Path(__file__).resolve().parent.parent
CM = "monitoring-vm/vmsingle-torn-guard-cm.yml"
VMSINGLE = "monitoring-vm/vmsingle.yml"
MONTH = "2026_12"


def load_guard() -> types.ModuleType:
    (cm,) = [d for d in fleetlib.load_docs(CM) if d.get("kind") == "ConfigMap"]
    mod = types.ModuleType("vm_torn_guard")
    exec(compile(cm["data"]["guard.py"], str(REPO / CM), "exec"), mod.__dict__)
    return mod


guard = load_guard()


def part(root, sub, name, rows=10, ts=b"x", vals=b"y", month=MONTH):
    d = pathlib.Path(root, "data", sub, month, name)
    d.mkdir(parents=True)
    (d / "metadata.json").write_text(json.dumps({"RowsCount": rows}))
    (d / "timestamps.bin").write_bytes(ts)
    (d / "values.bin").write_bytes(vals)
    return d


def write_list(root, small=(), big=(), month=MONTH, raw=None):
    p = pathlib.Path(root, "data", "small", month, "parts.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(raw if raw is not None else json.dumps({"Small": list(small), "Big": list(big)}))
    return p


def read_list(root, month=MONTH):
    return json.loads(pathlib.Path(root, "data", "small", month, "parts.json").read_text())


def quarantined(root):
    return sorted(p.name for q in pathlib.Path(root).glob("quarantine-*-auto") for p in q.iterdir())


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        pathlib.Path(self.root, "flock.lock").touch()

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self):
        return guard.guard(self.root, "T")


class LeavesHealthyDataAlone(Tree):
    def test_clean_tree_moves_nothing(self):
        part(self.root, "small", "a")
        part(self.root, "big", "b")
        before = write_list(self.root, ["a"], ["b"]).read_text()
        stats = self.run_guard()
        self.assertEqual(stats, {"months": 1, "lists_torn": 0, "names_dropped": 0, "parts_quarantined": 0})
        self.assertEqual(pathlib.Path(self.root, "data/small", MONTH, "parts.json").read_text(), before)
        self.assertEqual(quarantined(self.root), [])

    def test_empty_part_with_zero_rows_is_kept(self):
        part(self.root, "small", "a", rows=0, ts=b"", vals=b"")
        write_list(self.root, ["a"])
        self.assertEqual(self.run_guard()["parts_quarantined"], 0)
        self.assertTrue(pathlib.Path(self.root, "data/small", MONTH, "a").is_dir())

    def test_unlisted_torn_directory_is_left_for_vmsingle(self):
        part(self.root, "small", "a")
        part(self.root, "small", "orphan", ts=b"")
        write_list(self.root, ["a"])
        self.assertEqual(self.run_guard()["parts_quarantined"], 0)
        self.assertTrue(pathlib.Path(self.root, "data/small", MONTH, "orphan").is_dir())

    def test_metadata_without_a_row_count_is_left_alone(self):
        d = part(self.root, "small", "a", ts=b"")
        (d / "metadata.json").write_text("{}")
        write_list(self.root, ["a"])
        self.assertEqual(self.run_guard()["parts_quarantined"], 0)

    def test_part_without_metadata_is_left_alone(self):
        d = part(self.root, "small", "a", ts=b"")
        (d / "metadata.json").unlink()
        write_list(self.root, ["a"])
        self.assertEqual(self.run_guard()["parts_quarantined"], 0)


class RepairsWhatVmsinglePanicsOn(Tree):
    def test_listed_torn_small_part_is_quarantined_and_unlisted(self):
        part(self.root, "small", "good")
        part(self.root, "small", "torn", ts=b"")
        write_list(self.root, ["good", "torn"])
        stats = self.run_guard()
        self.assertEqual((stats["parts_quarantined"], stats["names_dropped"]), (1, 1))
        self.assertEqual(read_list(self.root), {"Small": ["good"], "Big": []})
        self.assertEqual(quarantined(self.root), [f"parts.json.small-{MONTH}.before", f"small-{MONTH}-torn"])

    def test_a_single_row_over_empty_files_is_torn(self):
        part(self.root, "small", "torn", rows=1, ts=b"")
        write_list(self.root, ["torn"])
        self.assertEqual(self.run_guard()["parts_quarantined"], 1)

    def test_before_copy_holds_the_original_list(self):
        part(self.root, "small", "torn", vals=b"")
        write_list(self.root, ["torn"])
        self.run_guard()
        before = pathlib.Path(self.root, "quarantine-T-auto", f"parts.json.small-{MONTH}.before")
        self.assertEqual(json.loads(before.read_text()), {"Small": ["torn"], "Big": []})

    def test_listed_torn_big_part_is_quarantined(self):
        part(self.root, "big", "torn", ts=b"")
        write_list(self.root, [], ["torn"])
        self.run_guard()
        self.assertEqual(read_list(self.root), {"Small": [], "Big": []})
        self.assertIn(f"big-{MONTH}-torn", quarantined(self.root))

    def test_listed_name_without_directory_is_dropped(self):
        part(self.root, "small", "good")
        write_list(self.root, ["good", "gone"])
        stats = self.run_guard()
        self.assertEqual((stats["names_dropped"], stats["parts_quarantined"]), (1, 0))
        self.assertEqual(read_list(self.root)["Small"], ["good"])

    def test_torn_list_is_moved_aside_and_torn_dirs_go_too(self):
        part(self.root, "small", "good")
        part(self.root, "small", "torn", ts=b"")
        write_list(self.root, raw='{"Small": ["good", "to')
        stats = self.run_guard()
        self.assertEqual((stats["lists_torn"], stats["parts_quarantined"]), (1, 1))
        self.assertFalse(pathlib.Path(self.root, "data/small", MONTH, "parts.json").exists())
        self.assertTrue(pathlib.Path(self.root, "data/small", MONTH, "good").is_dir())
        self.assertEqual(quarantined(self.root), [f"parts.json.small-{MONTH}.torn", f"small-{MONTH}-torn"])

    def test_list_of_the_wrong_shape_counts_as_torn(self):
        part(self.root, "small", "good")
        write_list(self.root, raw='{"Small": "good"}')
        self.assertEqual(self.run_guard()["lists_torn"], 1)

    def test_missing_list_checks_every_directory(self):
        part(self.root, "small", "good")
        part(self.root, "big", "torn", vals=b"")
        stats = self.run_guard()
        self.assertEqual((stats["lists_torn"], stats["parts_quarantined"]), (0, 1))

    def test_every_month_is_checked(self):
        part(self.root, "small", "t1", ts=b"", month="2026_11")
        write_list(self.root, ["t1"], month="2026_11")
        part(self.root, "small", "t2", ts=b"")
        write_list(self.root, ["t2"])
        stats = self.run_guard()
        self.assertEqual((stats["months"], stats["parts_quarantined"]), (2, 2))

    def test_second_run_is_clean(self):
        part(self.root, "small", "torn", ts=b"")
        write_list(self.root, ["torn"])
        self.run_guard()
        self.assertEqual(self.run_guard()["parts_quarantined"], 0)


class NeverBlocksVmsingle(Tree):
    def test_main_reports_clean(self):
        part(self.root, "small", "a")
        write_list(self.root, ["a"])
        with unittest.mock.patch("builtins.print") as out:
            self.assertEqual(guard.main(["guard", self.root]), 0)
        self.assertTrue(out.call_args.args[0].startswith("vm-torn-guard: clean months=1"))

    def test_main_reports_a_repair(self):
        part(self.root, "small", "torn", ts=b"")
        write_list(self.root, ["torn"])
        with unittest.mock.patch("builtins.print") as out:
            guard.main(["guard", self.root])
        self.assertIn("REPAIRED", out.call_args.args[0])

    def assert_repaired(self):
        with unittest.mock.patch("builtins.print") as out:
            guard.main(["guard", self.root])
        self.assertIn("REPAIRED", out.call_args.args[0])

    def test_a_dropped_name_alone_is_reported(self):
        part(self.root, "small", "good")
        write_list(self.root, ["good", "gone"])
        self.assert_repaired()

    def test_a_torn_list_alone_is_reported(self):
        part(self.root, "small", "good")
        write_list(self.root, raw="{")
        self.assert_repaired()

    def test_a_quarantine_without_a_list_is_reported(self):
        part(self.root, "small", "torn", ts=b"")
        self.assert_repaired()

    def test_default_root_is_the_vmsingle_data_path(self):
        with unittest.mock.patch.object(guard, "run", return_value="clean") as run,              unittest.mock.patch("builtins.print"):
            guard.main(["guard"])
        run.assert_called_once_with("/victoria-metrics-data")

    def test_held_lock_skips_without_touching_anything(self):
        part(self.root, "small", "torn", ts=b"")
        write_list(self.root, ["torn"])
        with open(os.path.join(self.root, "flock.lock"), "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with unittest.mock.patch("builtins.print") as out:
                self.assertEqual(guard.main(["guard", self.root]), 0)
        self.assertIn("skipped", out.call_args.args[0])
        self.assertEqual(read_list(self.root)["Small"], ["torn"])

    def test_missing_root_exits_zero(self):
        with unittest.mock.patch("builtins.print") as out:
            self.assertEqual(guard.main(["guard", os.path.join(self.root, "nope")]), 0)
        self.assertIn("ERROR FileNotFoundError", out.call_args.args[0])

    def test_unexpected_error_exits_zero(self):
        with unittest.mock.patch.object(guard, "guard", side_effect=RuntimeError("boom")), \
             unittest.mock.patch("builtins.print") as out:
            self.assertEqual(guard.main(["guard", self.root]), 0)
        self.assertIn("ERROR RuntimeError: boom", out.call_args.args[0])


class Wiring(unittest.TestCase):
    def setUp(self):
        (self.vms,) = [d for d in fleetlib.load_docs(VMSINGLE) if d.get("kind") == "VMSingle"]
        (self.init,) = self.vms["spec"]["initContainers"]

    def test_init_container_runs_the_shipped_script_on_the_data_volume(self):
        mounts = {m["name"]: m["mountPath"] for m in self.init["volumeMounts"]}
        self.assertEqual(mounts["data"], "/victoria-metrics-data")
        self.assertEqual(self.init["command"][-2:], [mounts["torn-guard"] + "/guard.py", "/victoria-metrics-data"])
        vols = {v["name"]: v for v in self.vms["spec"]["volumes"]}
        self.assertEqual(vols["torn-guard"]["configMap"]["name"], "vmsingle-torn-guard")

    def test_image_is_digest_pinned(self):
        self.assertRegex(self.init["image"], r"@sha256:[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
