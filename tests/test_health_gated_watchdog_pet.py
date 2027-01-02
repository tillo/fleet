"""A partial node hang must self-reset through the armed iLO watchdog (infra-vkv2).

systemd pets /dev/watchdog0 blindly (RuntimeWatchdogSec=120). In a partial hang (kubelet
dead, local disk stalled) PID 1 stays alive and keeps petting, so the armed iLO watchdog
never fires: 2026-09-03 qui/quo froze ~55 min until a hand reset. harvester-node-config/
hgwd.yml runs hgwd, which pets only while kubelet answers 127.0.0.1:10248/healthz AND a
4 KiB fsync on /var/lib/rancher (sda5) completes, and stops petting for good after 180 s
of failure so hpwdt.pretimeout=0 gives an out-of-band iLO reset 120 s later.

Two things these tests keep true:
  * one failing check alone never resets the node. A cluster-wide storage stall makes
    kubelet healthz fail while the local disk is fine; rebooting every node every 5 min is
    what hung_task_panic did on 2026-11-21 and 2026-12-08 (infra-ufnp6.1).
  * the take-over runs through /run/systemd/system.conf.d/ + `systemctl daemon-reload`:
    busctl cannot reach the systemd manager on these nodes (ENXIO for every property,
    measured 2026-12-17), so a unit built on it would never start.
"""

from __future__ import annotations

import contextlib
import importlib.util
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

import fleetlib

CR = "harvester-node-config/hgwd.yml"
WATCHDOG = "harvester-node-config/watchdog.yml"
HPWDT_TIMEOUT = 120


def cloudinit() -> dict:
    (ci,) = fleetlib.load_docs(CR)
    return ci


def declared() -> dict[str, dict]:
    stages = yaml.safe_load(cloudinit()["spec"]["contents"])["stages"]
    return {f["path"]: f for stage in stages.values() for step in stage for f in step["files"]}


def unit_text() -> str:
    return declared()["/run/systemd/system/hgwd.service"]["content"]


def unit_values() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in unit_text().splitlines():
        if "=" in line and not line.startswith(("#", "[", " ", "\t")):
            k, _, v = line.partition("=")
            out[k] = v
    return out


def load_hgwd():
    src = declared()["/run/hgwd/hgwd.py"]["content"]
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "hgwd.py"
        p.write_text(src)
        spec = importlib.util.spec_from_file_location("hgwd_under_test", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


def dropin_conf(text: str) -> dict[str, str]:
    return {k: v.strip() for k, v in (line.split("=", 1) for line in text.splitlines()
                                      if "=" in line and not line.strip().startswith(("#", "[")))}


class DeploymentShape(unittest.TestCase):
    def test_is_a_cloudinit_on_every_managed_node(self):
        ci = cloudinit()
        self.assertEqual((ci["apiVersion"], ci["kind"]), ("node.harvesterhci.io/v1beta1", "CloudInit"))
        self.assertEqual(ci["metadata"]["name"], "mdapi-hgwd")
        self.assertEqual(ci["spec"]["filename"], "95c_hgwd.yaml")
        # Widened after the supervised fault test on qua (2026-12-27): same selector as
        # watchdog.yml, so every node whose hpwdt is armed also gets the health gate.
        self.assertEqual(ci["spec"]["matchSelector"], {"harvesterhci.io/managed": "true"})

    def test_boot_stage_writes_ram_files_and_starts_the_unit(self):
        files = declared()
        mode = lambda v: int(v, 8) if isinstance(v, str) else v  # YAML reads 0755 as 493
        self.assertEqual(mode(files["/run/hgwd/hgwd.py"]["permissions"]), 0o755)
        self.assertEqual(mode(files["/run/systemd/system/hgwd.service"]["permissions"]), 0o644)
        stages = yaml.safe_load(cloudinit()["spec"]["contents"])["stages"]
        commands = [c for step in stages["boot"] for c in step.get("commands", [])]
        self.assertIn("systemctl daemon-reload", commands)
        self.assertTrue(any(c.startswith("systemctl start") and "hgwd.service" in c for c in commands))

    def test_takeover_uses_the_working_dropin_not_busctl(self):
        active = [l for l in unit_text().splitlines() if not l.lstrip().startswith("#")]
        self.assertNotIn("busctl", "\n".join(active))
        self.assertNotIn("RuntimeWatchdogUSec", "\n".join(active))
        v = unit_values()
        pre, post = v["ExecStartPre"], v["ExecStopPost"]
        self.assertIn("/run/systemd/system.conf.d/", pre)
        self.assertIn("RuntimeWatchdogSec=0", pre)
        self.assertIn("systemctl daemon-reload", pre)
        # ExecStopPost removes the drop-in and reloads, handing the device back to PID 1.
        self.assertIn("/run/systemd/system.conf.d/", post)
        self.assertIn("rm -f", post)
        self.assertIn("systemctl daemon-reload", post)

    def test_dropin_sorts_after_the_persistent_watchdog_dropin(self):
        # systemd applies system.conf.d files in filename order across directories: the
        # takeover file must sort after watchdog.yml's 10-watchdog.conf to override 120 s.
        (wd,) = fleetlib.load_docs(WATCHDOG)
        stages = yaml.safe_load(wd["spec"]["contents"])["stages"]
        persistent = [f["path"] for step in stages["boot"] for f in step["files"]
                      if f["path"].startswith("/etc/systemd/system.conf.d/")]
        self.assertTrue(persistent)
        conf = dropin_conf(next(f["content"] for step in stages["boot"] for f in step["files"]
                                if f["path"] in persistent))
        self.assertEqual(conf.get("RuntimeWatchdogSec"), "120")
        # The takeover drop-in is created by the unit; extract its name and settings.
        pre = unit_values()["ExecStartPre"]
        path = pre.split("> /run/systemd/system.conf.d/", 1)[1].split(".conf", 1)[0] + ".conf"
        self.assertTrue(path.startswith("zz-"), path)
        self.assertGreater(path, persistent[0].rsplit("/", 1)[1])
        body = pre.split('printf "', 1)[1].split('"', 1)[0].replace("\\n", "\n")
        take = dropin_conf(body)
        self.assertEqual(take.get("RuntimeWatchdogSec"), "0")
        self.assertEqual(take.get("RuntimeWatchdogPreSec"), "0")

    def test_unit_restarts_on_crash_and_never_squeezes_its_own_memory(self):
        v = unit_values()
        self.assertEqual(v["Restart"], "always")
        self.assertEqual(v["OOMScoreAdjust"], "-1000")
        self.assertEqual(v["ConditionPathExists"], "/dev/watchdog0")
        self.assertIn("/run/hgwd/hgwd.py", v["ExecStart"])

    def test_hgwd_only_pets_the_watchdog_and_never_resets_on_its_own(self):
        src = declared()["/run/hgwd/hgwd.py"]["content"]
        self.assertIn('WDT = "/dev/watchdog0"', src)
        self.assertIn("/var/lib/rancher/.hgwd-probe", src)
        self.assertIn("/run/hgwd.maint", src)
        self.assertNotIn("sysrq-trigger", src)
        self.assertNotIn("reboot(", src)
        # It closes without writing the magic-close byte, so the watchdog stays armed.
        self.assertNotIn('b"V"', src)


class HgwdLogic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_hgwd()

    def verdict(self, k, d, **kw):
        args = dict(maint=False, force_fail=False, armed=True, elapsed=10**6)
        args.update(kw)
        return self.m.verdict(k, d, **args)[0]

    @contextlib.contextmanager
    def probe_threads(self):
        """Record the probe threads disk_ok() starts and join them on exit, so a test reads
        the probe's outcome instead of racing the runner's fdatasync latency (infra-p4kk8)."""
        started: list[threading.Thread] = []

        class Recording(threading.Thread):
            def start(self):
                started.append(self)
                super().start()

        try:
            with mock.patch.object(self.m, "threading", mock.Mock(Thread=Recording)):
                yield started
        finally:
            for t in started:
                t.join()

    def test_only_both_checks_failing_is_a_wedge(self):
        # Cluster-wide storage stall: kubelet healthz fails, local sda5 write is fine.
        self.assertTrue(self.verdict(False, True))
        # Disk slow alone: kubelet has not caught up yet; do not reset on one signal.
        self.assertTrue(self.verdict(True, False))
        self.assertFalse(self.verdict(False, False))

    def test_never_resets_before_kubelet_was_healthy_once(self):
        self.assertTrue(self.verdict(False, False, armed=False))
        self.assertEqual(self.m.verdict(False, False, maint=False, force_fail=False,
                                        armed=False, elapsed=0), (True, False))
        self.assertTrue(self.verdict(True, False, armed=False))  # arms on first answer

    def test_boot_grace_holds_until_it_elapses(self):
        self.assertTrue(self.verdict(False, False, elapsed=1199))
        self.assertFalse(self.verdict(False, False, elapsed=1200))

    def test_maint_pets_even_when_everything_fails(self):
        self.assertTrue(self.verdict(False, False, maint=True, force_fail=True))

    def test_force_fail_stops_petting_once_armed(self):
        self.assertFalse(self.verdict(True, True, force_fail=True, elapsed=0))
        self.assertTrue(self.verdict(True, True, force_fail=True, armed=False))

    def test_should_pet_waits_the_whole_grace_then_stops(self):
        m = self.m
        bad, pet = m.should_pet(100.0, None, False)
        self.assertEqual(bad, 100.0)
        self.assertTrue(pet)
        self.assertTrue(m.should_pet(100.0 + m.UNHEALTHY_GRACE - 1, bad, False)[1])
        self.assertFalse(m.should_pet(100.0 + m.UNHEALTHY_GRACE, bad, False)[1])
        self.assertEqual(m.should_pet(500.0, bad, True), (None, True))

    def test_disk_probe_never_successful_counts_as_healthy(self):
        m = self.m
        self.assertTrue(m.disk_fresh(False, 10**9, 0.0))
        self.assertTrue(m.disk_fresh(True, 100.0, 100.0 - m.DISK_STALE + 0.1))
        self.assertFalse(m.disk_fresh(True, 100.0, 100.0 - m.DISK_STALE))

    def test_thresholds_fit_the_120s_hardware_watchdog(self):
        m = self.m
        self.assertLess(m.PET_EVERY * 4, HPWDT_TIMEOUT)
        self.assertLess(m.KUBELET_TIMEOUT + m.PET_EVERY, HPWDT_TIMEOUT)
        self.assertGreater(m.UNHEALTHY_GRACE, m.KUBELET_TIMEOUT + m.DISK_TIMEOUT)
        self.assertLessEqual(m.UNHEALTHY_GRACE + HPWDT_TIMEOUT, 600)
        self.assertTrue(m.DISK_PROBE.startswith("/var/lib/rancher/"))

    def test_disk_probe_writes_fdatasyncs_and_marks_fresh(self):
        m = self.m
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "probe"
            with mock.patch.object(m, "DISK_PROBE", str(target)):
                state = {"busy": False, "ok_at": 0.0, "ever_ok": False}
                with self.probe_threads() as started:
                    self.assertTrue(m.disk_ok(state))  # never succeeded yet -> healthy
                self.assertEqual(len(started), 1)
                self.assertTrue(state["ever_ok"])
                self.assertFalse(state["busy"])
                self.assertEqual(target.stat().st_size, 4096)
                with self.probe_threads():
                    self.assertTrue(m.disk_ok(state))

    def test_stalled_sync_never_blocks_the_loop_nor_stacks_probes(self):
        m = self.m
        release = threading.Event()
        real_sync = m.os.fdatasync

        def stalled_sync(fd):
            release.wait(10)
            real_sync(fd)

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(m, "DISK_PROBE", str(Path(d) / "probe")), \
                mock.patch.object(m.os, "fdatasync", stalled_sync):
            state = {"busy": False, "ok_at": 0.0, "ever_ok": False}
            with self.probe_threads() as started:
                try:
                    # Both calls return while the write is stuck (in D state it never would),
                    # and the second starts no thread behind the first.
                    self.assertTrue(m.disk_ok(state))
                    self.assertTrue(m.disk_ok(state))
                    self.assertTrue(state["busy"])
                    self.assertEqual(len(started), 1)
                finally:
                    release.set()
            self.assertTrue(state["ever_ok"])
            self.assertFalse(state["busy"])

    def test_failed_probe_is_fail_safe_until_one_ever_succeeds(self):
        m = self.m
        with mock.patch.object(m, "DISK_PROBE", "/nonexistent-dir/.hgwd-probe"):
            state = {"busy": False, "ok_at": 0.0, "ever_ok": False}
            with self.probe_threads() as started:
                self.assertTrue(m.disk_ok(state))
            self.assertEqual(len(started), 1)
            self.assertFalse(state["busy"])
            self.assertFalse(state["ever_ok"])
            with self.probe_threads():
                self.assertTrue(m.disk_ok(state))

    def test_check_swallows_its_own_exceptions_into_healthy(self):
        m = self.m
        with mock.patch.object(m, "kubelet_ok", side_effect=RuntimeError("boom")), \
                mock.patch.object(m.os.path, "exists", return_value=False):
            healthy, armed, reason = m.check({"busy": False, "ok_at": 0.0, "ever_ok": False},
                                             True, time.monotonic() - 10**6)
        self.assertTrue(healthy)
        self.assertEqual(armed, True)
        self.assertEqual(reason, "error")


if __name__ == "__main__":
    unittest.main()
