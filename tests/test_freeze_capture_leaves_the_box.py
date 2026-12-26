"""A node that freezes must leave its last kernel words behind (infra-m42.10, infra-kd3t).

quo 11-17/11-18 and qui 11-20: the whole box froze, systemd stopped petting the hpwdt watchdog
and iLO hard-reset it ~120 s later. Nothing survived: the journal lives on the disk the freeze
blocks, pstore/ERST is filled only by a panic, and console_loglevel was 1 (EMERG only).

So, with the capture kept on the box (netconsole dropped 2026-12-23, infra-m42.20):
  * every panic (softlockup_panic, oops; hung_task_panic retired 2026-12-08) prints all-CPU backtraces and the
    D-state tasks (panic_print 0x40|0x80, v6.12 kernel/panic.c) before kmsg_dump writes ERST.

And one thing it must NOT do: arm the hpwdt pretimeout while hpwdt.kdumptimeout is -1 (the
default, read-only, boot-time). hpwdt's NMI handler then calls hpwdt_stop() BEFORE panicking
(v6.12 drivers/watchdog/hpwdt.c hpwdt_pretimeout), so a panic that hangs writing ERST leaves the
node frozen with no hardware reset at all: 2026-09-03, qui and quo sat ~55 min until a hand
reset. hpwdt accepts a runtime pretimeout of 9 s (proven on quarto 2026-11-21, reverted), so the
guard has to live here, not in the driver. The boot stage therefore writes RuntimeWatchdogPreSec
to /run only when /sys/module/hpwdt/parameters/kdumptimeout reads >= 0, and removes it
otherwise: no static file can arm the pretimeout, and the tests below run both branches.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

import fleetlib

LOCKUP_PANIC = "harvester-node-config/lockup-panic.yml"
WATCHDOG = "harvester-node-config/watchdog.yml"

PANIC_PRINT_ALL_CPU_BT = 0x40
PANIC_PRINT_BLOCKED_TASKS = 0x80
PANIC_PRINT_TASK_INFO = 0x01  # every task's stack: far too long for a 9-120 s panic window


def _cloudinit(rel: str) -> dict:
    (cloudinit,) = fleetlib.load_docs(rel)
    return cloudinit


def _stages(rel: str) -> dict:
    return yaml.safe_load(_cloudinit(rel)["spec"]["contents"])["stages"]


def _conf(text: str) -> dict[str, str]:
    return {k: v.strip() for k, v in re.findall(r"^\s*([\w.]+)\s*=\s*(.+)$", text, re.M)}


def _stage_sysctls(rel: str, stage: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for step in _stages(rel)[stage]:
        for f in step.get("files", []):
            if f["path"].startswith("/etc/sysctl.d/"):
                out.update(_conf(f["content"]))
    return out


class NoNetconsole(unittest.TestCase):
    def test_no_node_config_sends_the_kernel_log_off_the_box(self):
        # Dropped 2026-12-23 (infra-m42.10, infra-m42.20): netconsole was opt-in on a label no
        # node carried, and netpoll on mgmt-br refuses every VM veth. Freeze capture is ERST
        # pstore + panic_print + the gated 9 s pretimeout; nothing listens on the router.
        node_config = fleetlib.repo_root() / "harvester-node-config"
        hits = [p.name for p in sorted(node_config.glob("*.y*ml"))
                if re.search(r"netconsole", p.read_text(), re.I)]
        self.assertEqual(hits, [])


class PanicDump(unittest.TestCase):
    def test_soft_lockup_dumps_every_cpu(self):
        self.assertEqual(_stage_sysctls(LOCKUP_PANIC, "boot")["kernel.softlockup_all_cpu_backtrace"], "1")

    def test_panic_prints_cpu_backtraces_and_blocked_tasks_but_not_every_task(self):
        bits = int(_stage_sysctls(LOCKUP_PANIC, "boot")["kernel.panic_print"], 0)
        self.assertTrue(bits & PANIC_PRINT_ALL_CPU_BT)
        self.assertTrue(bits & PANIC_PRINT_BLOCKED_TASKS)
        self.assertFalse(bits & PANIC_PRINT_TASK_INFO)


def _pretimeout_command() -> str:
    (step,) = _stages(WATCHDOG)["boot"]
    hits = [c for c in step.get("commands", []) if "RuntimeWatchdogPreSec" in c]
    if len(hits) != 1:
        raise AssertionError(
            "expected exactly one boot command that writes the pretimeout drop-in, "
            f"found {len(hits)} — a gate that is not there cannot be tested")
    return hits[0]


def run_pretimeout_gate(kdumptimeout: str | None, armed_before: bool = False):
    """Run the boot-stage gate against a stub systemctl and a fake kdumptimeout."""
    tmp = Path(tempfile.mkdtemp(prefix="watchdog-test-"))
    bindir = tmp / "bin"
    bindir.mkdir()
    stub = bindir / "systemctl"
    stub.write_text('#!/bin/sh\necho "$*" >> "$STUB_LOG"\n')
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    kdt = tmp / "kdumptimeout"
    if kdumptimeout is not None:
        kdt.write_text(kdumptimeout + "\n")
    runconf = tmp / "system.conf.d"
    conf = runconf / "20-pretimeout.conf"
    if armed_before:
        runconf.mkdir(parents=True)
        conf.write_text("[Manager]\nRuntimeWatchdogPreSec=9s\n")
    env = {**os.environ, "PATH": f"{bindir}:/usr/bin:/bin",
           "STUB_LOG": str(tmp / "calls.log"), "KDUMPTIMEOUT_PATH": str(kdt),
           "SYSTEMD_RUN_CONF": str(runconf)}
    proc = subprocess.run(["sh", "-c", _pretimeout_command()], env=env,
                          capture_output=True, text=True, timeout=30)
    return proc, conf, tmp / "calls.log"


class WatchdogPretimeout(unittest.TestCase):
    def test_the_static_config_never_arms_the_pretimeout(self):
        (step,) = _stages(WATCHDOG)["boot"]
        conf = "".join(f["content"] for f in step["files"])
        self.assertIsNone(
            re.search(r"^\s*RuntimeWatchdogPreSec\s*=", conf, re.M),
            "the pretimeout must come from the gated boot command, never from a file that "
            "is written whatever kdumptimeout reads")

    def test_pretimeout_is_armed_when_the_driver_lets_the_reset_land(self):
        for value in ("0", "1", "14"):
            with self.subTest(kdumptimeout=value):
                proc, conf, calls = run_pretimeout_gate(value)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(conf.exists())
                self.assertEqual(_conf(conf.read_text())["RuntimeWatchdogPreSec"], "9s")
                self.assertIn("daemon-reexec", calls.read_text())

    def test_pretimeout_stays_off_while_kdumptimeout_stops_the_watchdog(self):
        # -1 is the driver default: hpwdt_pretimeout() calls hpwdt_stop() before panicking.
        proc, conf, calls = run_pretimeout_gate("-1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(conf.exists())
        self.assertIn("daemon-reexec", calls.read_text())

    def test_an_unreadable_kdumptimeout_stays_off(self):
        for value in (None, "", "unreadable"):
            with self.subTest(kdumptimeout=value):
                proc, conf, _ = run_pretimeout_gate(value)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertFalse(conf.exists())

    def test_a_drop_in_left_by_a_previous_boot_is_removed(self):
        # /run is tmpfs, but a lost grubenv arg must never leave an old arm in place.
        proc, conf, _ = run_pretimeout_gate("-1", armed_before=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(conf.exists())


if __name__ == "__main__":
    unittest.main()
