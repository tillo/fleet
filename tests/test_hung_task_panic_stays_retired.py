"""A task stuck in D state must not panic a node (infra-ufnp6.1, retires infra-m42.11).

lockup-panic.yml used to set kernel.hung_task_panic=1. A blocked task cannot tell a local
wedge from a cluster-wide storage stall, and the panic turned both into node resets:

  * 2026-11-21: at 300 s it panicked quarto and reset quo in the same second during a Ceph
    stall, turning a two-node outage into a full-cluster reset (infra-m42.11).
  * 2026-12-08: at 1800 s it still fired. quo panicked at ~09:20Z, 1800 s after its iSCSI
    deadlock began, and then hung in POST. With all 25 OSDs down, qui panicked at 11:23Z on
    an rbd map that had waited 1802 s, and every node rebooted about an hour after booting.
    No timeout outlasts a full Ceph outage.

So the hung-task panic stays off. The escalations that only fire on a genuinely stuck CPU
(softlockup_panic) or a kernel bug (panic_on_oops) stay on, and hung_task_timeout_secs is
kept short so the blocked-task warning and its stack land in the journal and on netconsole
within minutes instead of never.
"""

import re
import unittest

import yaml

import fleetlib

FILE = "harvester-node-config/lockup-panic.yml"
MAX_WARN_TIMEOUT_SECS = 600


def sysctls() -> dict[str, str]:
    (cloudinit,) = fleetlib.load_docs(FILE)
    stages = yaml.safe_load(cloudinit["spec"]["contents"])["stages"]
    conf = stages["boot"][0]["files"][0]["content"]
    return dict(re.findall(r"^\s*([\w.]+)\s*=\s*(\S+)", conf, re.M))


class HungTaskPanicRetired(unittest.TestCase):
    def test_hung_task_never_panics(self):
        self.assertEqual(sysctls()["kernel.hung_task_panic"], "0")

    def test_real_lockups_and_oopses_still_panic(self):
        s = sysctls()
        self.assertEqual(s["kernel.softlockup_panic"], "1")
        self.assertEqual(s["kernel.panic_on_oops"], "1")

    def test_blocked_task_warning_arrives_within_minutes(self):
        # With the panic off, the timeout only decides when the stack trace is logged.
        self.assertLessEqual(int(sysctls()["kernel.hung_task_timeout_secs"]), MAX_WARN_TIMEOUT_SECS)


if __name__ == "__main__":
    unittest.main()
