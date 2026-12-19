"""The jump entrypoint starts the gortex daemon at boot, late, capped and detached.

gortex (infra-v6nmb) serves a code graph to every coding-agent session on the seat over
one daemon; `gortex mcp` only proxies to it. A roll kills the daemon, so step 5e starts it
again. Measured 2026-12-15 on this seat: a warm start over five repos peaks at 375 MB,
but one large tree took it to 1.1 GiB, the size of the single-pod bursts that stalled
quo (memory quo_stalls_are_single_pod_bursts…_2026_12_14). So the start is pinned to
come AFTER herdr (staggered), under GOMEMLIMIT and at low CPU/IO priority.

The rest is herdr's shape (step 5d): as tillo, backgrounded, guarded by `command -v`.
"""

import re
import shutil
import subprocess
import unittest

import fleetlib

CM = "jump/jump-entrypoint-cm.yml"
START_MARK = "# 5e. gortex daemon"
END_MARK = "# 6. sslh front door"


def entrypoint():
    return fleetlib.load_docs(CM)[0]["data"]["entrypoint.sh"]


def step_5e():
    text = entrypoint()
    start, end = text.find(START_MARK), text.find(END_MARK)
    return text[start:end] if start >= 0 and end > start else ""


def default_of(block, knob):
    m = re.search(knob + r'="\$\{' + knob + r':-(\d+)\}"', block)
    return int(m.group(1)) if m else None


class GortexBootStep(unittest.TestCase):
    def test_step_sits_after_herdr_and_before_the_front_door(self):
        script = entrypoint()
        self.assertTrue(step_5e(), f"{START_MARK} is missing from {CM}")
        self.assertLess(script.find("# 5d. herdr"), script.find(START_MARK))

    def test_starts_the_daemon_detached_as_tillo_in_the_background(self):
        block = step_5e()
        self.assertRegex(block, r"gortex daemon start --detach")
        su_at = block.find('su - tillo -c "$start"')
        self.assertGreaterEqual(su_at, 0, "as root it would own ~/.gortex on the PVC")
        self.assertRegex(block[su_at:], r"(?m)^\s*\)\s*&", "a foreground start delays exec sslh")

    def test_memory_and_priority_are_capped(self):
        block = step_5e()
        self.assertRegex(block, r"GOMEMLIMIT=\d+MiB")
        self.assertRegex(block, r"nice -n \d+ ionice -c 3")
        self.assertIn("DO_NOT_TRACK=1", block)

    def test_starts_after_herdr(self):
        delay = default_of(step_5e(), "GORTEX_BOOT_DELAY")
        herdr = default_of(entrypoint(), "HERDR_BOOT_DELAY")
        self.assertIsNotNone(delay)
        self.assertGreater(delay, herdr, "stagger: herdr restores the workspace first")
        self.assertLessEqual(delay, 300)

    def test_missing_binary_only_warns(self):
        block = step_5e()
        self.assertIn("if command -v gortex", block)
        self.assertIn("WARN: gortex not in this image", block)
        self.assertIn(".local/state/gortex/boot.log", block)

    def test_shell_syntax_when_bash_is_available(self):
        if shutil.which("bash") is None:  # the fleet-validate image is alpine
            self.skipTest("bash not installed")
        r = subprocess.run(["bash", "-n"], input=entrypoint(), text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
