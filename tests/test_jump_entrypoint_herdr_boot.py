"""The jump entrypoint starts herdr at boot, detached, without costing the front door.

A roll SIGKILLs the herdr server. Until 2026-12-05 nothing in the pod restarted it: the
only other starter was `herdr-agent.sh ensure_server()`, reached from the Windmill tick
only when a spooled agent job is due, so a roll with an empty spool left herdr down until
someone typed `herdr`. Measured twice that day: 37 and 54 minutes.

Step 5d starts it. Four properties are load-bearing and none of them is visible in a
diff, so they are pinned here:

* `setsid` — a server that is not its own session leader reads "stopped or incompatible"
  to herdr's saved-machine check (`src/remote/restart_policy.rs`, `detached_server_daemon`),
  and the Mac's Herdr app then shows the machine red forever.
* the whole start is backgrounded — it sleeps before starting, so a foreground call would
  delay `exec sslh` and the pod would fail its readiness probe.
* `su - tillo -c` — a root-owned server writes root-owned state into the home PVC.
* `su -w HTTPS_PROXY,HTTP_PROXY,NO_PROXY` — `su -` resets the env, and the server's
  own herdr.dev updater (and every pane, which inherits the server's env) would then go
  straight to the internet, which the jump-bastion egress fence denies (infra-zrct).
  Only those three pass; no HERDR_* may leak in.
* the `command -v herdr` guard — an image without the binary must WARN, not abort the
  entrypoint under `set -e`.

Step 5b (moshi-hook) sets the same shape; this file pins the second instance rather than
trusting the comment.
"""

import re
import shutil
import subprocess
import unittest

import fleetlib

CM = "jump/jump-entrypoint-cm.yml"
START_MARK = "# 5d. herdr TUI server"
END_MARK = "# 6. sslh front door"
SU = 'su -w HTTPS_PROXY,HTTP_PROXY,NO_PROXY - tillo -c "$start"'


def entrypoint():
    return fleetlib.load_docs(CM)[0]["data"]["entrypoint.sh"]


def step_5d(script=None):
    """The step-5d section, from its banner to the sslh banner ('' when absent)."""
    text = entrypoint() if script is None else script
    start = text.find(START_MARK)
    end = text.find(END_MARK)
    return text[start:end] if start >= 0 and end > start else ""


class HerdrBootStep(unittest.TestCase):
    def test_step_exists_before_the_front_door(self):
        script = entrypoint()
        self.assertTrue(step_5d(script), f"{START_MARK} is missing from {CM}")
        self.assertLess(script.find(START_MARK), script.find(END_MARK))

    def test_start_is_detached_with_setsid(self):
        block = step_5d()
        self.assertRegex(block, r"setsid\s+nohup\s+herdr\s+server",
                         "herdr must be started with setsid: a non-detached server reads "
                         "as 'stopped or incompatible' to a saved machine")

    def test_runs_as_the_login_user(self):
        self.assertIn(SU, step_5d(),
                      "the server must run as tillo (as root it owns state in the home PVC), "
                      "keeping only the pod's proxy env")

    def test_start_is_backgrounded_within_the_block(self):
        block = step_5d()
        su_at = block.find(SU)
        self.assertGreaterEqual(su_at, 0)
        tail = block[su_at:]
        self.assertRegex(tail, r"(?m)^\s*\)\s*&",
                         "the start must run inside `( ... ) &`; a foreground call delays "
                         "`exec sslh` and the readiness probe fails")

    def test_missing_binary_only_warns(self):
        block = step_5d()
        self.assertIn("if command -v herdr", block,
                      "without the guard, set -e aborts the entrypoint and the pod has no "
                      "sshd front door when herdr is absent")
        self.assertRegex(block, r"WARN: herdr not in this image")

    def test_logs_to_a_predictable_file(self):
        block = step_5d()
        self.assertIn(".local/state/herdr/boot.log", block,
                      "the post-roll check reads boot.log; keep the path stable")

    def test_delay_is_bounded(self):
        block = step_5d()
        m = re.search(r'HERDR_BOOT_DELAY="\$\{HERDR_BOOT_DELAY:-(\d+)\}"', block)
        self.assertIsNotNone(m, "the start delay must stay a knob with a default")
        self.assertGreater(int(m.group(1)), 0)
        self.assertLessEqual(int(m.group(1)), 120, "a longer delay is a roll-long gap")

    def test_shell_syntax_when_bash_is_available(self):
        if shutil.which("bash") is None:  # the fleet-validate image is alpine
            self.skipTest("bash not installed")
        r = subprocess.run(["bash", "-n"], input=entrypoint(), text=True,
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
