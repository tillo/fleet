"""The jump entrypoint starts kyos-ipsec-relay at boot, as tillo, detached and guarded.

vm-fivephon-mda's Kyos VPN (IKE/NAT-T, UDP 500/4500) cannot leave the customer
network; kali-hv relays it over a websocket that kyos-ipsec-relay's `ssh -R` brings
to jump, where wstunnel sends it on to the Kyos gateway. The pod has no systemd, so
a roll leaves the VPN dead until something starts the relay again: step 5f.

As tillo because the `ssh -R` uses tillo's key and ~/.ssh/config (Host kali-hv), and
the relay's state lives on the PVC. `start` returns at once (the script setsids its
own supervisor), and it still runs in a backgrounded subshell like 5d/5e so a slow
or failing start can never delay `exec sslh`.
"""

import re
import shutil
import subprocess
import unittest

import fleetlib

CM = "jump/jump-entrypoint-cm.yml"
START_MARK = "# 5f. kyos-ipsec-relay"
END_MARK = "# 6. sslh front door"


def entrypoint():
    return fleetlib.load_docs(CM)[0]["data"]["entrypoint.sh"]


def step_5f():
    text = entrypoint()
    start, end = text.find(START_MARK), text.find(END_MARK)
    return text[start:end] if start >= 0 and end > start else ""


def default_of(block, knob):
    m = re.search(knob + r'="\$\{' + knob + r':-(\d+)\}"', block)
    return int(m.group(1)) if m else None


class KyosIpsecRelayBootStep(unittest.TestCase):
    def test_step_sits_after_gortex_and_before_the_front_door(self):
        script = entrypoint()
        self.assertTrue(step_5f(), f"{START_MARK} is missing from {CM}")
        self.assertLess(script.find("# 5e. gortex"), script.find(START_MARK))

    def test_starts_the_relay_as_tillo_in_the_background(self):
        block = step_5f()
        self.assertIn("kyos-ipsec-relay start", block)
        su_at = block.find('su - tillo -c "$start"')
        self.assertGreaterEqual(su_at, 0, "as root the ssh -R has no key and no Host kali-hv")
        self.assertRegex(block[su_at:], r"(?m)^\s*\)\s*&", "a foreground start delays exec sslh")

    def test_waits_for_the_network_with_a_bounded_delay(self):
        delay = default_of(step_5f(), "KYOS_IPSEC_BOOT_DELAY")
        self.assertIsNotNone(delay)
        self.assertGreater(delay, 0)
        self.assertLessEqual(delay, 120, "the VM's VPN is down until the relay is up")

    def test_missing_binary_only_warns(self):
        block = step_5f()
        self.assertIn("if command -v kyos-ipsec-relay", block)
        self.assertIn("WARN: kyos-ipsec-relay not in this image", block)
        self.assertIn(".local/state/kyos-ipsec-relay/boot.log", block)

    def test_shell_syntax_when_bash_is_available(self):
        if shutil.which("bash") is None:  # the fleet-validate image is alpine
            self.skipTest("bash not installed")
        r = subprocess.run(["bash", "-n"], input=entrypoint(), text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
