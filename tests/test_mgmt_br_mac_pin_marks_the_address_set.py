"""The mgmt-br MAC pin must leave the bridge address marked as set.

Incident 2026-05-22: mgmt-br floated its MAC to a VM veth, MetalLB's L2 responder kept
announcing the dead MAC and every LoadBalancer VIP black-holed (infra-nqfj). The dispatcher
in mgmt-br-mac-pin.yml pinned the bridge only when its MAC differed from the bond's. A
bridge that inherited the bond MAC by itself passes that check, yet the kernel has not marked
the address as user-set (addr_assign_type != 3), so it keeps recalculating it from the ports
and still floats. Our nodes escaped only because mgmt-br boots with a random MAC; a Harvester
maintainer reproduced the float on v1.10.0-rc4 (harvester/docs#1049, infra-b70q6).

The test runs the script exactly as the CR ships it, against a fake /sys/class/net.
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from tests import fleetlib

CR = "harvester-node-config/mgmt-br-mac-pin.yml"
DISPATCHER = "/etc/NetworkManager/dispatcher.d/90-pin-mgmt-br-mac"
BOND = "5c:b9:01:89:08:a0"
VETH = "2e:df:4f:f4:ec:df"
NET_ADDR_RANDOM, NET_ADDR_SET = "1", "3"


def shipped_script() -> str:
    (cr,) = fleetlib.load_docs(CR)
    oem = yaml.safe_load(cr["spec"]["contents"])
    files = [f for step in oem["stages"]["initramfs"] for f in step["files"]]
    (entry,) = [f for f in files if f["path"] == DISPATCHER]
    return entry["content"]


class MgmtBrMacPin(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self.calls = self.root / "calls"
        for tool in ("ip", "logger"):
            shim = bin_dir / tool
            shim.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{self.calls}"\n')
            shim.chmod(0o755)
        self.path = f"{bin_dir}:/usr/bin:/bin"
        net = self.root / "net"
        script = shipped_script().replace("/sys/class/net", str(net))
        self.script = self.root / "pin.sh"
        self.script.write_text(script)

    def run_with(self, bond_mac, br_mac, br_type):
        net = self.root / "net"
        for dev, files in (
            ("mgmt-bo", {"address": bond_mac}),
            ("mgmt-br", {"address": br_mac, "addr_assign_type": br_type}),
        ):
            (net / dev).mkdir(parents=True, exist_ok=True)
            for name, value in files.items():
                (net / dev / name).write_text(value + "\n")
        subprocess.run(["sh", str(self.script)], check=True, env={"PATH": self.path})
        lines = self.calls.read_text().splitlines() if self.calls.exists() else []
        return [line for line in lines if line.startswith("ip ")]

    def test_bridge_that_inherited_the_bond_mac_is_still_pinned(self):
        self.assertEqual(
            self.run_with(BOND, BOND, NET_ADDR_RANDOM),
            [f"ip link set dev mgmt-br address {BOND}"],
        )

    def test_bridge_on_a_veth_mac_is_pinned_to_the_bond(self):
        self.assertEqual(
            self.run_with(BOND, VETH, NET_ADDR_SET),
            [f"ip link set dev mgmt-br address {BOND}"],
        )

    def test_bridge_already_pinned_to_the_bond_is_left_alone(self):
        self.assertEqual(self.run_with(BOND, BOND, NET_ADDR_SET), [])


if __name__ == "__main__":
    unittest.main()
