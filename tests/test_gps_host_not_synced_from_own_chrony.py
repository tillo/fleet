"""The node that hosts the GPS chrony must not take its clock from that chrony (infra-ufnp6).

ntppool/chrony runs with control of the system clock disabled: it serves the host's system clock
plus its estimate of that clock's error. If the host's timesyncd also syncs from 192.168.1.58,
every step chrony serves moves the clock chrony measures against. On 2026-12-08, after each of
qui's boots, the GPS cold start swung that loop by up to -15 s and every node followed (ceph
MON_CLOCK_SKEW 02:04-04:50, 10:36-10:56, 11:42-13:22Z). harvester-node-config/gps-host-timesyncd.yml
gives the GPS host public servers instead; these tests keep it pointed at the right node.
"""

import re
import unittest

import yaml

import fleetlib

CHRONY = "ntppool/chrony-deploy.yml"
SERVICE = "ntppool/chrony-svc.yml"
CLOUDINIT = "harvester-node-config/gps-host-timesyncd.yml"


def chrony_host() -> str:
    (deploy,) = [d for d in fleetlib.load_docs(CHRONY) if d.get("kind") == "Deployment"]
    return deploy["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/hostname"]


def chrony_ip() -> str:
    (svc,) = [d for d in fleetlib.load_docs(SERVICE) if d.get("kind") == "Service"]
    return svc["spec"]["loadBalancerIP"]


def cloudinit() -> dict:
    (ci,) = fleetlib.load_docs(CLOUDINIT)
    return ci


def timesyncd_dropin() -> tuple[str, list[tuple[str, str]]]:
    """The drop-in's path and its assignments in file order."""
    stages = yaml.safe_load(cloudinit()["spec"]["contents"])["stages"]
    for stage in stages.values():
        for step in stage:
            for f in step.get("files", []):
                if f["path"].startswith("/etc/systemd/timesyncd.conf.d/"):
                    return f["path"], re.findall(r"^(\w+)=(.*)$", f["content"], re.M)
    raise AssertionError("no timesyncd drop-in in " + CLOUDINIT)


def effective(assignments: list[tuple[str, str]], key: str) -> list[str]:
    """timesyncd semantics: list assignments add up, an empty one resets the list."""
    servers: list[str] = []
    for k, v in assignments:
        if k == key:
            servers = servers + v.split() if v.strip() else []
    return servers


class GpsHostTimeSource(unittest.TestCase):
    def test_selects_exactly_the_chrony_host(self):
        self.assertEqual(cloudinit()["spec"]["matchSelector"], {"kubernetes.io/hostname": chrony_host()})

    def test_dropin_replaces_the_main_files_servers(self):
        # Assignments are additive: without an empty NTP= first, 192.168.1.58 from
        # 99_settings.yaml stays at the head of the list (seen live on qui 2026-12-08).
        path, assignments = timesyncd_dropin()
        self.assertTrue(path.endswith(".conf"), path)
        for key in ("NTP", "FallbackNTP"):
            first = next((v for k, v in assignments if k == key), None)
            self.assertEqual(first, "", f"{key}= must be reset (empty) before it is set")
        self.assertTrue(effective(assignments, "NTP"))

    def test_never_points_back_at_its_own_chrony(self):
        _, assignments = timesyncd_dropin()
        for key in ("NTP", "FallbackNTP"):
            self.assertNotIn(chrony_ip(), effective(assignments, key), key)

    def test_servers_are_literal_ips(self):
        # A cold boot of the whole cluster has no cluster DNS; the host's clock must not wait for it.
        _, assignments = timesyncd_dropin()
        for server in effective(assignments, "NTP") + effective(assignments, "FallbackNTP"):
            self.assertRegex(server, r"^\d{1,3}(\.\d{1,3}){3}$")


if __name__ == "__main__":
    unittest.main()
