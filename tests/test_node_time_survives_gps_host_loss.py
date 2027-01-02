"""Every node keeps a time source when the GPS host is gone (infra-pn35l).

Harvester's /oem/99_settings.yaml gives every node NTP=192.168.1.58: the ntppool chrony, pinned to
qui because the GPS receiver sits on qui's USB. timesyncd uses FallbackNTP= only while NTP= is
empty, so with qui cordoned, drained or crashed (2026-11-27 upgrade: chrony Pending) quo, qua
and quarto had no server at all. harvester-node-config/ntp-router-fallback.yml appends the
bpi-r4 router (192.168.1.254, chrony with its own internet peers) to every node's list; the GPS
host's own drop-in resets the list after it, so qui stays on public servers only.
"""

import json
import re
import unittest

import yaml

import fleetlib

CHRONY = "ntppool/chrony-deploy.yml"
CHRONY_NAD = "dmz-egress/chrony-nad.yml"
# Harvester's /oem/99_settings.yaml still names the retired VIP; drop-ins must reset it.
OEM_NTP = "192.168.1.58"
FALLBACK = "harvester-node-config/ntp-router-fallback.yml"
GPS_HOST = "harvester-node-config/gps-host-timesyncd.yml"
NODES = ("qui", "quo", "qua", "quarto")
NODE_LABELS = {"harvesterhci.io/managed": "true"}  # carried by every Harvester node


def chrony_host() -> str:
    (deploy,) = [d for d in fleetlib.load_docs(CHRONY) if d.get("kind") == "Deployment"]
    return deploy["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/hostname"]


def chrony_ip() -> str:
    """chrony's own address: its DMZ NAD (infra-l3q1). The .58 VIP is retired."""
    (nad,) = [d for d in fleetlib.load_docs(CHRONY_NAD)
              if d.get("kind") == "NetworkAttachmentDefinition"]
    (addr,) = json.loads(nad["spec"]["config"])["ipam"]["addresses"]
    return addr["address"].split("/")[0]


def dropins(path: str) -> tuple[dict, list[tuple[str, str]]]:
    """(matchSelector, [(drop-in path, content)]) of one CloudInit file."""
    (ci,) = fleetlib.load_docs(path)
    out = []
    for stage in yaml.safe_load(ci["spec"]["contents"])["stages"].values():
        for step in stage:
            for f in step.get("files", []):
                if f["path"].startswith("/etc/systemd/timesyncd.conf.d/"):
                    out.append((f["path"], f["content"]))
    return ci["spec"]["matchSelector"], out


def effective_ntp(node: str) -> list[str]:
    """NTP= as timesyncd sees it on `node`: main file, then drop-ins in name order,
    each assignment adding to the list and an empty one resetting it."""
    labels = {**NODE_LABELS, "kubernetes.io/hostname": node}
    files = []
    for path in (FALLBACK, GPS_HOST):
        selector, found = dropins(path)
        if all(labels.get(k) == v for k, v in selector.items()):
            files += found
    servers = [OEM_NTP]  # /oem/99_settings.yaml
    for _, content in sorted(files, key=lambda f: f[0].rsplit("/", 1)[1]):
        for value in re.findall(r"^NTP=(.*)$", content, re.M):
            servers = servers + value.split() if value.strip() else []
    return servers


class NodeTimeSurvivesGpsHostLoss(unittest.TestCase):
    def test_every_other_node_has_a_server_off_the_gps_host(self):
        for node in NODES:
            if node == chrony_host():
                continue
            servers = effective_ntp(node)
            self.assertEqual(servers[0], chrony_ip(), f"{node}: the GPS chrony stays first")
            self.assertTrue([s for s in servers if s != chrony_ip()], f"{node}: {servers}")
            self.assertNotIn(OEM_NTP, servers, f"{node}: the retired .58 VIP must be reset away")

    def test_gps_host_still_never_syncs_from_its_own_chrony(self):
        servers = effective_ntp(chrony_host())
        self.assertTrue(servers)
        self.assertNotIn(chrony_ip(), servers)
        self.assertNotIn("192.168.1.254", servers, "the router follows the GPS chrony: loop")

    def test_fallback_servers_are_literal_ips(self):
        for node in NODES:
            for server in effective_ntp(node):
                self.assertRegex(server, r"^\d{1,3}(\.\d{1,3}){3}$", node)


if __name__ == "__main__":
    unittest.main()
