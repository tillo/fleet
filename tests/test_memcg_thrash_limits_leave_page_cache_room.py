"""A memory limit must leave room for the page cache, not just for the anonymous memory.

2026-12-22 20:47Z (infra-45nwo): qua went NotReady on PLEG with 19-23 GiB MemAvailable.
Three containers sat at their memcg limit with anonymous RSS alone filling ~97% of it
(30-day max: vmalert 247 of 256 MiB, external-dns 124 of 128, kyverno background
controller 102 of 128, working set pinned at 116-128). No room was left for their own
binaries and file pages, so the kernel evicted and re-read them from sda5 in a loop
(millions of refaults, 100 + 37 + 36 MB/s of reads), saturated the disk and starved the
node. The limit therefore has to be at least twice the measured RSS peak, and the
request has to cover that peak so the scheduler counts what the pod really holds.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import load_docs, repo_root
from tests.test_kyverno_reports_controller_memory_has_headroom import mib


def vmalert_resources() -> dict:
    (doc,) = [d for d in load_docs("monitoring-vm/vmalert.yml") if d.get("kind") == "VMAlert"]
    return doc["spec"].get("resources", {})


def values_resources(rel: str, *keys: str) -> dict:
    node = yaml.safe_load((repo_root() / rel).read_text())
    for key in keys:
        node = node.get(key, {})
    return node.get("resources", {})


## name -> (resources loader, RSS max_over_time 30d in MiB, measured 2026-12-22 ~21:40Z)
CONTAINERS = {
    "vmalert-mdapi": (vmalert_resources, 247),
    "external-dns": (lambda: values_resources("external-dns/values.yml"), 124),
    "kyverno-background-controller": (
        lambda: values_resources("kyverno/values.yml", "backgroundController"),
        102,
    ),
}


class MemcgLimitsLeavePageCacheRoom(unittest.TestCase):
    def test_limit_is_at_least_twice_the_rss_peak(self):
        for name, (load, rss_peak) in CONTAINERS.items():
            with self.subTest(name):
                limit = mib(load().get("limits", {}).get("memory", "128Mi"))
                self.assertGreaterEqual(limit, 2 * rss_peak)

    def test_request_covers_the_rss_peak(self):
        for name, (load, rss_peak) in CONTAINERS.items():
            with self.subTest(name):
                request = mib(load().get("requests", {}).get("memory", "64Mi"))
                self.assertGreaterEqual(request, rss_peak)


if __name__ == "__main__":
    unittest.main()
