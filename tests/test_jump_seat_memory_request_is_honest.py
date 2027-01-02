"""The jump seat's memory REQUEST must cover what the seat actually uses (infra-du3up).

WHY (2026-12-01): the bastion container requested 512Mi but ran at 4.2 GiB steady and
8.4 GiB at peak (limit 10Gi). The scheduler places by request, so it saw a half-gigabyte
pod and packed it onto qua, which had ~12 GiB available after its 05:13Z reboot. The
seat's +4 GiB burst 13:15-13:45Z tipped qua into a memory-thrash / sda refault storm:
journald and rke2-server were killed, the cm VM (Akeyless) died for ~1 h, osd.10 restarted.
A request equal to the steady working set makes placement reserve that memory.
"""

from __future__ import annotations

import unittest

import fleetlib

GIB = 1024**3
UNITS = {"Ki": 1024, "Mi": 1024**2, "Gi": GIB}
# Measured 2026-12-01: 4.2 GiB steady working set across the day, 8.4 GiB peak.
STEADY_WORKING_SET = 4.2 * GIB


def quantity(value: str) -> float:
    for suffix, factor in UNITS.items():
        if value.endswith(suffix):
            return float(value[: -len(suffix)]) * factor
    return float(value)


def bastion_resources() -> dict:
    for doc in fleetlib.load_docs("jump/bastion.yml"):
        if doc.get("kind") == "Deployment" and doc["metadata"]["name"] == "jump-bastion":
            for c in doc["spec"]["template"]["spec"]["containers"]:
                if c["name"] == "bastion":
                    return c["resources"]
    raise AssertionError("Deployment jump-bastion / container bastion not found")


class JumpSeatMemoryRequest(unittest.TestCase):
    def test_request_covers_the_steady_working_set(self) -> None:
        request = quantity(bastion_resources()["requests"]["memory"])
        self.assertGreaterEqual(request, STEADY_WORKING_SET)

    def test_request_stays_below_the_limit(self) -> None:
        res = bastion_resources()
        self.assertLess(quantity(res["requests"]["memory"]), quantity(res["limits"]["memory"]))


if __name__ == "__main__":
    unittest.main()
