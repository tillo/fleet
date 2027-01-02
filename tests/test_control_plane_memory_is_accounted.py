"""Per-node control-plane memory must be visible to the scheduler and must not hit its ceiling (infra-du3up).

WHY (2026-12-01): qua thrash-wedged after the scheduler packed it to ~12 GiB available. Two
per-node consumers ran far above what placement accounted for (7-day p95/max, measured from
container_memory_working_set_bytes):
  * kube-apiserver   5.4-5.9 / 5.9-6.3 GiB against the rke2 default request of 1Gi;
  * Longhorn instance-manager 5.2-7.0 / 5.7-7.6 GiB against the LimitRange default
    request 256Mi and default LIMIT 8Gi - an OOM kill there drops every Longhorn volume
    engine on the node at once.
The apiserver request is raised through rke2 `control-plane-resource-requests` (CloudInit,
takes effect at each server's next rke2 start). The instance-manager has no per-component
memory setting in Longhorn 1.12 and the LimitRange also defaults 49 other containers, so only
its default LIMIT is raised; its default REQUEST stays small on purpose (raising it would add
~6 GiB of phantom requests to each of those 49 containers).
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib

GIB = 1024**3
UNITS = {"Ki": 1024, "Mi": 1024**2, "Gi": GIB}
APISERVER_P95_MAX = 5.92 * GIB  # highest 7-day p95 of the three apiservers
IM_MAX = 7.56 * GIB  # highest 7-day max of any instance-manager
IM_HEADROOM = 1.5


def quantity(value: str) -> float:
    for suffix, factor in UNITS.items():
        if value.endswith(suffix):
            return float(value[: -len(suffix)]) * factor
    return float(value)


def doc(rel: str, kind: str, name: str) -> dict:
    for d in fleetlib.load_docs(rel):
        if d.get("kind") == kind and d["metadata"]["name"] == name:
            return d
    raise AssertionError(f"{kind}/{name} not found in {rel}")


def apiserver_requests() -> dict[str, str]:
    ci = doc("harvester-node-config/apiserver-memory-request.yml", "CloudInit", "mdapi-apiserver-memory-request")
    assert ci["spec"]["matchSelector"] == {"node-role.kubernetes.io/control-plane": "true"}
    oem = yaml.safe_load(ci["spec"]["contents"])
    files = [f for stage in oem["stages"]["initramfs"] for f in stage["files"]]
    (dropin,) = [f for f in files if f["path"].startswith("/etc/rancher/rke2/config.yaml.d/")]
    entries = yaml.safe_load(dropin["content"])["control-plane-resource-requests"]
    return dict(e.split("=", 1) for e in entries)


def im_limits() -> dict:
    lr = doc("longhorn/instance-manager-limitrange.yml", "LimitRange", "instance-manager-ceiling")
    (container,) = [x for x in lr["spec"]["limits"] if x["type"] == "Container"]
    return container


class ApiserverMemoryRequest(unittest.TestCase):
    def test_request_covers_the_measured_p95(self) -> None:
        self.assertGreaterEqual(quantity(apiserver_requests()["kube-apiserver-memory"]), APISERVER_P95_MAX)

    def test_cpu_request_keeps_the_rke2_default(self) -> None:
        self.assertEqual(apiserver_requests()["kube-apiserver-cpu"], "250m")


class InstanceManagerCeiling(unittest.TestCase):
    def test_default_limit_leaves_headroom_above_the_measured_max(self) -> None:
        self.assertGreaterEqual(quantity(im_limits()["default"]["memory"]), IM_MAX * IM_HEADROOM)

    def test_default_request_stays_small_for_the_other_containers(self) -> None:
        self.assertLessEqual(quantity(im_limits()["defaultRequest"]["memory"]), 256 * 1024**2)


if __name__ == "__main__":
    unittest.main()
