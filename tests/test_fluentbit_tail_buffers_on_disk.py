"""The root fluent-bit tail must buffer on disk, so a fluentd outage cannot pause it for good.

Measured 2026-12-23 (infra-k91eo): the rendered tail input was `Mem_Buf_Limit 5MB` with no
`storage.type`, i.e. memory only. Every node logs 'tail.0 paused (mem buf overlimit)' and
resumes a few thousand times a week; but when root-fluentd went down with qua's reset the
tail on quo paused and never resumed, and from 2026-12-04 21:10Z qua and quarto read nothing
for 77 h and 67 h. Nothing was lost in fluent-bit's buffer: it simply stopped reading.

With `storage.type: filesystem` the input writes chunks to /buffers (an emptyDir under
/var/lib/kubelet, >= 259 GiB free on every node) instead of pausing on Mem_Buf_Limit, and
the forward output's `storage.total_limit_size` bounds that disk use (the oldest chunks are
dropped past it). A forward that stays stuck then shows as tail reading while forward ships
nothing, which FluentbitShipperFrozen already pages on.

The chart (rancher-logging 109) passes only five tail keys through `fluentbit.inputTail`,
none of them storage.type; `fluentbitAgentOverlay` is deep-merged over every FluentbitAgent
document it renders (root and kube-audit), so these go under its `spec:`.
"""

import unittest

import yaml

import fleetlib

ADDON = "monitoring-logging/addon.yml"
GIB = {"M": 1 / 1024, "G": 1}

# peak tail input per node over 7 days (MiB/h), 2026-12-23: qui 3503, qua 509, quo 357, quarto 179
PEAK_MIB_PER_HOUR = 3503
MIN_FREE_GIB = 259  # smallest /var/lib/kubelet free space on any node, 2026-12-23


def overlay() -> dict:
    addon = next(d for d in fleetlib.load_docs(ADDON)
                 if d.get("kind") == "Addon" and d["metadata"]["name"] == "rancher-logging")
    # the chart merges the overlay over the whole FluentbitAgent document, so it carries `spec:`
    return yaml.safe_load(addon["spec"]["valuesContent"]).get("fluentbitAgentOverlay", {}).get("spec", {})


def gib(size: str) -> float:
    return float(size[:-1]) * GIB[size[-1]]


class FluentbitTailBuffersOnDisk(unittest.TestCase):
    def test_tail_buffers_on_the_filesystem(self):
        self.assertEqual(overlay().get("inputTail", {}).get("storage.type"), "filesystem")

    def test_disk_buffer_is_bounded_and_fits_the_node(self):
        limit = overlay().get("forwardOptions", {}).get("storage.total_limit_size")
        self.assertIsNotNone(limit, "an unbounded disk buffer can fill /var/lib/kubelet")
        self.assertLess(gib(limit), MIN_FREE_GIB / 50)

    def test_disk_buffer_rides_out_a_fluentd_restart_on_the_busiest_node(self):
        limit = overlay()["forwardOptions"]["storage.total_limit_size"]
        minutes = gib(limit) * 1024 / PEAK_MIB_PER_HOUR * 60
        self.assertGreaterEqual(minutes, 30)


if __name__ == "__main__":
    unittest.main()
