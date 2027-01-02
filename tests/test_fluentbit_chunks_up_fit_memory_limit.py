"""The root fluent-bit must not hold more buffer chunks in memory than its memory limit allows.

Measured 2026-12-27 (o2 PodOOMKilledRepeated on fluent-bit, infra-p0s6s): since the tail moved
to `storage.type: filesystem` (infra-k91eo, 2026-12-23) the root fluent-bit OOMKilled 266 times
in two days (qui 107, quo 57, quarto 30, qua 17) at its 256Mi limit. The kills came in bursts
that line up with forward retry bursts: while root-fluentd is unreachable the disk backlog grows,
and once it is back fluent-bit brings chunks up into memory to flush them. The rendered
[SERVICE] sets no `storage.max_chunks_up`, so fluent-bit's default of 128 chunks applies.
At ~2 MiB per chunk that is 256 MiB, the whole limit, before the pod's own working set.
Before the change no node went above 153 MiB/day max in 14 days.

The chart renders `fluentbit.bufferStorage` only when disablePvc is false (it is true here), so
the setting goes under `fluentbitAgentOverlay.spec.bufferStorage`, which lands in both agents.
"""

import unittest

import yaml

import fleetlib

ADDON = "monitoring-logging/addon.yml"
CHUNK_MIB = 2  # fluent-bit's target chunk size
FLUENTBIT_DEFAULT_MAX_CHUNKS_UP = 128
STEADY_PEAK_MIB = 153  # highest daily max working set on any node, 12-13..12-25
BACKLOG_MEM_LIMIT_MIB = 5  # storage.backlog.mem_limit default
HEADROOM = 0.85  # the in-memory chunks plus the steady peak stay under 85 % of the limit
UNIT_MIB = {"Mi": 1, "Gi": 1024}


def values() -> dict:
    addon = next(d for d in fleetlib.load_docs(ADDON)
                 if d.get("kind") == "Addon" and d["metadata"]["name"] == "rancher-logging")
    return yaml.safe_load(addon["spec"]["valuesContent"])


def buffer_storage() -> dict:
    return values().get("fluentbitAgentOverlay", {}).get("spec", {}).get("bufferStorage", {})


def mib(size: str) -> float:
    return float(size[:-2]) * UNIT_MIB[size[-2:]]


class FluentbitChunksUpFitMemoryLimit(unittest.TestCase):
    def test_chunks_up_plus_steady_peak_fit_under_the_memory_limit(self):
        fluentbit = values()["fluentbit"]
        chunks = buffer_storage().get(
            "storage.max_chunks_up", FLUENTBIT_DEFAULT_MAX_CHUNKS_UP)
        limit = mib(fluentbit["resources"]["limits"]["memory"])
        need = STEADY_PEAK_MIB + chunks * CHUNK_MIB + BACKLOG_MEM_LIMIT_MIB
        self.assertLessEqual(need, limit * HEADROOM,
                             f"{chunks} chunks up need {need} MiB against a {limit} MiB limit")

    def test_enough_chunks_up_to_keep_forwarding(self):
        chunks = buffer_storage().get("storage.max_chunks_up", 0)
        self.assertGreaterEqual(chunks, 16, "too few chunks up starves the forward output")


if __name__ == "__main__":
    unittest.main()
