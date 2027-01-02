"""The compactor's merge input fits the DataFusion pool it runs in (infra-a4t2e).

OpenObserve groups the small files of one partition into a merge until their
summed original_size reaches ZO_COMPACT_MAX_FILE_SIZE (MB, default 2048 at
v1.3.0, src/compaction/src/merge/policy/size_bounded.rs). The merge then runs
under the DataFusion pool set by ZO_MEMORY_CACHE_DATAFUSION_MAX_SIZE, and a
merge gets about 0.705 of that base (logged as memory_size 757078980 for
1024). traces/default is hundreds of columns wide and peaks at ~1.4x its
original size (156 MB in, 221 MB peak, 2027-01-02). With the 2048 default
every old traces partition failed "Resources exhausted" on every pass, so
those hours never compacted.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

CM = repo_root() / "openobserve" / "o2-cm.yml"

# Share of the DataFusion base a merge session gets (757078980 / 1024 MiB).
MERGE_POOL_SHARE = 0.705
# Measured peak / original_size for traces/default, rounded up.
TRACES_PEAK_RATIO = 1.5
# Leave half the pool for the search sessions that share it.
HEADROOM = 0.5


def o2_config() -> dict:
    for doc in yaml.safe_load_all(CM.read_text()):
        if doc and doc["kind"] == "ConfigMap" and doc["metadata"]["name"] == "openobserve-config":
            return doc["data"]
    raise AssertionError("openobserve-config not found")


class CompactMergeBound(unittest.TestCase):
    def test_max_file_size_is_set_explicitly(self) -> None:
        self.assertIn("ZO_COMPACT_MAX_FILE_SIZE", o2_config(), "the 2048 MB default overruns the pool")

    def test_largest_merge_fits_half_the_merge_pool(self) -> None:
        cfg = o2_config()
        max_file_mb = int(cfg.get("ZO_COMPACT_MAX_FILE_SIZE", "2048"))
        pool_mb = int(cfg["ZO_MEMORY_CACHE_DATAFUSION_MAX_SIZE"]) * MERGE_POOL_SHARE
        self.assertLessEqual(max_file_mb * TRACES_PEAK_RATIO, pool_mb * HEADROOM)


if __name__ == "__main__":
    unittest.main()
