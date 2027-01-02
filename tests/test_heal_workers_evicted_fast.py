"""The heal worker groups must leave a dead node within a minute, not 30 minutes.

The incident this encodes (infra-50wx7, 2027-01-01): the single `heal` worker ran on
qui when qui went down and then hung in POST. The estate default not-ready /
unreachable toleration is 1800 s (infra-nqfj), so the pod stayed bound to the dead
node for 30 min and f/heal/bmc_post_stuck_heal sat in the queue (self_wait 1802 s,
00:20 -> 00:55Z). That heal exists to reset a node stuck in POST, so it must not be
stuck on the node it is meant to rescue. Both groups are stateless queue pullers
with one replica each: eviction only moves them, and the anti-affinity in
windmill/kustomize/heal-workers-anti-affinity.yaml already keeps them apart.
"""

import re
import unittest

import fleetlib

MAX_SECONDS = 60
TAINTS = ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")
GROUPS = ("heal", "heal-storage")


def worker_groups():
    (values,) = fleetlib.load_docs("windmill/values.yml")
    return {g["name"]: g for g in values["windmill"]["workerGroups"]}


def slow_taints(group):
    bounded = {t.get("key") for t in group.get("tolerations") or []
               if t.get("effect") == "NoExecute" and t.get("operator") == "Exists"
               and t.get("tolerationSeconds") is not None
               and int(t["tolerationSeconds"]) <= MAX_SECONDS}
    return [k for k in TAINTS if k not in bounded]


def limit_gib(group):
    raw = str(((group.get("resources") or {}).get("limits") or {}).get("memory", "0"))
    num, unit = re.fullmatch(r"(\d+)(Mi|Gi)?", raw).groups()
    return int(num) / (1024 if unit == "Mi" else 1)


class HealWorkersEvictedFastTest(unittest.TestCase):
    def test_heal_groups_survive_a_cold_dep_cache(self):
        # A moved pod starts with an empty /tmp/windmill/cache: up to 20 parallel uv
        # installs (~2 GB in <2 s) OOM-killed heal-storage at 2Gi in a loop after
        # !4888 rolled it (2027-01-01, 21 restarts). Same bound as !4884.
        groups = worker_groups()
        small = {n: limit_gib(groups[n]) for n in GROUPS if limit_gib(groups[n]) < 4}
        self.assertEqual(small, {}, "heal worker limit below 4Gi OOMs on a cold cache")

    def test_heal_groups_bound_their_eviction(self):
        groups = worker_groups()
        bad = {name: slow_taints(groups[name]) for name in GROUPS}
        self.assertEqual({k: v for k, v in bad.items() if v}, {},
                         "a heal worker on a dead node stays there for the default "
                         "toleration (1800 s)")

    def test_slow_taints_predicate(self):
        fast = [{"key": k, "operator": "Exists", "effect": "NoExecute",
                 "tolerationSeconds": 60} for k in TAINTS]
        self.assertEqual(slow_taints({"tolerations": fast}), [])
        self.assertEqual(slow_taints({}), list(TAINTS))
        slow = [{**t, "tolerationSeconds": 1800} for t in fast]
        self.assertEqual(slow_taints({"tolerations": slow}), list(TAINTS))
        self.assertEqual(slow_taints({"tolerations": fast[:1]}), [TAINTS[1]])


if __name__ == "__main__":
    unittest.main()
