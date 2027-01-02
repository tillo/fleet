"""kyverno/pv-reclaim-classes: the one list of throwaway volumes (infra-b2bz6.1).

WHY THIS FILE EXISTS (2026-12-07)
Deleting a Fleet BundleDeployment on 2026-12-06 helm-uninstalled Horizon, and reclaim Delete
destroyed its PKI database. User decision: every PV is Retain unless declared throwaway in
kyverno-mdapi/pv-reclaim-classes.yml; the MutatingPolicy pv-reclaim-policy applies it at
admission and f/probe/pv_reclaim_policy_analysis alerts on drift.

WHAT IS ASSERTED
- the kyverno CLI fixture carries the live ConfigMap verbatim, so the policy tests exercise
  the real list and not a stale copy;
- every pattern compiles, and uses no syntax that Go RE2 (Kyverno) and Python re (the probe)
  would read differently;
- an over-broad pattern cannot make the volumes this rule exists for throwaway.
"""
from __future__ import annotations

import re
import unittest

import fleetlib

CLASSES = "kyverno-mdapi/pv-reclaim-classes.yml"
FIXTURE = "tests/kyverno/pv-reclaim-policy/cluster.yaml"
# Lookaround, backreferences, possessive/atomic groups: Python-only or RE2-only.
NOT_PORTABLE = re.compile(r"\(\?[=!<>]|\\[1-9]|\(\?>|[*+?}]\+")

# Volumes that must stay Retain whatever the list grows into (claim, storage class).
MUST_KEEP = [
    ("horizon/horizon-mongodb", "harvester-longhorn-2replicas"),
    ("horizon/analytics-horizon-0", "harvester-longhorn-2replicas"),
    ("tv/tv-v3-ceph", "ceph-filesystem"),
    ("jump/jump-home-iomemory", "longhorn-iomemory-2replicas"),
    ("rancher-mgmt/rancher-mgmt-1-etcd", "local-fio-etcd"),
    ("mail/docker-mailserver-mail-data", "harvester-longhorn-2replicas"),
    ("nextcloud/nextcloud-aio-database", "harvester-longhorn-2replicas"),
    ("openobserve/data-openobserve-0", "harvester-longhorn-2replicas"),
    ("monitoring/grafana-pg-1", "harvester-longhorn-2replicas"),
    # near misses of the scratch-namespace pattern (infra-jub14)
    ("stmp-app/data", "harvester-longhorn-2replicas"),
    ("tmp/data", "harvester-longhorn-2replicas"),
    ("jump/tmp-restore", "harvester-longhorn-2replicas"),
    # GitLab's own data shares bootstrap with the CI job workspaces (infra-z43s)
    ("bootstrap/repo-data-gitlab-gitaly-0", "harvester-longhorn-2replicas"),
    ("bootstrap/gitlab-pg-2", "harvester-longhorn-2replicas"),
    ("bootstrap/runner-repo", "longhorn-appreplicated-1replica"),
]
MUST_DROP = [
    ("jump/volsync-src-jump-home-ceph-cache", "harvester-longhorn-1replica"),
    ("monitoring/vmsingle-mdapi", "longhorn"),
    ("rancher-mgmt/rancher-mgmt-3-root", "leap-micro-62-1replica"),
    ("x/y", "volsync-cache-uid1000"),
    ("jump/volsync-jump-home-ceph-src", "ceph-block"),
    # scratch namespaces (infra-jub14): their PVs left Released when the namespace went
    ("tmp-jh-restore/volsync-jh-restore-dest", "harvester-longhorn-2replicas"),
    ("throwaway-mongo-probe/mg-data", "harvester-longhorn-2replicas"),
    # per-job /builds of the main CI runner, one ephemeral claim per job pod (infra-z43s)
    # (in gitlab-ci-jobs since infra-sdkfl; bootstrap before)
    ("gitlab-ci-jobs/runner-ojjqd59ir-project-26-concurrent-0-s98kokfh-repo",
     "longhorn-appreplicated-1replica"),
]


def config_map() -> dict:
    return next(d for d in fleetlib.load_docs(CLASSES) if d)


def patterns(text: str) -> list[str]:
    """Same parse as the policy: one per line, blanks and '#' lines skipped."""
    return [ln.strip() for ln in text.split("\n") if ln.strip() and not ln.strip().startswith("#")]


def throwaway(cm: dict, claim: str, storage_class: str) -> bool:
    return (any(re.fullmatch(p, claim) for p in patterns(cm["data"]["claims"]))
            or any(re.fullmatch(p, storage_class) for p in patterns(cm["data"]["storageClasses"])))


class PvReclaimClasses(unittest.TestCase):
    def test_the_policy_fixture_is_the_live_config_map(self):
        fixture = fleetlib.load_docs(FIXTURE)[0]["spec"]["resources"]
        self.assertEqual(fixture, [config_map()],
                         f"regenerate {FIXTURE} from {CLASSES}")

    def test_every_pattern_is_portable(self):
        cm = config_map()
        for key in ("claims", "storageClasses"):
            self.assertTrue(patterns(cm["data"][key]), f"{key} is empty")
            for p in patterns(cm["data"][key]):
                with self.subTest(key=key, pattern=p):
                    re.compile(p)
                    self.assertIsNone(NOT_PORTABLE.search(p))

    def test_the_volumes_this_rule_protects_stay_retain(self):
        cm = config_map()
        for claim, sc in MUST_KEEP:
            with self.subTest(claim=claim):
                self.assertFalse(throwaway(cm, claim, sc))

    def test_declared_throwaway_is_delete(self):
        cm = config_map()
        for claim, sc in MUST_DROP:
            with self.subTest(claim=claim):
                self.assertTrue(throwaway(cm, claim, sc))


if __name__ == "__main__":
    unittest.main()
