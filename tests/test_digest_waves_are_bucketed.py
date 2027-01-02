#!/usr/bin/env python3
"""Automerging digests roll out in six scheduled buckets, rebalanced by rollout weight.

WHY THIS FILE EXISTS (bead infra-tmore.19, measured 2026-12-15; rebalanced bead infra-tmore.20,
measured 2026-12-18)
The single 'image digests' group (tests/test_digest_churn_is_one_mr.py, infra-x1ju) put
every automerging rebuild into ONE commit. The in-house images rebuild overnight, so the
04:08 Zurich run merged one commit touching 26-63 files every night (690 digest commits
2026-11-01..12-15, worst 63 files / 53 bundles). Fleet applies a commit's bundles at
once: on 2026-12-14 fleet 63987968 bumped the generation of 26 workloads within ~3 min,
~20 new pods plus image pulls landed on quo with anon at ~71/94 GiB, and quo thrash-
wedged into an ASR reset (infra-r9mzd.192, 4th thrash wedge since 11-03).

2026-12-15 split by first letter (a-c, d-f, g-k, l-m, n-p, q-z). That moved the schedule
but not the weight: q-z held tv, nextcloud-side and windmill-adjacent directories and
its 12-16 22:22 commit still rolled ~16 workloads, while a-c rolled 3-4. 2026-12-18
(infra-tmore.20) replaces the letter globs with SIX explicit top-level directory sets
chosen by measured rollout weight -- Deployment/StatefulSet count per live Fleet bundle,
distinct workloads per directory-day over 2026-12-01..18. Worst bucket-day drops
16 -> 10 workloads. The 22:00-01:59 rule carries no matchFileNames: it is the fallback
for root files (.gitlab-ci.yml) and any top-level directory not explicitly assigned.

WHAT IS ASSERTED
  1. every automerging digest, whichever top-level directory it sits in, lands in
     exactly one bucket, and every bucket is scheduled;
  2. the bucket windows tile the day: no hour is in two windows (two buckets would roll
     in one run) and no hour is in none (no hour is wasted);
  3. a bucket outside its window does not touch its branch (updateNotScheduled false),
     otherwise a rebase outside the window would still merge it;
  4. the slug names the bucket's window, so a schedule edit that drifts from the name
     fails loudly;
  5. explicit buckets name only live top-level directories, list at most 12 each, and
     never overlap; the fallback catches root files and unlisted directories.
"""

from __future__ import annotations

import re
import unittest

import fleetlib
from test_digest_churn_is_one_mr import digest, group_rule, replay
from test_every_pinned_image_is_renovate_reachable import renovate_config

BUCKETS = 6
SLUG_PREFIX = "image-digests"
MAX_EXPLICIT_DIRS = 12
CRON_HOURS = re.compile(r"^\* (?P<hours>[0-9,-]+) \* \* \*$")


def hours_of(cron: str) -> set[int]:
    m = CRON_HOURS.match(cron)
    if not m:
        raise AssertionError("schedule %r is not '* <hours> * * *'" % cron)
    hours: set[int] = set()
    for part in m.group("hours").split(","):
        lo, _, hi = part.partition("-")
        hours.update(range(int(lo), int(hi or lo) + 1))
    return hours


def window_of_slug(slug: str) -> set[int]:
    """Hours encoded in image-digests-2201 -> {22, 23, 0, 1}."""
    key = slug.rsplit("-", 1)[1]
    lo, hi = int(key[:2]), int(key[2:])
    out, h = set(), lo
    while True:
        out.add(h)
        if h == hi:
            return out
        h = (h + 1) % 24


def resolved_for_file(cfg: dict, dep: dict, package_file: str) -> dict:
    dep = dict(dep, packageFile=package_file)
    return replay(cfg, dep)


class DigestWavesAreBucketed(unittest.TestCase):

    def setUp(self):
        self.cfg = renovate_config()
        self.rule_index, self.rule = group_rule(self.cfg["packageRules"])
        root = fleetlib.repo_root()
        self.dirs = sorted(p.name for p in root.iterdir()
                           if p.is_dir() and not p.name.startswith("."))
        self.slug_by_top = {top: resolved_for_file(
            self.cfg, digest("kubernetes", "zot.mdapi.ch/mdapi/example"),
            "%s/deploy.yaml" % top).get("groupSlug") for top in self.dirs}

    def bucket_rules(self) -> list[dict]:
        return [r for r in self.cfg["packageRules"]
                if (r.get("groupSlug") or "").startswith(SLUG_PREFIX)]

    def test_every_top_level_dir_lands_in_a_digest_bucket(self):
        self.assertEqual(set(), {top for top, slug in self.slug_by_top.items()
                                 if not (slug or "").startswith(SLUG_PREFIX)},
                         "a top-level directory's automerging digest escapes the buckets")

    def test_there_are_six_scheduled_buckets(self):
        slugs = {v for v in self.slug_by_top.values()}
        self.assertEqual(BUCKETS, len(slugs), sorted(slugs))
        rules = self.bucket_rules()
        self.assertEqual(BUCKETS, len(rules), "expected one rule per bucket, got %d" % len(rules))
        for r in rules:
            self.assertTrue(r.get("schedule"), "bucket %s has no schedule window"
                            % r.get("groupSlug"))
            self.assertEqual(["automerge = true"], r.get("matchJsonata"))
            self.assertEqual(["digest"], r.get("matchUpdateTypes"))

    def test_windows_tile_the_day(self):
        seen: dict[int, str] = {}
        for r in self.bucket_rules():
            for cron in r["schedule"]:
                for h in hours_of(cron):
                    self.assertNotIn(h, seen, "hour %d is in both %s and %s, so one run "
                                     "would roll both buckets" % (h, seen.get(h),
                                                                  r.get("groupSlug")))
                    seen[h] = r["groupSlug"]
        self.assertEqual(set(range(24)), set(seen), "hours in no window")

    def test_slug_names_its_window(self):
        for r in self.bucket_rules():
            slug = r["groupSlug"]
            hours = set().union(*(hours_of(c) for c in r["schedule"]))
            self.assertEqual(window_of_slug(slug), hours,
                             "%s's schedule %r does not match the window in its name"
                             % (slug, r["schedule"]))

    def test_buckets_stay_shut_outside_their_window(self):
        for r in self.bucket_rules():
            self.assertIs(False, r.get("updateNotScheduled"),
                          "bucket %s rebases outside its window and would merge there"
                          % r.get("groupSlug"))

    def test_explicit_buckets_are_small_disjoint_and_exist(self):
        explicit: dict[str, str] = {}
        for r in self.bucket_rules():
            patterns = r.get("matchFileNames")
            if patterns is None:
                continue
            self.assertLessEqual(len(patterns), MAX_EXPLICIT_DIRS,
                                 "bucket %s lists %d directories; keep buckets small "
                                 "(<= %d)" % (r["groupSlug"], len(patterns),
                                              MAX_EXPLICIT_DIRS))
            for p in patterns:
                self.assertTrue(p.endswith("/**"), "pattern %r is not a top-level dir" % p)
                d = p[:-3]
                self.assertIn(d, self.dirs, "pattern %r names no live top-level dir" % p)
                self.assertNotIn(d, explicit, "%s is in both %s and %s"
                                 % (d, explicit.get(d), r["groupSlug"]))
                explicit[d] = r["groupSlug"]
                self.assertEqual(r["groupSlug"], self.slug_by_top[d],
                                 "%s resolves to another bucket than the rule naming it" % d)

    def test_lockstep_zot_consumers_share_the_prepullers_bucket(self):
        """Renovate must rewrite every occurrence of a lockstep package in ONE MR:
        fleet-validate fails if the pre-puller line under jump/ stays at the old digest
        while keycloak/ or nameserver/ moves (test_zot_critical_images_are_prepulled).
        A bucket split between a consumer dir and jump/ produced the red 06-09 MR 4127."""
        from test_zot_critical_images_are_prepulled import CONSUMERS, LOCKSTEP_FILE
        files = [LOCKSTEP_FILE, "qa/keycloak/keycloak-deploy.yml"] + [rel for rel, _, _ in CONSUMERS]
        slugs = {rel: self.slug_by_top[rel.split("/")[0]] for rel in files}
        self.assertEqual(1, len(set(slugs.values())),
                         "lockstep zot consumer/pre-puller files span buckets: %r" % slugs)

    def test_fallback_catches_root_and_unlisted_dirs(self):
        fallbacks = [r for r in self.bucket_rules() if r.get("matchFileNames") is None]
        self.assertEqual(1, len(fallbacks),
                         "exactly one bucket must be the catch-all fallback")
        fallback = fallbacks[0]
        root_dep = digest("gitlabci", "python")  # packageFile .gitlab-ci.yml
        self.assertIs(True, replay(self.cfg, root_dep).get("automerge"))
        self.assertEqual(fallback["groupSlug"],
                         replay(self.cfg, root_dep).get("groupSlug"),
                         "a root-file digest must land in the fallback bucket")
        new = resolved_for_file(self.cfg, digest("kubernetes", "example"),
                                "zzz-newdir/deploy.yaml")
        self.assertEqual(fallback["groupSlug"], new.get("groupSlug"),
                         "a directory added tomorrow must land in the fallback bucket")


if __name__ == "__main__":
    unittest.main()
