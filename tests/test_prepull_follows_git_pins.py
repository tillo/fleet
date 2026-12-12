"""A prepull DaemonSet never holds a digest that git has already moved away from.

The recovery and zot-critical pre-pullers (jump/seat-prepull/) keep recovery images cached on
every node by digest. When Renovate bumps a git-pinned image's digest (2026-12-07, 3acaa399:
envuassu Keycloak 26.8.2 to sha256:b12c63c…), the pods roll onto the new digest while the
pre-puller keeps the old one, and RecoveryImageNotPrepulled fires until someone runs
tools/recovery-prepull-sync.py by hand (infra-r9mzd.130, .142). Renovate now runs
tools/prepull-follow.mjs in its own MR; this test is the gate that catches any MR without it.

Rule: for every `repo:tag@digest` in a pre-puller, if any other tracked manifest pins the same
`repo:tag` by digest, the pre-puller's digest must be one of those pins. Images pulled by tag
only (CNPG's runtime-chosen postgresql) have no git pin and stay with the live-mode tool.
"""

import re
import unittest
from collections import defaultdict

from tests.fleetlib import repo_root, tracked_files

PREPULL_DIR = "jump/seat-prepull/"
REF = re.compile(r"(?P<ref>(?:[a-z0-9.-]+(?::\d+)?/)?[a-z0-9._/-]+:[A-Za-z0-9._-]+)@(?P<digest>sha256:[0-9a-f]{64})")


def pins(text):
    return [(m.group("ref"), m.group("digest")) for m in REF.finditer(text)]


def normal(ref):
    """docker.io/library/x:t and x:t are the same image."""
    return re.sub(r"^(docker\.io/)?(library/)?", "", ref)


def stale_prepull_refs():
    root = repo_root()
    git_pins, prepull = defaultdict(set), []
    for rel in tracked_files():
        if not rel.endswith((".yml", ".yaml", ".json")) or rel.startswith("tests/"):
            continue
        text = (root / rel).read_text(errors="replace")
        for ref, digest in pins(text):
            if rel.startswith(PREPULL_DIR):
                prepull.append((rel, ref, digest))
            else:
                git_pins[normal(ref)].add(digest)
    return [f"{rel}: {ref}@{digest[:19]}… git pins {sorted(d[:19] for d in git_pins[normal(ref)])}"
            for rel, ref, digest in prepull
            if git_pins.get(normal(ref)) and digest not in git_pins[normal(ref)]]


class PrepullFollowsGitPins(unittest.TestCase):
    def test_no_prepull_digest_lags_its_git_pin(self):
        self.assertEqual(stale_prepull_refs(), [])

    def test_ref_parsing(self):
        d = "sha256:" + "a" * 64
        self.assertEqual(pins(f"image: quay.io/keycloak/keycloak:26.8.2@{d}  # c"),
                         [("quay.io/keycloak/keycloak:26.8.2", d)])
        self.assertEqual(normal("docker.io/library/busybox:1.38.0-musl"), "busybox:1.38.0-musl")


if __name__ == "__main__":
    unittest.main()
