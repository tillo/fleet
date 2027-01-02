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

Rule 2, TAG bumps (2026-12-15, Renovate 509344b4: Keycloak 26.8.2 -> 26.8.3 left no pin for
the old repo:tag, so rule 1 could not see it; infra-33onb, infra-r9mzd.199): when this change
replaces, in one file, a repository's single ref by a single new one, and a pre-puller held
the old ref before the change, it must hold the new ref after it. Not the lockstep
zot-critical-image-prepull.yml: it mirrors a fixed consumer list and Renovate rewrites it in
place (tests/test_zot_critical_images_are_prepulled.py), so a repo:tag a non-consumer shares
(qa/keycloak, !3990) must not add a holder there.
"""

import importlib.util
import os
import subprocess
import unittest
from collections import defaultdict

import re

from tests.fleetlib import repo_root, tracked_files

_spec = importlib.util.spec_from_file_location("image_platforms", repo_root() / "tools" / "ci" / "image-platforms.py")
ip = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ip)

PREPULL_DIR = "jump/seat-prepull/"
LOCKSTEP_FILE = PREPULL_DIR + "zot-critical-image-prepull.yml"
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


def refs_in(text):
    return {f"{normal(ref)}@{digest}" for ref, digest in pins(text)}


def replaced(changes):
    """[(old ref, new ref)] from [(base text, head text)] of the files a change touched."""
    out = []
    for base, head in changes:
        was, now = refs_in(base), refs_in(head)
        gone, added = defaultdict(list), defaultdict(list)
        for ref in was - now:
            gone[ref.split("@")[0].rsplit(":", 1)[0]].append(ref)
        for ref in now - was:
            added[ref.split("@")[0].rsplit(":", 1)[0]].append(ref)
        out += [(g[0], added[repo][0]) for repo, g in gone.items() if len(g) == 1 and len(added[repo]) == 1]
    return out


def unfollowed_tag_bumps(changes, prepull_before, prepull_after):
    held_before, held_after = refs_in(prepull_before), refs_in(prepull_after)
    return [f"{old} -> {new}: a pre-puller held {old.split('@')[0]} and does not hold the new ref"
            for old, new in replaced(changes) if old in held_before and new not in held_after]


def git(*args):
    return subprocess.run(["git", "-C", str(repo_root()), *args], capture_output=True, text=True, check=True).stdout


def blob(rev, rel):
    r = subprocess.run(["git", "-C", str(repo_root()), "show", f"{rev}:{rel}"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def tag_bump_holders(paths):
    """The pre-pullers rule 2 applies to: every one under PREPULL_DIR but the lockstep file."""
    return sorted(r for r in paths if r.startswith(PREPULL_DIR) and r != LOCKSTEP_FILE)


def change_since(base):
    """([(base text, head text)] of the change's other manifests, every pre-puller before, after)."""
    changed = git("diff", "--name-only", "--no-renames", base, "HEAD").splitlines()
    changes = [(blob(base, rel), blob("HEAD", rel)) for rel in changed
               if rel.endswith((".yml", ".yaml", ".json")) and not rel.startswith((PREPULL_DIR, "tests/"))]
    prepull = tag_bump_holders(set(git("ls-tree", "-r", "--name-only", base, PREPULL_DIR).split())
                               | set(tracked_files()))
    return (changes, "".join(blob(base, r) for r in prepull), "".join(blob("HEAD", r) for r in prepull))


class PrepullFollowsGitPins(unittest.TestCase):
    def test_this_change_followed_its_tag_bumps(self):
        base = ip.diff_base(dict(os.environ))
        self.assertEqual(unfollowed_tag_bumps(*change_since(base)), [], f"diff base {base[:12]}")

    def test_tag_bump_rule(self):
        a, b, c = ("sha256:" + x * 64 for x in "abc")
        old = f"image: quay.io/keycloak/keycloak:26.8.2@{a}\n"
        new = f"image: quay.io/keycloak/keycloak:26.8.3@{b}\n"
        pre = f"  image: quay.io/keycloak/keycloak:26.8.2@{a}\n"
        self.assertEqual(len(unfollowed_tag_bumps([(old, new)], pre, pre)), 1)
        self.assertEqual(unfollowed_tag_bumps([(old, new)], pre, pre + new), [])
        self.assertEqual(unfollowed_tag_bumps([(old, new)], pre, new), [])
        self.assertEqual(unfollowed_tag_bumps([(old, new)], "", ""), [])  # never held: live tool's job
        two = new + f"image: quay.io/keycloak/keycloak:26.9.0@{c}\n"
        self.assertEqual(unfollowed_tag_bumps([(old, two)], pre, pre), [])  # no single pair
        self.assertEqual(unfollowed_tag_bumps([(old, old)], pre, pre), [])

    def test_lockstep_file_is_not_a_tag_bump_holder(self):
        rec = PREPULL_DIR + "recovery-image-prepull.yml"
        self.assertEqual(tag_bump_holders({rec, LOCKSTEP_FILE, "keycloak/keycloak-deploy.yml"}), [rec])

    def test_change_since_reads_the_replayed_incident(self):
        # 509344b4 is the trigger: as committed (no pre-puller change) rule 2 must fail it.
        # Check the parent too: in a shallow clone that cuts at 509344b4, blob("509344b4^")
        # returns "" and the rule sees no change (0 != 1) on any MR one commit past the main
        # that passed. (MR pipelines failed on that, 2026-12-17.)
        for rev in ("509344b4^{commit}", "509344b4^^{commit}"):
            if subprocess.run(["git", "-C", str(repo_root()), "cat-file", "-e", rev],
                              capture_output=True).returncode != 0:
                self.skipTest(f"shallow clone: {rev} not fetched")
        changes = [(blob("509344b4^", "envuassu/keycloak/keycloak-sts.yml"), blob("509344b4", "envuassu/keycloak/keycloak-sts.yml"))]
        pre = blob("509344b4", "jump/seat-prepull/recovery-image-prepull.yml")
        self.assertEqual(len(unfollowed_tag_bumps(changes, pre, pre)), 1)

    def test_no_prepull_digest_lags_its_git_pin(self):
        self.assertEqual(stale_prepull_refs(), [])

    def test_ref_parsing(self):
        d = "sha256:" + "a" * 64
        self.assertEqual(pins(f"image: quay.io/keycloak/keycloak:26.8.2@{d}  # c"),
                         [("quay.io/keycloak/keycloak:26.8.2", d)])
        self.assertEqual(normal("docker.io/library/busybox:1.38.0-musl"), "busybox:1.38.0-musl")


if __name__ == "__main__":
    unittest.main()
