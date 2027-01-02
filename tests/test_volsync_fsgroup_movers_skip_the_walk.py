"""A VolSync mover with fsGroup must set fsGroupChangePolicy: OnRootMismatch.

infra-5712: with the default policy (Always) kubelet chgrps and g+rw's the WHOLE
snapshot clone on every mover run. restic then sees every file's ctime changed
and re-reads all of it (spider3: 6469/6469 files, 39 GiB, 5:37 every night), and
it records the fsGroup gid and g+rw instead of the real metadata.

OnRootMismatch skips the walk only when the volume ROOT already has gid ==
fsGroup, setgid and g+rwx. So the source root has to be prepared once (spider3:
0:33 2775, lost+found 0:33 2770, 2026-12-25), and nothing below it may depend on
the walk to be readable by the mover uid.

WALK_ACCEPTED lists the movers that still walk, with the reason.
"""

import unittest

import fleetlib

WALK_ACCEPTED = {
    # One disk image (2 files): the walk costs nothing; root never measured.
    "macos-vm/macos-disk",
    # Small TUF metadata repo; root not prepared for OnRootMismatch.
    "sigstore/tuf-repo",
}


def fsgroup_movers():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if not isinstance(doc, dict) or doc.get("kind") != "ReplicationSource":
                continue
            msc = ((doc.get("spec") or {}).get("restic") or {}).get("moverSecurityContext") or {}
            if "fsGroup" in msc:
                md = doc["metadata"]
                yield rel, f"{md.get('namespace')}/{md['name']}", msc


class VolsyncFsGroupMoversSkipTheWalk(unittest.TestCase):
    def test_found_fsgroup_movers(self):
        self.assertGreaterEqual(len(list(fsgroup_movers())), 3)

    def test_fsgroup_mover_uses_on_root_mismatch(self):
        for rel, key, msc in fsgroup_movers():
            if key in WALK_ACCEPTED:
                continue
            with self.subTest(file=rel, source=key):
                self.assertEqual(msc.get("fsGroupChangePolicy"), "OnRootMismatch",
                                 "fsGroup without OnRootMismatch re-chgrps the clone every run")

    def test_accepted_walkers_still_exist(self):
        keys = {k for _, k, _ in fsgroup_movers()}
        self.assertEqual(WALK_ACCEPTED - keys, set(), "drop stale WALK_ACCEPTED entries")


if __name__ == "__main__":
    unittest.main()
