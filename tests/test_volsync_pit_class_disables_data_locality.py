"""A VolSync restic source on Longhorn must clone onto a class with dataLocality DISABLED.

The incident this encodes (O2 mirror infra-cokig, LonghornVolumeSnapshotsNearMax,
fired 2026-12-17 05:20-06:30Z on openwebui): every VolSync sync with copyMethod
Snapshot creates a temporary PVC `volsync-<name>-src` from the volume snapshot,
runs the mover on it, and deletes it at cleanup. That PiT clone used to inherit the
SOURCE PVC's StorageClass (best-effort Local, e.g. harvester-longhorn-2replicas).
When a mover retries on repeated failures — the 2026-12-17 Backblaze storage cap
made openwebui fail ~47 times between 04:10 and 06:30Z — the clone stays attached
for hours. Each mover pod landing off the replica's node starts a local replica
rebuild, and every rebuild leaves a system snapshot (auto-cleanup-system-generated
-snapshot=false). Five of them trip LonghornVolumeSnapshotsNearMax on a volume that
is no physical risk: it is deleted with the sync and is never backed up.

restic.storageClassName overrides the StorageClass of that PiT image (VolSync
v0.17.0, volumehandler.go `vh.storageClassName`). With dataLocality disabled the
engine reads the single replica over the network — no rebuild, no snapshot — which
also saves the clone a local replica copy it threw away at detach.
"""

import unittest

import fleetlib


def docs_of(kinds):
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict) and doc.get("kind") in kinds:
                yield rel, doc


def classes_in_repo() -> dict[str, dict]:
    return {
        (doc.get("metadata") or {}).get("name"): doc.get("parameters") or {}
        for _, doc in docs_of({"StorageClass"})
    }


def longhorn_restic_sources():
    """Restic ReplicationSources whose VolumeSnapshotClass is a Longhorn one."""
    for rel, doc in docs_of({"ReplicationSource"}):
        restic = (doc.get("spec") or {}).get("restic")
        if not isinstance(restic, dict):
            continue
        vsc = restic.get("volumeSnapshotClassName") or ""
        if vsc.startswith("longhorn"):
            meta = doc.get("metadata") or {}
            yield f"{rel}: ReplicationSource {meta.get('namespace')}/{meta.get('name')}", restic


class VolsyncPitClassDisablesDataLocalityTest(unittest.TestCase):
    def test_found_the_longhorn_restic_sources(self):
        self.assertGreaterEqual(len(list(longhorn_restic_sources())), 4,
                                "found too few Longhorn restic ReplicationSources -- the reader is broken")

    def test_every_longhorn_restic_source_clones_onto_a_disabled_locality_class(self):
        classes = classes_in_repo()
        wrong = []
        for where, restic in longhorn_restic_sources():
            cls = restic.get("storageClassName")
            if not cls:
                wrong.append(f"{where}: restic.storageClassName is unset "
                             "(inherits the source PVC's best-effort class)")
            elif (classes.get(cls) or {}).get("dataLocality") != "disabled":
                wrong.append(f"{where}: storageClassName={cls!r} "
                             f"(dataLocality={(classes.get(cls) or {}).get('dataLocality')!r})")
        self.assertEqual(wrong, [],
                         "restic PiT clone on a class without dataLocality: disabled -- "
                         "best-effort locality rebuilds a local replica whenever the mover "
                         "lands on another node, and each rebuild leaves a system snapshot "
                         "that trips LonghornVolumeSnapshotsNearMax during a retry storm "
                         "(infra-cokig). Use volsync-pit.")


if __name__ == "__main__":
    unittest.main()
