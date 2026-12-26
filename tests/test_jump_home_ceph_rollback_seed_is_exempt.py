"""The retired jump-home-ceph PVC has no backup story left and must say why.

O2 row infra-8lp51 refired on 2026-12-12 07:35Z: pvc_backup_uncovered{pvc="jump/jump-home-ceph"} 1.
The 2026-12-11 migration (fleet 164e0f22, infra-tmore.6) moved the seat home to Longhorn
jump-home-iomemory and repointed the VolSync ReplicationSource's sourcePVC to it. The old
ceph-block PVC stays Bound and unmounted as the rollback seed until the 14-day window ends
(delete from 2026-12-25). With no ReplicationSource and no annotation, the coverage probe
is right to call it uncovered.

The exemption is only honest while the PVC is unmounted. If the bastion ever mounts
jump-home-ceph again it is the live home and must be covered, not exempt.
"""

import unittest

import fleetlib

EXEMPT = "mdapi.ch/backup-exempt"
OLD_PVC = "jump-home-ceph"


def pvc_docs():
    return [d for d in fleetlib.load_docs("jump/home-ceph.yml")
            if isinstance(d, dict) and d.get("kind") == "PersistentVolumeClaim"
            and (d.get("metadata") or {}).get("name") == OLD_PVC]


def bastion_claim_names():
    names = []
    for doc in fleetlib.load_docs("jump/bastion.yml"):
        if not (isinstance(doc, dict) and doc.get("kind") == "Deployment"):
            continue
        volumes = (((doc.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
        for vol in volumes:
            claim = (vol.get("persistentVolumeClaim") or {}).get("claimName")
            if claim:
                names.append(claim)
    return names


class JumpHomeCephRollbackSeedTest(unittest.TestCase):
    def test_retired_seed_is_backup_exempt_while_unmounted(self):
        docs = pvc_docs()
        self.assertEqual(len(docs), 1, "jump/home-ceph.yml must declare the jump-home-ceph PVC")
        meta = docs[0].get("metadata") or {}
        exempt = str((meta.get("annotations") or {}).get(EXEMPT) or "").strip()
        if OLD_PVC in bastion_claim_names():
            self.assertEqual(exempt, "", f"jump-home-ceph is mounted by jump-bastion again: "
                             f"remove the {EXEMPT} annotation so the probe checks it")
        else:
            self.assertNotEqual(exempt, "", f"jump-home-ceph is unmounted and has no VolSync "
                                f"source: it needs the {EXEMPT} annotation or PvcBackupUncovered fires daily")


if __name__ == "__main__":
    unittest.main()
