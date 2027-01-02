"""A base backup taken on a standby must not be cancelled by its own primary's VACUUM.

The incident this encodes (infra-broi7, 2026-12-28): dependency-track-pg's daily
base backup runs on the standby (CNPG's default target, prefer-standby). barman's
pg_backup_start waits there for a restartpoint (six minutes on 12-28) inside one
statement, holding a snapshot. DT's 03:00Z metrics burst rewrites millions of rows,
the primary vacuums them, and once the replayed cleanup has waited
max_standby_streaming_delay the standby cancels the statement: SQLSTATE 40001
"User query might have needed to see row versions that must be removed".
No backup that day.

hot_standby_feedback makes the standby report its oldest snapshot so the primary
keeps those rows; the snapshot lives only as long as the pg_backup_start call, so
the bloat it costs is one statement's worth. Clusters named here have shown the
conflict; add one when its backup log does.
"""

import unittest

import fleetlib

FEEDBACK_REQUIRED = {("dependency-track", "dependency-track-pg")}


def cnpg_clusters():
    for _rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(_rel):
            if (isinstance(doc, dict) and doc.get("kind") == "Cluster"
                    and str(doc.get("apiVersion", "")).startswith("postgresql.cnpg.io/")):
                meta = doc.get("metadata") or {}
                yield (meta.get("namespace"), meta.get("name")), doc


class CnpgStandbyBackupKeepsItsSnapshotTest(unittest.TestCase):
    def test_named_clusters_send_hot_standby_feedback(self):
        clusters = dict(cnpg_clusters())
        self.assertTrue(FEEDBACK_REQUIRED <= clusters.keys(),
                        f"cluster gone: {sorted(FEEDBACK_REQUIRED - clusters.keys())}")
        off = []
        for key in sorted(FEEDBACK_REQUIRED):
            params = ((clusters[key].get("spec") or {}).get("postgresql") or {}).get(
                "parameters") or {}
            if params.get("hot_standby_feedback") != "on":
                off.append(f"{key[0]}/{key[1]}")
        self.assertEqual(off, [], "standby base backup can be cancelled by recovery conflict")


if __name__ == "__main__":
    unittest.main()
