"""CNPG runs its default monitoring queries against the APPLICATION database.

The incident this encodes (infra-m08j4.5, 2026-12-03): windmill-pg had no
spec.bootstrap, so CNPG defaulted the application database to `app`. The cluster
was filled by an import that kept Windmill's own `windmill` database, so `app`
never existed. Every scrape logged `FATAL: database "app" does not exist` and
the cluster exported 0 cnpg_pg_* families: replication lag, backends, xid age
and WAL archiving for Windmill's Postgres were unmeasured, and every alert on
them was blind to it.

So every Cluster names its application database explicitly, under whichever
bootstrap method it uses. After bootstrap the field only steers monitoring (and
the generated -app Secret), so correcting it on a live cluster is safe; the
webhook accepts it (server-side dry run, 2026-12-08).
"""

import unittest

from test_cnpg_clusters_declare_backup_class import cnpg_clusters

METHODS = ("initdb", "recovery", "pg_basebackup")


def application_database(doc):
    bootstrap = (doc.get("spec") or {}).get("bootstrap") or {}
    for method in METHODS:
        name = (bootstrap.get(method) or {}).get("database")
        if name:
            return name
    return None


class CnpgClustersDeclareApplicationDatabaseTest(unittest.TestCase):
    def test_every_cnpg_cluster_names_its_application_database(self):
        missing = [f"{rel}: {key[0]}/{key[1]}" for rel, key, doc in cnpg_clusters()
                   if application_database(doc) is None]
        self.assertEqual(missing, [], "CNPG Cluster without spec.bootstrap.<method>.database "
                         "(CNPG then monitors a database called `app`)")

    def test_reader_finds_the_database_under_each_method(self):
        for method in METHODS:
            doc = {"spec": {"bootstrap": {method: {"database": "x"}}}}
            self.assertEqual(application_database(doc), "x", method)
        self.assertIsNone(application_database({"spec": {}}))


if __name__ == "__main__":
    unittest.main()
