"""Joplin's barman store keeps 30 days, which replaced the Windmill logical dump.

infra-ydify.3 (2026-12-07): f/config_backup/joplin_pg_backup (exec pg_dump, 30 daily
dumps in config-backups) was retired under the export steering (stateful workloads back
themselves up internally). CNPG barman already covered joplin-pg with continuous WAL and
point-in-time recovery, but only for 14 days; the user chose to keep the dump's 30-day reach
on barman instead.
"""

import unittest

import yaml

from tests.fleetlib import repo_root


class JoplinPgKeeps30Days(unittest.TestCase):
    def test_barman_store_retention_is_30_days(self):
        docs = [d for d in yaml.safe_load_all((repo_root() / "joplin" / "joplin-pg.yml").read_text()) if d]
        stores = [d for d in docs if d.get("kind") == "ObjectStore"]
        self.assertEqual(len(stores), 1)
        self.assertEqual(stores[0]["spec"]["retentionPolicy"], "30d")


if __name__ == "__main__":
    unittest.main()
