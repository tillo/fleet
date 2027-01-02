"""The mail pod's env uses only the DMS 17 names (infra-hn5aw.6).

docker-mailserver 17 renamed two env families and ignores the old names:

  * ENABLE_RSPAMD_REDIS -> ENABLE_RSPAMD_VALKEY (the Bayes store, mail-state/lib-valkey);
  * LDAP_QUERY_FILTER_<KIND> -> POSTFIX_<KINDS>_QUERY_FILTER. DMS 17 has no default
    filters, and a lookup table without one is DISABLED: no LDAP users, aliases or
    domains, so every inbound message is rejected.

Both names were set while prod could still roll back to the frozen 2.3 image. Prod has
run DMS 17 since 2026-11-24, and DMS 17 logs an ERROR at every start for each old name
it still finds, so only the new names are kept.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

VALUES = repo_root() / "mail" / "docker-mailserver" / "values.yml"

# DMS <=16 name -> DMS 17 name (CHANGELOG v17.0.0, chart 7.0.0 README).
RENAMED = {
    "ENABLE_RSPAMD_REDIS": "ENABLE_RSPAMD_VALKEY",
    "LDAP_QUERY_FILTER_USER": "POSTFIX_USERS_QUERY_FILTER",
    "LDAP_QUERY_FILTER_GROUP": "POSTFIX_GROUPS_QUERY_FILTER",
    "LDAP_QUERY_FILTER_ALIAS": "POSTFIX_ALIASES_QUERY_FILTER",
    "LDAP_QUERY_FILTER_DOMAIN": "POSTFIX_DOMAINS_QUERY_FILTER",
}


def env() -> dict:
    return yaml.safe_load(VALUES.read_text())["deployment"]["env"]


class EnvNamesAreDms17Only(unittest.TestCase):
    def test_each_renamed_variable_is_set_under_its_new_name_only(self) -> None:
        e = env()
        for old, new in RENAMED.items():
            with self.subTest(old=old, new=new):
                self.assertNotIn(old, e, "DMS 17 logs an ERROR for the old name")
                self.assertIn(new, e, "DMS 17 reads only this name")
                self.assertTrue(str(e[new]).strip(), f"{new} is empty")

    def test_rspamd_keeps_its_bayes_store(self) -> None:
        self.assertEqual(str(env()["ENABLE_RSPAMD_VALKEY"]), "1")

    def test_postfix_filters_select_room_entries_by_kind(self) -> None:
        e = env()
        for kind, ou in (("USERS", "People"), ("GROUPS", "group"),
                         ("ALIASES", "alias"), ("DOMAINS", "domain")):
            with self.subTest(kind=kind):
                self.assertEqual(e[f"POSTFIX_{kind}_QUERY_FILTER"],
                                 f"(&(objectClass=room)(cn=%s)(ou:dn:={ou}))")


if __name__ == "__main__":
    unittest.main()
