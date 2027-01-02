"""coiffuredreams' liveness probe must not restart WordPress because its database is slow.

The incident this encodes (infra-h58ad / infra-qn1m0, infra-r9mzd.297): liveness was
httpGet `/`, which renders the WordPress front page and so queries MariaDB. While mariadb
was down (2027-01-01 00:26-01:11Z) and during the 2026-12-31 22:00-23:20Z Longhorn rebuild
tail, `/` timed out and the kubelet killed a healthy Apache 13 times (exit 137).
CrashLoopBackOff then kept the site down ~75 min past the node restore and a few minutes
past mariadb's return. Restarting Apache cannot fix a slow database.

So: liveness asks Apache for a static WordPress core file (no PHP, no DB), a startupProbe
owns the boot, and readiness alone (/wp-login.php) reflects the database.
"""

import unittest

import fleetlib

MANIFEST = "coiffuredreams/coiffuredreams-deploy.yml"
# Served straight from the image by Apache; wp-includes is not on the uploads PVC.
STATIC_SUFFIXES = (".gif", ".png", ".txt", ".css", ".js", ".html")


def container() -> dict:
    found = [c
             for doc in fleetlib.load_docs(MANIFEST)
             if isinstance(doc, dict) and doc.get("kind") == "Deployment"
             and doc["metadata"]["name"] == "coiffuredreams"
             for c in doc["spec"]["template"]["spec"]["containers"]
             if c["name"] == "coiffuredreams"]
    assert len(found) == 1, f"expected one coiffuredreams container, found {len(found)}"
    return found[0]


def db_independent(probe: dict) -> bool:
    if "tcpSocket" in probe:
        return True
    path = probe.get("httpGet", {}).get("path", "/")
    return path.startswith("/wp-includes/") and path.endswith(STATIC_SUFFIXES)


class CoiffuredreamsProbes(unittest.TestCase):
    def setUp(self):
        self.c = container()

    def test_liveness_does_not_touch_the_database(self):
        self.assertTrue(db_independent(self.c["livenessProbe"]),
                        "liveness renders WordPress: a slow DB restarts Apache")

    def test_a_startup_probe_owns_the_boot(self):
        sp = self.c.get("startupProbe")
        self.assertIsNotNone(sp, "no startupProbe")
        self.assertTrue(db_independent(sp), "startup must not wait on the DB either")

    def test_readiness_still_reflects_the_database(self):
        self.assertEqual(self.c["readinessProbe"]["httpGet"]["path"], "/wp-login.php")


if __name__ == "__main__":
    unittest.main()
