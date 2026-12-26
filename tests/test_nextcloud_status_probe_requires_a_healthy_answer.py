"""A Nextcloud status.php probe must only pass on a healthy, installed instance.

infra-o2iln / 2026-11-29: envuassu's nextcloud-aio-apache pod kept a stale,
read-only mount of the webroot PVC after the Longhorn engine was re-created
(ext4 "I/O error" on every file). Apache answered 403 "Server unable to read
htaccess file" on every path for ~22 h, and the probe stayed green because the
targets used http_any_redirect, which accepts 401/403 as "layer is up". That
module fits SSO-fronted UIs; status.php is an unauthenticated health endpoint
that answers 200 + JSON when Nextcloud works and anything else when it does not.

So every status.php target must use a module that accepts 200 only, does not
follow redirects (a redirect to a login page is not health), and checks the
body says installed and not in maintenance.
"""

from __future__ import annotations

import unittest

from tests.fleetlib import load_docs

PROBES = "monitoring-rules/10-blackbox-probes.yml"
BLACKBOX_VALUES = "monitoring-blackbox/values.yml"


def status_php_probes() -> list[tuple[str, str]]:
    """(target, module) for every Probe target that is a Nextcloud status.php."""
    found = []
    for doc in load_docs(PROBES):
        if doc.get("kind") != "Probe":
            continue
        spec = doc["spec"]
        static = spec.get("targets", {}).get("staticConfig", {}).get("static", [])
        found += [(t, spec.get("module")) for t in static if t.endswith("/status.php")]
    return found


def blackbox_modules() -> dict:
    (values,) = load_docs(BLACKBOX_VALUES)
    return values["config"]["modules"]


class NextcloudStatusProbeTest(unittest.TestCase):
    def test_both_tenants_are_probed(self):
        targets = {t for t, _ in status_php_probes()}
        self.assertEqual(
            targets,
            {"https://cloud.mdapi.ch/status.php", "https://cloud.envuassu.ch/status.php"},
        )

    def test_module_rejects_anything_but_a_healthy_200(self):
        modules = blackbox_modules()
        for target, name in status_php_probes():
            with self.subTest(target=target, module=name):
                http = modules[name]["http"]
                self.assertEqual(http["valid_status_codes"], [200])
                self.assertFalse(http.get("follow_redirects", True))
                body = http.get("fail_if_body_not_matches_regexp", [])
                self.assertIn('"installed":true', body)
                self.assertIn('"maintenance":false', body)


if __name__ == "__main__":
    unittest.main()
