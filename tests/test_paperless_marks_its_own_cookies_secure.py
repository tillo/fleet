"""documents.mdapi.ch marks its own cookies Secure; it does not lean on the edge.

Until paperless-ngx 3.6.0 there was no setting for it, so the edge appended Secure to
every Set-Cookie (`proxy_cookie_flags ~ secure;`, infra-7rog.31.12). 3.6.0 (PR #14886)
added PAPERLESS_COOKIE_SECURE, which sets SESSION_COOKIE_SECURE, CSRF_COOKIE_SECURE and
LANGUAGE_COOKIE_SECURE (src/paperless/settings/__init__.py). infra-7rog.41.18.

The in-cluster callers (paperless-mcp, f/paperless/*) reach the Service over plain
http, where a client never sends a Secure cookie back. They authenticate with an API
token header, not a session, so they are unaffected.
"""

import pathlib
import unittest

import yaml

from test_paperless_allowed_hosts_admit_probes_and_callers import env
from test_paperless_liveness_cannot_kill_a_booting_pod import paperless_container


class PaperlessMarksItsOwnCookiesSecure(unittest.TestCase):
    def test_cookie_secure_is_on(self):
        self.assertEqual(env(paperless_container()).get("PAPERLESS_COOKIE_SECURE"), "true")

    def test_the_edge_does_not_rewrite_its_cookies(self):
        """One place decides Secure: the app. The edge rewrite would hide a regression."""
        root = pathlib.Path(__file__).resolve().parent.parent
        for doc in yaml.safe_load_all((root / "paperless/paperless-ing.yml").read_text()):
            if doc and doc.get("kind") == "Ingress":
                annotations = doc["metadata"].get("annotations") or {}
                self.assertNotIn("proxy_cookie_flags", " ".join(annotations.values()))
        self.assertNotIn("set-cookie", (root / "paperless/edge.yml").read_text())


if __name__ == "__main__":
    unittest.main()
