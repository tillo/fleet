"""PostfixDeliveryFailure pages only on mail that will not be delivered.

infra-4kfcp turned the postfix flow on: its grep keyed on `log` while the cri
parser writes `message`, so the relay never saw a postfix line from 2026-07-06
to 2026-11-30. Replayed over 24 h of docker-mailserver's log, the detector as
written would have paged 8 times: 7 `status=deferred` (one unreachable remote,
which postfix retries by itself) and 1 `status=bounced`.

A deferral is postfix doing its job, not a fault. The user's decision
(2026-11-30): page on bounces, `loops back to myself` and a refused relay only.
"""
from __future__ import annotations

import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import relay_module

MAIL = {"namespace_name": "mail", "pod_name": "docker-mailserver-x",
        "labels": {"app.kubernetes.io/name": "docker-mailserver"}}

BOUNCED = ("postfix/smtp[1]: ABCDEF1234: to=<a@example.org>, relay=mx.example.org[192.0.2.1]:25, "
           "delay=3.6, dsn=5.7.1, status=bounced (host said: 550 rejected)")
DEFERRED = ("postfix/smtp[1]: ABCDEF1234: to=<a@example.org>, relay=none, delay=572, dsn=4.4.1, "
            "status=deferred (connect to mx.example.org[192.0.2.1]:25: Connection timed out)")
LOOP = "postfix/smtp[1]: ABCDEF1234: to=<a@example.org>, status=bounced (mail for example.org loops back to myself)"
REFUSED = ("postfix/smtp[1]: ABCDEF1234: to=<a@example.org>, relay=none, delay=1, "
           "status=deferred (connect to mx.example.org[192.0.2.1]:25: Connection refused)")
DOVECOT = ("dovecot: imap-login: Login aborted: Connection closed "
           "(auth service reported temporary failure, 1 attempts in 2 secs)")


class PostfixDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detect = staticmethod(relay_module().detect_postfix_failure)

    def fires(self, line: str, field: str = "message") -> bool:
        return self.detect({field: line, "kubernetes": MAIL}) is not None

    def test_a_bounce_pages(self):
        self.assertTrue(self.fires(BOUNCED))

    def test_a_mail_loop_pages(self):
        self.assertTrue(self.fires(LOOP))

    def test_a_refused_relay_pages(self):
        self.assertTrue(self.fires(REFUSED))

    def test_a_plain_deferral_does_not_page(self):
        self.assertFalse(self.fires(DEFERRED))

    def test_dovecot_temporary_failures_do_not_page(self):
        self.assertFalse(self.fires(DOVECOT))

    def test_the_cri_message_field_is_read(self):
        # the flow now forwards `message` (cri parser), not `log`
        self.assertTrue(self.fires(BOUNCED, field="message"))
        self.assertTrue(self.fires(BOUNCED, field="log"))

    def test_other_namespaces_never_page(self):
        other = {**MAIL, "namespace_name": "web"}
        self.assertIsNone(self.detect({"message": BOUNCED, "kubernetes": other}))


if __name__ == "__main__":
    unittest.main()
