"""The postfix metrics sidecar runs the MAINTAINED fork, as Fleet renders it.

2026-12-03: the chart (docker-mailserver 7.2.0) still defaults to
`blackflysolutions/postfix-exporter@sha256:7ed7c053...`, built 2022-11-29 and never
rebuilt: Debian 11 glibc and Go 1.16 carry two KEV CVEs (CVE-2023-4911,
CVE-2023-44487). It is replaced by ghcr.io/hsn723/postfix_exporter, which keeps the
same flags, port and metric names (showq histograms identical, measured side by side).

Pinned on the RENDERED bundle, because three things must hold together:
  * the image is the fork, by a versioned tag + digest (Renovate-visible);
  * the command is the fork's ENTRYPOINT path `/postfix_exporter`: the chart
    hardcodes `/bin/postfix_exporter`, which does not exist in the fork's scratch
    image, so the container would never start;
  * the showq socket and mail.log paths still point at the DMS volumes, or the
    queue alerts (01-mail.yml MailQueue*) go blind.
"""

from __future__ import annotations

import re
import unittest

from tests.test_mail_rspamd_controller_requires_a_password import rendered_bundle

FORK = re.compile(r"^ghcr\.io/hsn723/postfix_exporter:\d+\.\d+\.\d+-minimal@sha256:[0-9a-f]{64}$")


class PostfixExporterIsTheFork(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = rendered_bundle()
        dep = next(d for d in cls.docs
                   if d.get("kind") == "Deployment" and d["metadata"]["name"] == "docker-mailserver")
        containers = {c["name"]: c for c in dep["spec"]["template"]["spec"]["containers"]}
        cls.exporter = containers["metrics-exporter"]

    def test_image_is_the_fork_by_version_and_digest(self):
        self.assertRegex(self.exporter["image"], FORK)

    def test_command_is_the_forks_entrypoint(self):
        self.assertEqual(self.exporter["command"], ["/postfix_exporter"])

    def test_reads_the_dms_showq_socket_and_mail_log(self):
        self.assertEqual(self.exporter["args"], [
            "--postfix.showq_path", "/var/mail-state/spool-postfix/public/showq",
            "--postfix.logfile_path", "/var/log/mail/mail.log",
        ])

    def test_still_serves_the_metrics_port(self):
        self.assertIn(9154, [p["containerPort"] for p in self.exporter["ports"]])

    def test_the_abandoned_image_is_gone(self):
        images = re.findall(r"'image': '([^']+)'", repr(self.docs))
        self.assertTrue(images)
        self.assertEqual([i for i in images if "blackflysolutions" in i], [])


if __name__ == "__main__":
    unittest.main()
