"""The volumes the user moved to the daily Longhorn backup are members of it.

infra-3la13 (user decision 2026-12-08): the mail store (mail-data, mail-state)
and the Evertrust Stream CA database (stream-mongodb) take daily backups. The
other options in that audit (MeshCentral, longer Open WebUI and CipherTrust
retention) were declined.
Membership is the PVC label recurring-job-group.longhorn.io/daily: enabled
(longhorn/recurringjob-daily.yml). The mail chart's PVC template renders no
labels, so the mail label comes from the kustomize post-render. The test
therefore checks the RENDERED bundle, not the values file.
"""
import unittest
from pathlib import Path

import yaml

from tests.test_mail_rspamd_controller_requires_a_password import rendered_bundle

DAILY = "recurring-job-group.longhorn.io/daily"
ROOT = Path(__file__).resolve().parent.parent


def daily_members(docs: list[dict]) -> set[str]:
    return {d["metadata"]["name"] for d in docs
            if d.get("kind") == "PersistentVolumeClaim"
            and (d["metadata"].get("labels") or {}).get(DAILY) == "enabled"}


def stream_extra_objects() -> list[dict]:
    values = yaml.safe_load((ROOT / "stream" / "values.yml").read_text())
    return values["extraObjects"]


class DailyBackupMembers(unittest.TestCase):
    def test_mail_store_is_daily(self):
        self.assertTrue({"docker-mailserver-mail-data", "docker-mailserver-mail-state"}
                        <= daily_members(rendered_bundle()))

    def test_mail_config_and_log_are_not_daily(self):
        members = daily_members(rendered_bundle())
        self.assertNotIn("docker-mailserver-mail-log", members)
        self.assertNotIn("docker-mailserver-mail-config", members)

    def test_stream_mongodb_is_daily(self):
        self.assertIn("stream-mongodb", daily_members(stream_extra_objects()))


if __name__ == "__main__":
    unittest.main()
