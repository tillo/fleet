"""technitium/backup-export: the daily Technitium export, inside the namespace (infra-ydify.3).

WHY THIS FILE EXISTS (2026-12-08)
User decision: move f/config_backup/technitium_zone_backup out of Windmill into a CronJob in
`technitium` (export steering rule 1), with a dedicated Technitium user instead of an admin
token. Measured: /api/settings/backup needs view+modify+delete on Settings, and a weaker
token still gets HTTP 200 with a JSON "Access was denied." body, so the fetch step must judge
the CONTENT, not the status code. The shared upload/storage/network contract is in
tests/exporter_contract.py.
"""
from __future__ import annotations

import io
import unittest
import zipfile

from exporter_contract import Exporter, ExporterContract, container, register, run_container, workdir

TECHNITIUM = register(Exporter(dir="technitium/backup-export/", namespace="technitium",
                               job="technitium_backup_export", metric="technitium_backup",
                               bucket="technitium-backup", fetch_port=5380,
                               bucket_readers=("offsite", "config-backup")))


def zip_bytes(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in names:
            z.writestr(n, "x")
    return buf.getvalue()


GOOD = ["auth.config", "dns.config", "allowed.config", "zones/mdapi.ch.zone", "zones/home.tillo.ch.zone",
        "scopes/lan.scope", "apps/x/app.json"]


def fetch_with(body: bytes, wget_rc=0, first=None):
    """Run the fetch step with a wget stub that writes `body` to its -O target, or `first`
    on the first call only (a transient refusal)."""
    w = workdir()
    payload = w.parent / (w.name + ".payload")
    payload.write_bytes(body)
    pick = f'"{payload}"'
    if first is not None:
        once = w.parent / (w.name + ".first")
        once.write_bytes(first)
        pick = f'$( [ -e "$TMPDIR/called" ] && echo "{payload}" || echo "{once}" )'
    stub = (f'src={pick}; touch "$TMPDIR/called"; '
            f'while [ $# -gt 0 ]; do [ "$1" = -O ] && cp "$src" "$2"; shift; done; exit {wget_rc}')
    rc, out, tmp = run_container(TECHNITIUM, "fetch", {"wget": stub}, w,
                                 extra_env={"TECHNITIUM_TOKEN": "tok", "RETRY_SLEEP": "0"})
    return rc, out, w


class Contract(ExporterContract, unittest.TestCase):
    EXPORTER = TECHNITIUM


class Fetch(unittest.TestCase):
    def test_a_complete_zip_is_ok_under_the_restore_guards_layout(self):
        rc, out, w = fetch_with(zip_bytes(GOOD))
        self.assertEqual(rc, 0, out)
        self.assertEqual((w / "status").read_text().strip(), "ok", out)
        self.assertRegex((w / "key").read_text().strip(),
                         r"^\d{4}-\d{2}-\d{2}/technitium-primary-backup\.zip$")
        self.assertIn("zones=2", out)

    def test_a_refusal_answered_with_200_is_failed(self):
        refused = b'{"server":"technitium-primary","status":"error","errorMessage":"Access was denied."}'
        rc, out, w = fetch_with(refused)
        self.assertEqual(rc, 0, out)
        self.assertEqual((w / "status").read_text().strip(), "failed")
        self.assertIn("Access was denied", out)

    def test_a_transient_refusal_is_retried(self):
        # 2026-12-08 first in-namespace run: "Could not find file .../querylogs.db-journal"
        # (the Query Logs app's SQLite journal vanished while the zip was built)
        refused = b'{"status":"error","errorMessage":"Could not find file querylogs.db-journal"}'
        rc, out, w = fetch_with(zip_bytes(GOOD), first=refused)
        self.assertEqual((w / "status").read_text().strip(), "ok", out)

    def test_a_zip_without_auth_config_is_failed(self):
        _, _, w = fetch_with(zip_bytes([n for n in GOOD if n != "auth.config"]))
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_a_zip_without_zones_is_failed(self):
        _, _, w = fetch_with(zip_bytes([n for n in GOOD if not n.startswith("zones/")]))
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_an_unreachable_server_is_failed(self):
        _, _, w = fetch_with(b"", wget_rc=1)
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_no_query_logs_and_no_stats(self):
        args = container(TECHNITIUM, "fetch")["args"][0]
        self.assertIn("logs=false", args)
        self.assertIn("stats=false", args)


if __name__ == "__main__":
    unittest.main()
