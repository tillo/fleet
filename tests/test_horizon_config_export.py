"""horizon/config-export: the daily Horizon database export (infra-b2bz6.4, infra-ydify.1).

WHY THIS FILE EXISTS (2026-12-08)
On 2026-12-06 a deleted Fleet bundle wiped Horizon's MongoDB; its configuration lived only
there, so the 2-day-old Longhorn backup was the only way back (postmortem action 4). User
decisions: export with mongodump minus the event history (the exact path the 12-07 restore
took); run it INSIDE the namespace with its own bucket credential (export steering rule 1).
The upload/storage/network/credential contract shared with the other in-namespace exporters
lives in tests/exporter_contract.py; this file adds the Mongo-specific fetch checks.
"""
from __future__ import annotations

import unittest

import fleetlib
from exporter_contract import Exporter, ExporterContract, container, register, run_container, workdir

HORIZON = register(Exporter(dir="horizon/config-export/", namespace="horizon",
                            job="horizon_config_export", metric="horizon_config_export",
                            bucket="horizon-config-export", fetch_port=27017))


def script():
    c = container(HORIZON, "dump")
    return "\n".join(c.get("command", []) + c.get("args", []))


def fake_dump(count):
    # mongodump stub: writes a real gzip archive and the log line mongodump prints
    return ('for a in "$@"; do case "$a" in --archive=*) f="${a#--archive=}";; esac; done; '
            'echo data | gzip > "$f"; '
            # the real line, measured 2026-12-08: done dumping `horizon.datasources` (0 documents)
            f'echo "done dumping \\`horizon.certificates\\` ({count} documents)" >&2')


def dump(stubs):
    w = workdir()
    rc, out, _ = run_container(HORIZON, "dump", stubs, w)
    return rc, out, w


class Contract(ExporterContract, unittest.TestCase):
    EXPORTER = HORIZON


class Dump(unittest.TestCase):
    def test_dumps_horizon_without_the_event_history(self):
        s = script()
        self.assertIn("--db horizon", s)
        self.assertIn("--excludeCollection events", s)
        self.assertIn("--excludeCollection discovery_events", s)
        self.assertIn("--gzip --archive=", s)

    def test_checks_the_archive_before_upload(self):
        # `mongorestore --dryRun` reads only the archive headers (measured 2026-12-08: "0
        # document(s) restored"), so the check is the gzip stream plus the dumped certificate
        # count against the live one
        s = script()
        self.assertIn("gzip -t", s)
        self.assertIn("certificates.countDocuments()", s)
        self.assertNotIn("--dryRun", s)

    def test_uses_the_replica_sets_mongo_image(self):
        values = fleetlib.repo_root().joinpath("horizon/values.yml").read_text(encoding="utf-8")
        self.assertIn(f"image: {container(HORIZON, 'dump')['image']}", values)

    def test_mongosh_gets_a_writable_home(self):
        env = {e["name"]: e.get("value") for e in container(HORIZON, "dump").get("env", [])}
        self.assertEqual(env.get("HOME"), "/tmp")


class DumpBehaviour(unittest.TestCase):
    def test_a_complete_dump_is_marked_ok_with_its_file_and_key(self):
        rc, out, w = dump({"mongosh": "echo 590", "mongodump": fake_dump(590)})
        self.assertEqual(rc, 0, out)
        self.assertEqual((w / "status").read_text().strip(), "ok")
        self.assertTrue((w / "file").read_text().strip().endswith(".archive.gz"))
        self.assertRegex((w / "key").read_text().strip(), r"^horizon-\d{8}T\d{4}Z\.archive\.gz$")

    def test_mongosh_warnings_on_stdout_do_not_break_the_count(self):
        # 2026-12-08 first run: with HOME on the read-only /data/db, mongosh printed
        # "Warning: Could not access file: EACCES ..." on stdout before the count, and a
        # good 591-certificate dump was marked failed
        noisy = "echo 'Warning: Could not access file: EACCES'; echo 591"
        _, out, w = dump({"mongosh": noisy, "mongodump": fake_dump(591)})
        self.assertEqual((w / "status").read_text().strip(), "ok", out)

    def test_a_short_dump_is_marked_failed(self):
        _, _, w = dump({"mongosh": "echo 590", "mongodump": fake_dump(12)})
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_a_corrupt_archive_is_marked_failed(self):
        corrupt = fake_dump(590).replace("echo data | gzip >", "echo notgzip >")
        _, _, w = dump({"mongosh": "echo 590", "mongodump": corrupt})
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_a_crashing_mongodump_is_marked_failed_without_failing_the_pod(self):
        rc, out, w = dump({"mongosh": "echo 590", "mongodump": "exit 3"})
        self.assertEqual(rc, 0, out)
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_an_unreachable_mongo_is_marked_failed(self):
        _, _, w = dump({"mongosh": "exit 1", "mongodump": fake_dump(590)})
        self.assertEqual((w / "status").read_text().strip(), "failed")


if __name__ == "__main__":
    unittest.main()
