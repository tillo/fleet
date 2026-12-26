"""autobrr's pre-migration DB backups are pruned to the newest few, on autobrr's own node.

infra-ejkp1 (2026-12-01): autobrr copies its whole SQLite DB to
/config/autobrr.db_sv0_<YYYY-MM-DD.HH-MM-SS>.backup before each schema migration and
never deletes one. The DB is ~1.3 GB, the volume 10 Gi: three copies already took half
of it on 2026-12-26. The CronJob keeps the newest KEEP by name (the timestamp in the
name sorts in time order) and deletes the rest, zero-byte husks of the 12-01 manual
truncation included.

Pinned here:
  * the prune script, run for real against a scratch directory: newest KEEP survive,
    older ones go, the live DB and every other file are untouched, a second run
    changes nothing, and fewer than KEEP backups means nothing is deleted;
  * the job mounts autobrr-config and must schedule on autobrr's node (the volume is
    Longhorn RWO: a pod on another node would wait on a multi-attach error forever);
  * no spec.timeZone (the KSM image has no tzdata, see transmission-restart-cron.yml).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from tests.fleetlib import repo_root

MANIFEST = repo_root() / "tv" / "autobrr-backup-prune-cron.yml"


def _cronjob() -> dict:
    docs = [d for d in yaml.safe_load_all(MANIFEST.read_text()) if d]
    return next(d for d in docs if d["kind"] == "CronJob")


def _pod_spec() -> dict:
    return _cronjob()["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def _container() -> dict:
    (container,) = _pod_spec()["containers"]
    return container


def _env() -> dict[str, str]:
    return {e["name"]: e["value"] for e in _container().get("env", [])}


def _backup(name_ts: str) -> str:
    return f"autobrr.db_sv0_{name_ts}.backup"


class PruneScriptBehaviour(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def _touch(self, name: str, size: int = 8) -> None:
        (self.dir / name).write_bytes(b"x" * size)

    def _run(self) -> subprocess.CompletedProcess:
        command = _container()["command"]
        env = {**os.environ, **_env(), "PRUNE_DIR": str(self.dir)}
        return subprocess.run(command, env=env, capture_output=True, text=True, check=True)

    def _names(self) -> set[str]:
        return {p.name for p in self.dir.iterdir()}

    def test_keeps_the_newest_backups_and_deletes_the_rest(self) -> None:
        keep = int(_env()["KEEP"])
        stamps = ["2026-10-21.22-22-03", "2026-11-19.21-08-15", "2026-11-20.21-27-27",
                  "2026-12-16.21-36-30", "2026-12-22.02-43-18"]
        self._touch(_backup(stamps[0]), 0)
        self._touch(_backup(stamps[1]), 0)
        for ts in stamps[2:]:
            self._touch(_backup(ts))
        others = {"autobrr.db", "autobrr.db-wal", "autobrr.db-shm", "config.toml",
                  "autobrr.db.bak-pre-cleanup"}
        for name in others:
            self._touch(name)

        out = self._run().stdout

        self.assertEqual(self._names(), others | {_backup(t) for t in stamps[-keep:]})
        for ts in stamps[:-keep]:
            self.assertIn(_backup(ts), out, "each deletion is logged")

    def test_second_run_changes_nothing(self) -> None:
        for ts in ["2026-11-20.21-27-27", "2026-12-16.21-36-30", "2026-12-22.02-43-18"]:
            self._touch(_backup(ts))
        self._run()
        after_first = self._names()
        self._run()
        self.assertEqual(self._names(), after_first)

    def test_fewer_than_keep_deletes_nothing(self) -> None:
        self._touch(_backup("2026-12-22.02-43-18"))
        self._touch("autobrr.db")
        self._run()
        self.assertEqual(self._names(), {_backup("2026-12-22.02-43-18"), "autobrr.db"})

    def test_missing_directory_fails_loudly(self) -> None:
        shutil.rmtree(self.dir)
        with self.assertRaises(subprocess.CalledProcessError):
            self._run()


class JobPlacement(unittest.TestCase):
    def test_mounts_the_autobrr_volume_at_prune_dir(self) -> None:
        (volume,) = _pod_spec()["volumes"]
        self.assertEqual(volume["persistentVolumeClaim"]["claimName"], "autobrr-config")
        (mount,) = _container()["volumeMounts"]
        self.assertEqual(mount["name"], volume["name"])
        self.assertEqual(mount["mountPath"], _env()["PRUNE_DIR"])

    def test_must_run_on_the_autobrr_node(self) -> None:
        (term,) = _pod_spec()["affinity"]["podAffinity"][
            "requiredDuringSchedulingIgnoredDuringExecution"]
        self.assertEqual(term["labelSelector"]["matchLabels"], {"app": "autobrr"})
        self.assertEqual(term["topologyKey"], "kubernetes.io/hostname")

    def test_keeps_at_least_one_backup(self) -> None:
        self.assertGreaterEqual(int(_env()["KEEP"]), 1)

    def test_no_named_timezone(self) -> None:
        self.assertNotIn("timeZone", _cronjob()["spec"])

    def test_image_is_digest_pinned(self) -> None:
        self.assertIn("@sha256:", _container()["image"])


if __name__ == "__main__":
    unittest.main()
