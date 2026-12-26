"""backlog/dolt-export: the daily logical dump of the beads tracker, inside the namespace (infra-ydify.7).

WHY THIS FILE EXISTS (2026-12-23)
User-approved note ~/audits/2026-12-23-seat-executed-exporters.md: f/desk/beads_backup ran
`bd export` on the jump seat through wm-gate, with the seat's whole credential set. The dump
moves into a CronJob in `backlog` with its own bucket and a read-only Dolt user.

Why mysqldump and not `bd export`: no bd image exists (beads-app downloads the binary from
GitHub at start, which an egress allow-list would have to open), `dolt dump` refuses a remote
server, and a SQL dump restores into an empty Dolt with `dolt sql < dump.sql` with no bd at
all, every bd table included (config, events, wisps), after which `bd export` still gives the
JSONL. History is VolSync's job (volsync-backup.yml), not this one.

Measured 2026-12-23 on Dolt 2.5.0: information_schema.views hides every view from a user
that is not the definer, whatever it is granted (ALL ON *.* included), so mysqldump run by a
read-only user fails "Got error: 0: when trying to save the result of SHOW CREATE TABLE in
ds_view". SHOW CREATE VIEW works for that user, so the fetch step dumps the tables without
the views and appends each view from SHOW CREATE VIEW. The shared upload/storage/network
contract is in tests/exporter_contract.py.
"""
from __future__ import annotations

import gzip
import pathlib
import unittest

import fleetlib
from exporter_contract import Exporter, ExporterContract, container, env, register, run_container, workdir

BEADS = register(Exporter(dir="backlog/dolt-export/", namespace="backlog",
                          job="beads_dolt_export", metric="beads_dolt_export",
                          bucket="beads-dolt-export", fetch_port=3306))

VIEW = "CREATE VIEW `ready_issues` AS SELECT i.*\nFROM issues i\nWHERE i.status = 'open'"
TABLES = ("-- MySQL dump\nCREATE TABLE `issues` (id varchar(255));\n"
          "INSERT INTO `issues` VALUES ('a');\nINSERT INTO `issues` VALUES ('b');\n"
          "INSERT INTO `issues` VALUES ('c');\n-- Dump completed on 2026-12-23 21:19:02\n")


def fixtures(live="3", views=("blocked_issues", "ready_issues"), view_rc=0, body=TABLES, dump_rc=0):
    """Stub mysql + mysqldump that answer from fixture files: SHOW FULL TABLES lists the
    views, SHOW CREATE VIEW answers name<TAB>body<TAB>charset<TAB>collation like the real
    client in -N -B --raw mode, COUNT(*) gives the live issue count."""
    d = workdir()
    (d / "views").write_text("".join(f"{v}\tVIEW\n" for v in views))
    for v in views:
        (d / f"view-{v}").write_text(f"{v}\t{VIEW.replace('ready_issues', v)}\tutf8mb4\tutf8mb4_0900_bin\n")
    (d / "live").write_text(live + "\n")
    (d / "dump").write_text(body)
    mysql = (f'F={d}; q="$*"; case "$q" in '
             '*"SHOW FULL TABLES"*) cat "$F/views";; '
             f'*"SHOW CREATE VIEW"*) [ {view_rc} = 0 ] || exit {view_rc}; '
             'for f in "$F"/view-*; do v=${f##*/view-}; case "$q" in *"\`$v\`"*) cat "$f";; esac; done;; '
             '*"COUNT(*)"*) cat "$F/live";; '
             '*) exit 9;; esac')
    dump = f'echo "$@" > "$TMPDIR/dump-args"; cat {d}/dump; exit {dump_rc}'
    return {"mysql": mysql, "mysqldump": dump}


def fetch(**kw):
    w = workdir()
    rc, out, tmp = run_container(BEADS, "dump", fixtures(**kw), w, extra_env={"MYSQL_PWD": "pw"})
    return rc, out, w, tmp


def status(w):
    return (w / "status").read_text().strip()


class Contract(ExporterContract, unittest.TestCase):
    EXPORTER = BEADS


class Dump(unittest.TestCase):
    def test_a_complete_dump_is_ok_with_the_views_appended(self):
        rc, out, w, _ = fetch()
        self.assertEqual(rc, 0, out)
        self.assertEqual(status(w), "ok", out)
        self.assertRegex((w / "key").read_text().strip(), r"^beads-infra-\d{8}T\d{4}Z\.sql\.gz$")
        sql = gzip.decompress(pathlib.Path((w / "file").read_text().strip()).read_bytes()).decode()
        self.assertIn("INSERT INTO `issues` VALUES ('c');", sql)
        self.assertIn("DROP VIEW IF EXISTS `blocked_issues`;", sql)
        self.assertIn("CREATE VIEW `blocked_issues` AS SELECT i.*\nFROM issues i\nWHERE i.status = 'open';", sql)
        self.assertIn("CREATE VIEW `ready_issues` AS", sql)
        self.assertLess(sql.index("-- Dump completed"), sql.index("CREATE VIEW `blocked_issues`"))
        self.assertIn("issues live=3 dumped=3 views=2", out)

    def test_the_views_are_left_out_of_mysqldump(self):
        _, _, _, tmp = fetch()
        args = (tmp / "dump-args").read_text()
        self.assertIn("--ignore-table=infra.blocked_issues", args)
        self.assertIn("--ignore-table=infra.ready_issues", args)
        self.assertIn("--single-transaction", args)
        self.assertIn("--skip-extended-insert", args)   # one row per INSERT: the count below
        self.assertIn("--ssl-mode=VERIFY_IDENTITY", args)

    def test_a_failing_mysqldump_is_failed(self):
        # 2026-12-23: mysqldump exited 2 on the view step and still wrote 21 MB
        _, out, w, _ = fetch(dump_rc=2)
        self.assertEqual(status(w), "failed", out)

    def test_a_dump_without_its_trailer_is_failed(self):
        _, out, w, _ = fetch(body=TABLES.replace("-- Dump completed", "-- cut"))
        self.assertEqual(status(w), "failed", out)

    def test_fewer_issues_than_live_is_failed(self):
        _, out, w, _ = fetch(live="4")
        self.assertEqual(status(w), "failed", out)

    def test_an_unreadable_live_count_is_failed(self):
        _, out, w, _ = fetch(live="ERROR 1045")
        self.assertEqual(status(w), "failed", out)
        self.assertIn("live count unreadable", out)

    def test_a_view_that_cannot_be_read_is_failed(self):
        _, out, w, _ = fetch(view_rc=1)
        self.assertEqual(status(w), "failed", out)

    def test_a_database_without_views_still_dumps(self):
        rc, out, w, _ = fetch(views=())
        self.assertEqual(status(w), "ok", out)
        self.assertIn("views=0", out)

    def test_it_logs_in_as_the_read_only_user_over_tls(self):
        e = env(BEADS, "dump")
        self.assertEqual(e["DOLT_USER"], "beads-export")
        self.assertEqual(e["DOLT_HOST"], "dolt.backlog.svc.cluster.local")
        pw = next(x for x in container(BEADS, "dump")["env"] if x["name"] == "MYSQL_PWD")
        self.assertEqual(pw["valueFrom"]["secretKeyRef"]["name"], "beads-dolt-export-reader")


class DoltFence(unittest.TestCase):
    def test_enforce_dolt_admits_the_export_pods(self):
        pol = next(d for d in fleetlib.load_docs("backlog/dolt-netpol-enforce.yml") if d)
        sources = [r.get("source", {}).get("selector") for r in pol["spec"]["ingress"]]
        self.assertIn('app.kubernetes.io/name == "beads-dolt-export"', sources)


if __name__ == "__main__":
    unittest.main()
