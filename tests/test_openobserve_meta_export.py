"""openobserve/meta-export: the daily OpenObserve metadata export, inside the namespace.

WHY THIS FILE EXISTS (2026-12-08, infra-ydify.3)
User decision: move f/config_backup/openobserve_meta_backup out of Windmill into a CronJob in
`openobserve` (export steering rule 1), keeping a portable JSON copy beside VolSync's volume
backup. It runs as service account o2-meta-export@mdapi.ch, role meta_export: Get+List on
dashboard and alert folders, functions, pipelines, saved views, users, alert templates and
destinations. NOT streams: in OpenObserve's model `stream` is the parent of logs, metrics and
traces, so that grant let a metadata job search every log (measured 2026-12-08).
New against the old Windmill job: the 84 alert RULES (v2/alerts, fetched one by one because
the list holds summaries only) and the folder lists.
The shared upload/storage/network contract is in tests/exporter_contract.py.
"""
from __future__ import annotations

import io
import json
import tarfile
import types
import unittest

import fleetlib
from exporter_contract import Exporter, ExporterContract, container, register, workdir

OPENOBSERVE = register(Exporter(dir="openobserve/meta-export/", namespace="openobserve",
                                job="openobserve_meta_export", metric="openobserve_backup",
                                bucket="openobserve-meta-export", fetch_port=5080))


def script():
    cm = next(d for d in fleetlib.load_docs(OPENOBSERVE.dir + "script.yml") if d)
    mod = types.ModuleType("meta_export")
    exec(compile(cm["data"]["meta_export.py"], "meta_export.py", "exec"), mod.__dict__)
    return mod


ALERTS = [{"alert_id": "a1", "name": "one"}, {"alert_id": "a2", "name": "two"}]
API = {
    "/api/default/dashboards": {"dashboards": [{"title": "d1"}]},
    "/api/default/functions": {"list": [{"name": "f"}]},
    "/api/default/pipelines": {"list": []},
    "/api/default/savedviews": {"views": []},
    "/api/default/users": {"data": [{"email": "x"}]},
    "/api/default/alerts/templates": [{"name": "t"}],
    "/api/default/alerts/destinations": [{"name": "pushover"}],
    "/api/v2/default/folders/dashboards": {"list": [{"folderId": "default"}]},
    "/api/v2/default/folders/alerts": {"list": [{"folderId": "default"}]},
    "/api/v2/default/alerts": {"list": ALERTS},
    "/api/v2/default/alerts/a1": {"alert_id": "a1", "query_condition": {"sql": "SELECT 1"}},
    "/api/v2/default/alerts/a2": {"alert_id": "a2", "query_condition": {"sql": "SELECT 2"}},
}


def fake_get(api):
    def get(path):
        if path not in api:
            raise RuntimeError(f"404 {path}")
        return api[path]
    return get


class Contract(ExporterContract, unittest.TestCase):
    EXPORTER = OPENOBSERVE


class Collect(unittest.TestCase):
    def setUp(self):
        self.m = script()

    def test_collects_every_endpoint_and_each_alert_in_full(self):
        out = self.m.collect(fake_get(API))
        self.assertEqual(sorted(out), sorted(list(self.m.ENDPOINTS) + ["alerts"]))
        self.assertEqual([a["alert_id"] for a in out["alerts"]], ["a1", "a2"])
        self.assertIn("query_condition", out["alerts"][0])

    def test_counts_read_every_response_shape(self):
        out = self.m.collect(fake_get(API))
        c = self.m.counts(out)
        self.assertEqual(c["dashboards"], 1)
        self.assertEqual(c["alerts_templates"], 1)
        self.assertEqual(c["users"], 1)
        self.assertEqual(c["alerts"], 2)

    def test_a_refused_alert_keeps_its_summary(self):
        # measured 2026-12-08: 59 of 84 alerts refuse the per-alert read even with
        # alert:_all_default (per-object authorisation, not understood yet); the list summary
        # is still exported for them
        m = self.m

        def get(path):
            if path.endswith("/a2"):
                raise m.Forbidden(path)
            return fake_get(API)(path)
        out = m.collect(get)
        self.assertEqual(out["alerts"][0]["query_condition"], {"sql": "SELECT 1"})
        self.assertEqual(out["alerts"][1], {"alert_id": "a2", "name": "two", "_summary_only": True})
        self.assertEqual(m.counts(out)["alerts_summary_only"], 1)

    def test_a_failing_endpoint_aborts(self):
        api = dict(API)
        del api["/api/v2/default/alerts/a2"]
        with self.assertRaises(RuntimeError):
            self.m.collect(fake_get(api))

    def test_problems_flag_an_empty_estate(self):
        api = dict(API, **{"/api/default/dashboards": {"dashboards": []}})
        self.assertIn("dashboards", " ".join(self.m.problems(self.m.counts(self.m.collect(fake_get(api))))))
        self.assertEqual(self.m.problems(self.m.counts(self.m.collect(fake_get(API)))), [])

    def test_archive_holds_one_json_per_endpoint_and_a_readme(self):
        out = self.m.collect(fake_get(API))
        data = self.m.archive(out, stamp="20261208T0125Z")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            names = sorted(t.getnames())
            alerts = json.load(t.extractfile("openobserve-meta-20261208T0125Z/alerts.json"))
        self.assertIn("openobserve-meta-20261208T0125Z/README.md", names)
        self.assertIn("openobserve-meta-20261208T0125Z/dashboards.json", names)
        self.assertEqual(len(alerts), 2)


class Run(unittest.TestCase):
    """run() is the step's whole behaviour: it never raises, it records ok/failed."""

    def setUp(self):
        self.m = script()

    def test_a_good_export_is_ok_with_file_and_key(self):
        w = workdir()
        self.m.run(fake_get(API), str(w), stamp="20261208T0125Z", day="2026-12-08")
        self.assertEqual((w / "status").read_text().strip(), "ok")
        self.assertEqual((w / "key").read_text().strip(),
                         "2026-12-08/openobserve-meta-20261208T0125Z.tar.gz")
        self.assertTrue(open((w / "file").read_text().strip(), "rb").read(2) == b"\x1f\x8b")

    def test_an_api_error_is_failed_not_raised(self):
        w = workdir()
        self.m.run(fake_get({}), str(w), stamp="x", day="y")
        self.assertEqual((w / "status").read_text().strip(), "failed")

    def test_an_empty_estate_is_failed(self):
        w = workdir()
        api = dict(API, **{"/api/v2/default/alerts": {"list": []}})
        self.m.run(fake_get(api), str(w), stamp="x", day="y")
        self.assertEqual((w / "status").read_text().strip(), "failed")


class Image(unittest.TestCase):
    def test_fetch_runs_the_mounted_script(self):
        c = container(OPENOBSERVE, "fetch")
        self.assertEqual(c["command"], ["python3", "/script/meta_export.py"])


if __name__ == "__main__":
    unittest.main()
