"""The ntfy relay must turn an Alertmanager webhook into a usable phone page.

WHY (infra-7lybm). The relay is the out-of-band path for pager-health alerts:
when the shared Pushover pool is empty, Pushover cannot deliver the alert that
says so. A relay that mangles the payload fails silently on the one day it
matters, so the render contract is pinned here: the alert NAME must be in the
title (the first thing a phone shows), firing must buzz at max priority, and a
resolved page must not.

The handler test goes through the real HTTP path against a fake ntfy, including
Basic auth, so the Akeyless-provisioned user is proven to be what is sent.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.fleetlib import load_docs

RELAY_YML = "ntfy/relay-cm.yml"
USER = "alertmanager"
PASSWORD = "s3cret-for-tests"
TOPIC = "mdapi-pages"

FIRING = {
    "version": "4",
    "status": "firing",
    "receiver": "ntfy-and-statuspage",
    "externalURL": "http://vmalertmanager-mdapi.monitoring.svc.cluster.local:9093",
    "commonLabels": {"alertname": "PushoverQuotaExhausted", "severity": "critical",
                     "component": "Platform"},
    "commonAnnotations": {"summary": "Pushover pool is EMPTY",
                          "description": "every page is being dropped"},
    "alerts": [
        {"status": "firing",
         "labels": {"alertname": "PushoverQuotaExhausted"},
         "annotations": {"summary": "Pushover pool is EMPTY — every phone page is being dropped"}},
    ],
}


def relay_module():
    docs = list(load_docs(RELAY_YML))
    code = next(d for d in docs if d and d.get("kind") == "ConfigMap")["data"]["relay.py"]
    path = pathlib.Path(tempfile.mkdtemp()) / "ntfy_relay.py"
    path.write_text(code)
    spec = importlib.util.spec_from_file_location("ntfy_relay", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = relay_module()

    def test_a_firing_critical_buzzes_at_max_priority_and_names_the_alert(self):
        body = self.mod.render(FIRING, TOPIC)
        self.assertEqual(body["topic"], TOPIC)
        self.assertIn("PushoverQuotaExhausted", body["title"])
        self.assertIn("FIRING", body["title"])
        self.assertEqual(body["priority"], 5)
        self.assertIn("EMPTY", body["message"])

    def test_a_resolved_page_does_not_buzz(self):
        resolved = dict(FIRING, status="resolved")
        resolved["alerts"] = [dict(a, status="resolved") for a in FIRING["alerts"]]
        body = self.mod.render(resolved, TOPIC)
        self.assertIn("RESOLVED", body["title"])
        self.assertEqual(body["priority"], 3)

    def test_the_message_is_capped_below_the_ntfy_body_limit(self):
        big = dict(FIRING)
        big["commonAnnotations"] = {"description": "x" * 10_000}
        body = self.mod.render(big, TOPIC)
        self.assertLessEqual(len(body["message"]), self.mod.MAX_MESSAGE)

    def test_a_payload_with_no_alerts_still_renders_a_message(self):
        body = self.mod.render({"status": "firing", "commonLabels": {}}, TOPIC)
        self.assertTrue(body["message"])
        self.assertEqual(body["topic"], TOPIC)


class Handler(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = relay_module()
        cls.received = []
        captured = cls.received

        class FakeNtfy(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                captured.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(self.rfile.read(n)),
                })
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        cls.ntfy = ThreadingHTTPServer(("127.0.0.1", 0), FakeNtfy)
        threading.Thread(target=cls.ntfy.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{cls.ntfy.server_address[1]}"
        cls.relay = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            cls.mod.make_handler(url, TOPIC, USER, PASSWORD),
        )
        threading.Thread(target=cls.relay.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.relay.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.relay.shutdown()
        cls.ntfy.shutdown()

    def setUp(self):
        self.received.clear()

    def _post(self, payload):
        request = urllib.request.Request(
            self.base + "/webhook", data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status

    def test_a_webhook_post_reaches_ntfy_with_basic_auth(self):
        self.assertEqual(self._post(FIRING), 200)
        self.assertEqual(len(self.received), 1)
        got = self.received[0]
        expected = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        self.assertEqual(got["auth"], expected)
        self.assertEqual(got["path"], "/")
        self.assertEqual(got["body"]["topic"], TOPIC)
        self.assertEqual(got["body"]["priority"], 5)

    def test_the_health_path_answers_without_publishing(self):
        with urllib.request.urlopen(self.base + "/healthz", timeout=5) as response:
            self.assertEqual(response.status, 200)
        self.assertEqual(self.received, [])


if __name__ == "__main__":
    unittest.main()
