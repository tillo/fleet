"""The ntfy relay must turn an Alertmanager webhook into a usable phone page.

WHY (infra-7lybm). The relay is the out-of-band path for pager-health alerts:
when the shared Pushover pool is empty, Pushover cannot deliver the alert that
says so. A relay that mangles the payload fails silently on the one day it
matters, so the render contract is pinned here: the alert NAME must be in the
title (the first thing a phone shows), firing must buzz at max priority, and a
resolved page must not.

The handler test goes through the real HTTP path against a fake ntfy, including
Basic auth, so the Akeyless-provisioned user is proven to be what is sent.

FAILOVER (2026-12-15). Every critical now reaches the relay as well as Pushover.
The relay publishes only while Pushover cannot deliver, as vmalert sees it: one of
the Pushover-health alerts is firing, or vmalert cannot be asked (fail open, a
duplicate page beats a lost one). With Pushover healthy it answers 200 and
publishes nothing, so the phone does not buzz twice. Its counters are what
NtfyFailoverBroken pages on, so they are pinned here too.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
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
        self.assertEqual(body["message"], "Alertmanager firing")
        self.assertEqual(body["title"], "[FIRING:0] Platform: Alertmanager")
        self.assertEqual(body["topic"], TOPIC)

    def test_per_alert_summaries_win_over_the_common_one(self):
        payload = dict(FIRING, commonAnnotations={"summary": "COMMON"})
        payload["alerts"] = [{"status": "firing", "labels": {}},
                             {"status": "firing", "annotations": {"summary": "OWN"}}]
        self.assertEqual(self.mod.render(payload, TOPIC)["message"], "OWN")

    def test_the_common_summary_fills_in_when_no_alert_has_one(self):
        payload = dict(FIRING, commonAnnotations={"summary": "COMMON"},
                       alerts=[{"status": "firing", "labels": {}}])
        self.assertEqual(self.mod.render(payload, TOPIC)["message"], "COMMON")


def vmalert_reply(*firing, pending=()):
    alerts = [{"name": n, "state": "firing"} for n in firing]
    alerts += [{"name": n, "state": "pending"} for n in pending]
    return {"status": "success", "data": {"alerts": alerts}}


class Gate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = relay_module()

    def test_pushover_is_down_while_a_pushover_health_alert_fires(self):
        for name in ("PushoverQuotaExhausted", "AlertmanagerPushoverDeliveryFailing",
                     "PushoverQuotaProbeFailing"):
            with self.subTest(name=name):
                self.assertTrue(self.mod.pushover_down(vmalert_reply(name, "CephDaemonCrash")))

    def test_pushover_is_up_when_none_fires(self):
        self.assertFalse(self.mod.pushover_down(vmalert_reply("CephDaemonCrash")))

    def test_a_pending_pushover_alert_does_not_open_the_gate(self):
        self.assertFalse(self.mod.pushover_down(
            vmalert_reply(pending=("PushoverQuotaExhausted",))))

    def test_a_malformed_vmalert_reply_is_an_error_not_a_verdict(self):
        for bad in ({}, {"status": "error"}, {"status": "success", "data": {}}, []):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.mod.pushover_down(bad)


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
        cls.gate = {"answer": True}

        def gate():
            answer = cls.gate["answer"]
            if isinstance(answer, Exception):
                raise answer
            return answer

        cls.stats = cls.mod.Stats()
        cls.relay = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            cls.mod.make_handler(url, TOPIC, USER, PASSWORD,
                                 gate=gate, stats=cls.stats),
        )
        threading.Thread(target=cls.relay.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.relay.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.relay.shutdown()
        cls.ntfy.shutdown()

    def setUp(self):
        self.received.clear()
        self.gate["answer"] = True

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

    def test_pushover_healthy_means_no_second_page(self):
        self.gate["answer"] = False
        before = self.stats.counts["skipped"]
        self.assertEqual(self._post(FIRING), 200)
        self.assertEqual(self.received, [])
        self.assertEqual(self.stats.counts["skipped"], before + 1)

    def test_an_unanswerable_gate_fails_open_and_is_counted(self):
        self.gate["answer"] = OSError("vmalert unreachable")
        errors = self.stats.gate_errors
        self.assertEqual(self._post(FIRING), 200)
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.stats.gate_errors, errors + 1)

    def test_a_publish_that_ntfy_refuses_is_a_500_and_counted(self):
        failed = self.stats.counts["failed"]
        relay = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            self.mod.make_handler("http://127.0.0.1:9", TOPIC, USER, PASSWORD,
                                  gate=lambda: True, stats=self.stats))
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        try:
            request = urllib.request.Request(
                f"http://127.0.0.1:{relay.server_address[1]}/webhook",
                data=json.dumps(FIRING).encode(), method="POST")
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(request, timeout=15)
            self.assertEqual(caught.exception.code, 500)
        finally:
            relay.shutdown()
        self.assertEqual(self.stats.counts["failed"], failed + 1)

    def test_a_fresh_relay_reports_zeros_and_ntfy_down_until_checked(self):
        text = self.mod.Stats().render()
        for outcome in ("published", "skipped", "failed"):
            self.assertIn(f'ntfy_relay_notifications_total{{outcome="{outcome}"}} 0\n', text)
        self.assertIn("ntfy_relay_gate_errors_total 0\n", text)
        self.assertIn("ntfy_relay_ntfy_up 0\n", text)

    def test_metrics_expose_outcomes_gate_errors_and_ntfy_health(self):
        self.stats.ntfy_up = 1
        self._post(FIRING)
        with urllib.request.urlopen(self.base + "/metrics", timeout=5) as response:
            text = response.read().decode()
        for outcome in ("published", "skipped", "failed"):
            self.assertRegex(text, rf'ntfy_relay_notifications_total{{outcome="{outcome}"}} \d+')
        self.assertRegex(text, r"ntfy_relay_gate_errors_total \d+")
        self.assertIn("ntfy_relay_ntfy_up 1", text)
        self.assertNotIn(self.received[0]["body"]["title"], text)

    def test_the_health_path_answers_without_publishing(self):
        with urllib.request.urlopen(self.base + "/healthz", timeout=5) as response:
            self.assertEqual(response.status, 200)
        self.assertEqual(self.received, [])


class SlowNtfy(unittest.TestCase):
    """infra-bn4a3 (2026-12-27 08:23Z). ntfy STORED the page but took more than
    the relay's old 10 s to answer (a stuck subscriber, a CPU-starved node). The
    relay called that a failure: 500, Alertmanager retried, the phone got the
    page twice and NtfyFailoverBroken paged on a delivery that had worked. A
    reply within 20 s is a publish; and vmalert answering the gate in 4 s is an
    answer, not a gate error."""

    DELAY = {"seconds": 0}

    @classmethod
    def setUpClass(cls):
        cls.mod = relay_module()
        delay = cls.DELAY

        class Slow(BaseHTTPRequestHandler):
            def _slow(self, body):
                import time
                time.sleep(delay["seconds"])
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self._slow(b"{}")

            def do_GET(self):
                self._slow(json.dumps(vmalert_reply()).encode())

            def log_message(self, *args):
                pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_a_publish_ntfy_answers_in_12s_is_a_publish(self):
        self.DELAY["seconds"] = 12
        body = self.mod.render(FIRING, TOPIC)
        self.assertEqual(self.mod.publish(body, self.url, USER, PASSWORD), 200)

    def test_a_gate_vmalert_answers_in_4s_is_an_answer(self):
        self.DELAY["seconds"] = 4
        self.assertFalse(self.mod.pushover_down(self.mod.get_json(self.url + "/api/v1/alerts")))


class NtfyHealth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = relay_module()

    def test_ntfy_health_reads_the_healthy_flag(self):
        self.assertTrue(self.mod.ntfy_healthy({"healthy": True}))
        self.assertFalse(self.mod.ntfy_healthy({"healthy": False}))
        self.assertFalse(self.mod.ntfy_healthy({}))
        self.assertFalse(self.mod.ntfy_healthy(["healthy"]))


if __name__ == "__main__":
    unittest.main()
