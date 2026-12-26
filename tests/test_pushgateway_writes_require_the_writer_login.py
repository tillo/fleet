"""Pushgateway WRITES need the pg-writer login; reads and the scrape stay open.

infra-o4i3m.5.2 step 4 (network-trust audit 2026-11-10): pushgateway.monitoring:9091 took
PUT/POST/DELETE from any pod with no credential, so a compromised pod could fake or delete
the heartbeats BatchJobStale and the deadman alerts key on, and blind detection before
acting. Steps 1-3 moved every writer to the vmauth-pushgateway front (user pg-writer) and
measured direct writes at zero for 7 days; this closes the direct path.

Why a sidecar and not Pushgateway's own web.config: web.config basic auth gates EVERY path,
so the vmagent scrape, the chart's /-/healthy and /-/ready probes (the 11-16 Alertmanager
crash-loop class) and every Windmill reader of /api/v1/metrics would all need the login
too. A vmauth sidecar owns :9091 and only lets /metrics/job/... through with the login;
Pushgateway itself listens on loopback, so neither the Service nor the pod IP reaches it
around the sidecar.

What breaks if it regresses:
  * Pushgateway listening on a pod-reachable address re-opens the anonymous write path
    behind the sidecar's back (pod IP :9092);
  * a read path missing from the anonymous routes turns into "missing route" for the
    scrape or a reader, and push_time_seconds stops reaching VictoriaMetrics for ALL jobs;
  * vmauth's own /metrics and /-/healthy answer on its listen port unless
    -httpInternalListenAddr moves them: the scrape then reads vmauth's metrics and every
    pushed series disappears while the target stays up;
  * the sidecar reading a different Secret from the front's VMUser makes a rotation
    break every writer.
The behaviour half drives the shipped config through a real vmauth binary
(VMAUTH=..., or .bin/vmauth as fleet-validate installs it) against a recording backend.
"""

from __future__ import annotations

import base64
import http.server
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import yaml

from tests.fleetlib import repo_root

ROOT = Path(repo_root())
VALUES = ROOT / "monitoring-pushgateway" / "values.yml"
FRONT_FILE = ROOT / "monitoring-vm" / "vmauth-pushgateway.yml"
UPSTREAM = "127.0.0.1:9092"
PASSWORD = "s3cr:et/+="
GOOD = "Basic " + base64.b64encode(("pg-writer:" + PASSWORD).encode()).decode()
BAD = "Basic " + base64.b64encode(b"pg-writer:wrong").decode()

# (method, path) a reader or the scrape uses; each must reach Pushgateway with no login.
READS = [("GET", "/metrics"), ("GET", "/api/v1/metrics"), ("GET", "/api/v1/status"),
         ("GET", "/-/healthy"), ("GET", "/-/ready"), ("GET", "/"), ("GET", "/status"),
         ("GET", "/static/pushgateway.js")]
# every write Pushgateway accepts
WRITES = [("PUT", "/metrics/job/j"), ("POST", "/metrics/job/j/instance/i"),
          ("DELETE", "/metrics/job/j"), ("PUT", "/api/v1/admin/wipe")]


def values() -> dict:
    return yaml.safe_load(VALUES.read_text())


def sidecar() -> dict:
    (c,) = [c for c in values()["extraContainers"] if c["name"] == "write-auth"]
    return c


def auth_text() -> str:
    (cm,) = [m for m in values()["extraManifests"] if m["kind"] == "ConfigMap"]
    return cm["data"]["auth.yml"]


def auth_config() -> dict:
    return yaml.safe_load(auth_text())


def vmauth_binary() -> str | None:
    for cand in (os.environ.get("VMAUTH"), str(ROOT / ".bin" / "vmauth"), shutil.which("vmauth-prod")):
        if cand and os.access(cand, os.X_OK):
            return cand
    return None


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TheShape(unittest.TestCase):
    def test_pushgateway_listens_on_loopback_only(self):
        self.assertIn("--web.listen-address=" + UPSTREAM, values()["extraArgs"])

    def test_the_sidecar_owns_the_service_port_and_hides_its_own_endpoints(self):
        args = sidecar()["args"]
        self.assertIn("-httpListenAddr=:9091", args)
        internal = [a for a in args if a.startswith("-httpInternalListenAddr=")]
        self.assertEqual(len(internal), 1, args)
        self.assertTrue(internal[0].split("=", 1)[1].startswith("127.0.0.1:"), internal)

    def test_the_sidecar_reads_the_same_secret_as_the_front(self):
        front = [d for d in yaml.safe_load_all(FRONT_FILE.read_text()) if d and d["kind"] == "VMUser"]
        (user,) = [u for u in front if u["spec"]["username"] == "pg-writer"]
        ref = user["spec"]["passwordRef"]
        (env,) = [e for e in sidecar()["env"] if e["name"] == "PG_WRITER_PASSWORD"]
        self.assertEqual(env["valueFrom"]["secretKeyRef"], {"name": ref["name"], "key": ref["key"]})

    def test_every_route_goes_to_the_loopback_pushgateway(self):
        cfg = auth_config()
        routes = [r for u in cfg["users"] for r in u["url_map"]] + cfg["unauthorized_user"]["url_map"]
        self.assertTrue(routes)
        self.assertEqual({r["url_prefix"] for r in routes}, {"http://" + UPSTREAM})


class TheBehaviour(unittest.TestCase):
    """The shipped auth.yml through a real vmauth, a recording server standing in for Pushgateway."""

    @classmethod
    def setUpClass(cls):
        binary = vmauth_binary()
        if not binary:
            if os.environ.get("CI"):  # a skipped gate in CI reads as a green one
                raise RuntimeError("fleet-validate must provide .bin/vmauth")
            raise unittest.SkipTest("no vmauth binary (set VMAUTH, or fleet-validate's .bin/vmauth)")
        seen = cls.seen = []

        class Backend(http.server.BaseHTTPRequestHandler):
            def answer(self):
                n = int(self.headers.get("content-length") or 0)
                if n:
                    self.rfile.read(n)
                seen.append((self.command, self.path))
                body = b"pushgateway\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = answer

            def log_message(self, *a):
                pass

        cls.backend = http.server.HTTPServer(("127.0.0.1", 0), Backend)
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = Path(cls.tmp.name, "auth.yml")
        cfg.write_text(auth_text().replace(UPSTREAM, "127.0.0.1:%d" % cls.backend.server_port))
        cls.port = free_port()
        args = [a for a in sidecar()["args"] if not a.startswith(("-auth.config=", "-httpListenAddr=",
                                                                   "-httpInternalListenAddr="))]
        cls.proc = subprocess.Popen(
            [binary, "-auth.config=" + str(cfg), "-httpListenAddr=127.0.0.1:%d" % cls.port,
             "-httpInternalListenAddr=127.0.0.1:%d" % free_port(), *args],
            env={"PG_WRITER_PASSWORD": PASSWORD, "PATH": os.environ.get("PATH", "")},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            cls.tearDownClass()
            raise RuntimeError("vmauth did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()
        cls.proc.wait(10)
        cls.backend.shutdown()
        cls.backend.server_close()
        cls.tmp.cleanup()

    def call(self, method, path, auth=None):
        del self.seen[:]
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), method=method,
                                     data=b"m 1\n" if method in ("PUT", "POST") else None)
        if auth:
            req.add_header("Authorization", auth)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_an_anonymous_or_wrong_write_is_401_and_never_reaches_pushgateway(self):
        for method, path in WRITES:
            for auth in (None, BAD):
                with self.subTest(method=method, path=path, auth=auth):
                    code, _ = self.call(method, path, auth)
                    self.assertEqual(code, 401)
                    self.assertEqual(self.seen, [])

    def test_a_write_with_the_login_reaches_pushgateway(self):
        for method, path in WRITES[:3]:
            with self.subTest(method=method, path=path):
                code, _ = self.call(method, path, GOOD)
                self.assertEqual(code, 200)
                self.assertEqual(self.seen, [(method, path)])

    def test_reads_and_the_scrape_reach_pushgateway_without_a_login(self):
        for method, path in READS:
            for auth in (None, GOOD):
                with self.subTest(path=path, auth=auth):
                    code, body = self.call(method, path, auth)
                    self.assertEqual((code, body), (200, b"pushgateway\n"))
                    self.assertEqual(self.seen, [(method, path)])


if __name__ == "__main__":
    unittest.main()
