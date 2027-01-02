"""The O2 SRE agent must spend its Claude API budget on P1/P2 and the first P3 per title per day.

WHY THIS EXISTS (2026-11-07, infra-r9mzd.43, user decision on infra-3sua):

O2 launches one autonomous RCA per incident: 153 RCAs in 32 h for 106 incidents (~73 a
day, 41 distinct titles, 82% P3/P4), 28.5 LLM calls each at a 68k-token average prompt.
That was ~6 USD/day on DeepSeek (89% of all DeepSeek spend). Priced on Claude Haiku 5.5
the same load is 431-708 USD/month, because ~half the calls cross Haiku's 100k-token
tier (5x price). The user chose: analyse P1/P2 always, the FIRST P3 per title per day,
re-analyses on request, nothing else; and cap every model call under 100k tokens.

The gate lives in `rca_gate.py`, a key of the `o2-sre-agent-shim` ConfigMap in
`openobserve/o2-sre-agent.yml`, installed by that ConfigMap's `entrypoint.py` in front of
the stock app. A gated request is answered with a short policy note in the agent's own
QueryResponse shape, so O2 stores it as the RCA text instead of retrying. The key budget
(openobserve-ai, 30 USD/30d) is the hard stop if the gate is ever not installed.

CI has no o2-sre-agent, httpx or starlette: the module is exec'd on its own and driven
with a hand-built ASGI scope, exactly as the server would call it.
"""

import asyncio
import json
import os
import pathlib
import tempfile
import types
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "openobserve" / "o2-sre-agent.yml"
DAY = 86400


def shim_data() -> dict:
    docs = [d for d in yaml.safe_load_all(CONFIG.read_text()) if d]
    (cm,) = [d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "o2-sre-agent-shim"]
    return cm["data"]


def load_gate() -> types.ModuleType:
    module = types.ModuleType("rca_gate")
    exec(compile(shim_data()["rca_gate.py"], "rca_gate.py", "exec"), module.__dict__)
    return module


G = load_gate()


class Decide(unittest.TestCase):
    def test_p1_p2_always_analysed(self):
        for sev in ("P1", "P2", 1, 2, "p2"):
            allow, _ = G.decide(sev, "X on y", False, {"X on y": 0.0}, now=10.0)
            self.assertTrue(allow, sev)

    def test_first_p3_per_title_per_day(self):
        seen = {}
        self.assertTrue(G.decide("P3", "A on b", False, seen, now=1000.0)[0])
        G.record("P3", "A on b", seen, now=1000.0)
        self.assertFalse(G.decide("P3", "A on b", False, seen, now=1000.0 + DAY - 1)[0])
        self.assertTrue(G.decide("P3", "A on b", False, seen, now=1000.0 + DAY)[0])
        self.assertTrue(G.decide("P3", "Other on b", False, seen, now=1001.0)[0])

    def test_p4_p5_and_unknown_are_skipped(self):
        for sev in ("P4", "P5", 4, 5, "Unknown", None, "bogus"):
            allow, reason = G.decide(sev, "T", False, {}, now=0.0)
            self.assertFalse(allow, sev)
            self.assertTrue(reason)

    def test_p3_without_title_is_skipped(self):
        self.assertFalse(G.decide("P3", None, False, {}, now=0.0)[0])

    def test_reanalysis_always_runs(self):
        self.assertTrue(G.decide("P4", None, True, {}, now=0.0)[0])

    def test_record_only_counts_p3(self):
        seen = {}
        G.record("P1", "A", seen, now=5.0)
        G.record("P3", "B", seen, now=5.0)
        self.assertEqual(seen, {"B": 5.0})

    def test_severity_normalisation(self):
        self.assertEqual(G.severity("P3"), "P3")
        self.assertEqual(G.severity(" p1 "), "P1")
        self.assertEqual(G.severity(2), "P2")
        self.assertEqual(G.severity("4"), "P4")
        self.assertIsNone(G.severity(True))
        self.assertIsNone(G.severity("Unknown"))

    def test_severity_range_is_one_to_five(self):
        for edge, want in ((1, "P1"), (5, "P5"), ("P1", "P1"), ("P5", "P5")):
            self.assertEqual(G.severity(edge), want)
        for outside in (0, 6, -1, "P0", "P6", "0", "6"):
            self.assertIsNone(G.severity(outside), outside)

    def test_skip_reason_names_the_raw_severity(self):
        self.assertIn("bogus", G.decide("bogus", "T", False, {}, now=0.0)[1])
        self.assertIn("P4", G.decide(4, "T", False, {}, now=0.0)[1])


class ContextLimit(unittest.TestCase):
    def test_every_gateway_model_gets_the_limit(self):
        provider = {"npm": "x", "models": {"claude-api-haiku": {"name": "claude-api-haiku"}}}
        out = G.with_context_limit(provider)
        limit = out["models"]["claude-api-haiku"]["limit"]
        self.assertLessEqual(limit["context"], 100_000)
        self.assertGreater(limit["output"], 0)
        self.assertEqual(out["models"]["claude-api-haiku"]["name"], "claude-api-haiku")
        self.assertNotIn("limit", provider["models"]["claude-api-haiku"], "input must not be mutated")

    def test_provider_without_models_is_returned_unchanged(self):
        self.assertEqual(G.with_context_limit({"npm": "x"}), {"npm": "x"})


def run(coro):
    return asyncio.run(coro)


async def call(app, method, path, body: bytes, root_path=""):
    """Drive an ASGI app like uvicorn; return (status, json_body)."""
    sent = []
    chunks = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return chunks.pop(0) if chunks else {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "method": method, "path": path, "root_path": root_path, "headers": []}
    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    raw = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(raw) if raw else None


async def call_text(app, method, path, body: bytes, root_path=""):
    """Drive a STREAMING ASGI app; return (status, headers, raw text)."""
    sent = []
    chunks = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return chunks.pop(0) if chunks else {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "method": method, "path": path, "root_path": root_path, "headers": []}
    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    raw = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], {k.lower(): v for k, v in start["headers"]}, raw.decode()


def frames_of(text: str) -> list[dict]:
    return [json.loads(line[len("data: "):]) for line in text.splitlines() if line.startswith("data: ")]


class Memory(unittest.TestCase):
    """The gate memory on disk: a pod restart must not re-buy a title's first analysis."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "memory.json")

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, table, clock, **extra):
        return G.RcaGate(Downstream(), lookup=lookup_of(table), clock=lambda: clock, memory_path=self.path, **extra)

    def test_a_restarted_gate_still_knows_the_title(self):
        table = {"a": {"title": "T", "severity": "P1"}, "b": {"title": "T", "severity": "P1"}}
        run(call(self.gate(table, 1000.0), "POST", "/sre-rca/query", rca_body(incident_id="a")))
        _, body = run(call(self.gate(table, 2000.0), "POST", "/sre-rca/query", rca_body(incident_id="b")))
        self.assertIn("already analysed", body["response"])

    def test_the_same_incident_still_runs_after_a_restart(self):
        table = {"a": {"title": "T", "severity": "P1"}}
        run(call(self.gate(table, 1000.0), "POST", "/sre-rca/query", rca_body(incident_id="a")))
        _, body = run(call(self.gate(table, 2000.0), "POST", "/sre-rca/query", rca_body(incident_id="a")))
        self.assertEqual(body["response"], "stock")

    def test_the_p3_allowance_survives_too(self):
        table = {"a": {"title": "T3", "severity": "P3"}, "b": {"title": "T3", "severity": "P3"}}
        run(call(self.gate(table, 1000.0), "POST", "/sre-rca/query", rca_body(incident_id="a")))
        _, body = run(call(self.gate(table, 2000.0), "POST", "/sre-rca/query", rca_body(incident_id="b")))
        self.assertIn("already analysed", body["response"])

    def test_missing_file_is_an_empty_memory(self):
        app = self.gate({}, 1.0)
        self.assertEqual((app.seen, app.hi_seen), ({}, {}))

    def test_corrupt_file_starts_empty_and_says_so(self):
        pathlib.Path(self.path).write_text("{nope")
        lines = []
        app = self.gate({}, 1.0, log=lines.append)
        self.assertEqual(app.hi_seen, {})
        self.assertTrue(any("unreadable" in line for line in lines), lines)

    def test_entries_older_than_a_day_are_dropped_on_save(self):
        G.save_memory(self.path, {"old": 0.0, "new": 90000.0}, {"T": (10.0, "P1", "a")}, now=100000.0)
        self.assertEqual(json.loads(pathlib.Path(self.path).read_text()),
                         {"seen": {"new": 90000.0}, "hi_seen": {}})

    def test_an_unwritable_volume_does_not_break_the_decision(self):
        lines = []
        app = G.RcaGate(Downstream(), lookup=lookup_of({"a": {"title": "T", "severity": "P1"}}),
                        clock=lambda: 1.0, memory_path="/proc/definitely/not/writable.json", log=lines.append)
        status, body = run(call(app, "POST", "/sre-rca/query", rca_body(incident_id="a")))
        self.assertEqual((status, body["response"]), (200, "stock"))
        self.assertTrue(any("not saved" in line for line in lines), lines)


class SameMinuteBurst(unittest.TestCase):
    def test_two_incidents_of_one_title_arriving_together_run_once(self):
        table = {"a": {"title": "T", "severity": "P1"}, "b": {"title": "T", "severity": "P1"}}

        async def slow_lookup(incident_id):
            await asyncio.sleep(0.01)  # the await where the two requests used to interleave
            return table.get(incident_id)

        down = Downstream()
        app = G.RcaGate(down, lookup=slow_lookup, clock=lambda: 1000.0)

        async def both():
            return await asyncio.gather(call(app, "POST", "/sre-rca/query", rca_body(incident_id="a")),
                                        call(app, "POST", "/sre-rca/query", rca_body(incident_id="b")))

        (_, first), (_, second) = run(both())
        self.assertEqual(sum("already analysed" in r["response"] for r in (first, second)), 1)
        self.assertEqual(len(down.bodies), 1)


class CancelRetry(unittest.TestCase):
    """A skip cancels O2's run first; O2 refuses the DELETE until the run exists."""

    def setUp(self):
        self.old = (G.CANCEL_TRIES, G.CANCEL_RETRY_S)
        G.CANCEL_RETRY_S = 0

    def tearDown(self):
        G.CANCEL_TRIES, G.CANCEL_RETRY_S = self.old

    def skip_with(self, cancel):
        logs = []
        app = G.RcaGate(Downstream(), lookup=lookup_of({"i": {"title": "T", "severity": "P4"}}),
                        clock=lambda: 1.0, cancel=cancel)
        app.log = logs.append
        status, body = run(call(app, "POST", "/sre-rca/query", rca_body(incident_id="i", severity="P4")))
        self.assertEqual(status, 200)
        return body, logs

    def test_retries_until_o2_has_registered_the_run(self):
        calls = []

        async def cancel(incident_id):
            calls.append(incident_id)
            if len(calls) < 3:
                raise RuntimeError("no run to cancel")

        _, logs = self.skip_with(cancel)
        self.assertEqual(len(calls), 3)
        self.assertTrue(any("run cancelled (attempt 3)" in line for line in logs), logs)

    def test_gives_up_after_the_tries_and_still_answers(self):
        async def cancel(incident_id):
            raise RuntimeError("nope")

        body, logs = self.skip_with(cancel)
        self.assertIn("skipped", body["response"].lower())
        self.assertTrue(any("run cancel failed" in line for line in logs), logs)

    def test_without_a_cancel_hook_the_skip_still_answers(self):
        logs = []
        app = G.RcaGate(Downstream(), lookup=lookup_of({"i": {"title": "T", "severity": "P4"}}), clock=lambda: 1.0)
        app.log = logs.append
        run(call(app, "POST", "/sre-rca/query", rca_body(incident_id="i", severity="P4")))
        self.assertTrue(any("no incident run to cancel" in line for line in logs), logs)


class BundleWiring(unittest.TestCase):
    def test_the_memory_directory_is_a_persistent_volume_mounted_where_the_gate_writes(self):
        docs = [d for d in yaml.safe_load_all(CONFIG.read_text()) if d]
        (dep,) = [d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "o2-sre-agent"]
        (pvc,) = [d for d in docs if d.get("kind") == "PersistentVolumeClaim"
                  and d["metadata"]["name"] == "o2-rca-gate-memory"]
        spec = dep["spec"]["template"]["spec"]
        (vol,) = [v for v in spec["volumes"] if v["name"] == "rca-gate-memory"]
        self.assertEqual(vol["persistentVolumeClaim"]["claimName"], pvc["metadata"]["name"])
        (mount,) = [m for m in spec["containers"][0]["volumeMounts"] if m["name"] == "rca-gate-memory"]
        self.assertTrue(G.MEMORY_PATH.startswith(mount["mountPath"] + "/"), G.MEMORY_PATH)
        self.assertEqual(dep["spec"]["strategy"]["type"], "Recreate")  # ReadWriteOnce needs it
        # appuser is 999 and cannot write a root-owned volume (exec id, 2026-12-10).
        self.assertEqual(spec["securityContext"]["fsGroup"], 999)


class Downstream:
    """Stands in for the stock FastAPI app: records the body it was given."""

    def __init__(self):
        self.bodies = []

    async def __call__(self, scope, receive, send):
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        self.bodies.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b'{"response":"stock"}'})


def rca_body(incident_id="inc1", severity="P3", **extra):
    ctx = {"incident_id": incident_id, "severity": severity, **extra}
    return json.dumps({"query": "analyse", "context": ctx}).encode()


def lookup_of(table):
    async def lookup(incident_id):
        return table.get(incident_id)
    return lookup


class Middleware(unittest.TestCase):
    def make(self, table, clock=lambda: 1000.0):
        down = Downstream()
        return G.RcaGate(down, lookup=lookup_of(table), clock=clock), down

    def test_skipped_p4_never_reaches_the_model(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        status, body = run(call(app, "POST", "/sre-rca/query", rca_body(severity="P4")))
        self.assertEqual(status, 200)
        self.assertEqual(down.bodies, [])
        self.assertIn("skipped", body["response"].lower())
        self.assertEqual(set(body["usage"].values()), {0})
        self.assertIn("llm_calls", body["usage"])
        self.assertEqual(body["history"], [])
        self.assertFalse(body["compacted"])

    def test_allowed_p1_passes_the_body_byte_for_byte(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P1"}})
        raw = rca_body(severity="P1")
        status, body = run(call(app, "POST", "/sre-rca/query", raw))
        self.assertEqual((status, body), (200, {"response": "stock"}))
        self.assertEqual(down.bodies, [raw])

    def test_second_p3_of_a_title_in_a_day_is_skipped(self):
        table = {"a": {"title": "Same on x", "severity": "P3"}, "b": {"title": "Same on x", "severity": "P3"}}
        app, down = self.make(table)
        run(call(app, "POST", "/sre-rca/query", rca_body("a")))
        _, body = run(call(app, "POST", "/sre-rca/query", rca_body("b")))
        self.assertEqual(len(down.bodies), 1)
        self.assertIn("skipped", body["response"].lower())

    def test_incident_severity_wins_over_context(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        run(call(app, "POST", "/sre-rca/query", rca_body(severity="P1")))
        self.assertEqual(down.bodies, [])

    def test_lookup_failure_falls_back_to_context_severity(self):
        app, down = self.make({})
        run(call(app, "POST", "/sre-rca/query", rca_body(severity=2)))
        self.assertEqual(len(down.bodies), 1)
        run(call(app, "POST", "/sre-rca/query", rca_body(severity="P3")))
        self.assertEqual(len(down.bodies), 1, "P3 with no readable title is skipped")

    def test_reanalysis_runs_whatever_the_severity(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        run(call(app, "POST", "/sre-rca/query", rca_body(severity="P4", is_reanalysis=True)))
        self.assertEqual(len(down.bodies), 1)

    def test_everything_else_is_untouched(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        chat = json.dumps({"query": "hi", "context": {}}).encode()
        for method, path, body in (
            ("POST", "/sre-rca/query/stream", chat),                     # interactive UI, no incident
            ("POST", "/o2-ai/query", chat),                              # no incident
            ("GET", "/health", b""),
            ("POST", "/sre-rca/query", b"not json"),                    # let the app 422
        ):
            run(call(app, method, path, body))
        self.assertEqual(len(down.bodies), 4)

    def test_alert_subject_id_is_gated_like_an_incident(self):
        app, down = self.make({"al1": {"title": "T", "severity": "P4"}})
        body = json.dumps({"query": "q", "context": {"subject_id": "al1", "severity": "P4"}}).encode()
        run(call(app, "POST", "/sre-rca/query", body))
        self.assertEqual(down.bodies, [])

    def test_non_gated_routes_keep_the_original_body_stream(self):
        """A pass-through request must reach the app chunk by chunk, not re-buffered."""
        calls = []

        async def down(scope, receive, send):
            while True:
                msg = await receive()
                calls.append(msg)
                if not msg.get("more_body"):
                    break

        app = G.RcaGate(down, lookup=lookup_of({}), clock=lambda: 0.0, log=lambda m: None)
        chunks = [{"type": "http.request", "body": b"a", "more_body": True},
                  {"type": "http.request", "body": b"b", "more_body": False}]

        async def receive():
            return chunks.pop(0)

        # Every POST to a query route is read (that is how the gate recognises an RCA),
        # so the untouched-body guarantee is asserted on routes that are not query routes.
        for method, path in (("POST", "/sre-rca/chat"), ("GET", "/sre-rca/query")):
            chunks[:] = [{"type": "http.request", "body": b"a", "more_body": True},
                         {"type": "http.request", "body": b"b", "more_body": False}]
            calls.clear()
            run(app({"type": "http", "method": method, "path": path}, receive, None))
            self.assertEqual(len(calls), 2, (method, path))

    def test_every_decision_is_logged_with_its_incident(self):
        lines = []
        down = Downstream()
        app = G.RcaGate(down, lookup=lookup_of({"inc9": {"title": "T", "severity": "P4"}}),
                        clock=lambda: 0.0, log=lines.append)
        run(call(app, "POST", "/sre-rca/query", rca_body("inc9", severity="P4")))
        self.assertEqual(len(lines), 1)
        self.assertIn("incident=inc9", lines[0])
        self.assertIn("SKIP", lines[0])

    # --- the SSE route: the one O2 actually uses for autonomous RCAs ---------
    # Measured 2026-11-07: 62 RCA launches in 12 h on /sre-rca/query/stream and
    # ZERO gate decisions, because the matcher only accepted /<agent>/query. The
    # gate failed OPEN and silent, which is the shape it exists to prevent.

    def test_stream_route_skips_a_p4_with_an_sse_policy_note(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        status, headers, text = run(
            call_text(app, "POST", "/sre-rca/query/stream", rca_body(severity="P4")))
        self.assertEqual(status, 200)
        self.assertEqual(down.bodies, [], "a skipped RCA must never reach the model")
        self.assertTrue(headers[b"content-type"].startswith(b"text/event-stream"),
                        headers.get(b"content-type"))
        frames = frames_of(text)
        self.assertEqual([f["type"] for f in frames], ["message", "complete"])
        self.assertIn("skipped", frames[0]["content"].lower())

    def test_stream_route_passes_an_allowed_p1_byte_for_byte(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P1"}})
        raw = rca_body(severity="P1")
        status, _, body = run(call_text(app, "POST", "/sre-rca/query/stream", raw))
        self.assertEqual((status, body), (200, '{"response":"stock"}'))
        self.assertEqual(down.bodies, [raw])

    def test_stream_route_skips_the_second_p3_of_a_title(self):
        table = {"a": {"title": "Same on x", "severity": "P3"}, "b": {"title": "Same on x", "severity": "P3"}}
        app, down = self.make(table)
        run(call_text(app, "POST", "/sre-rca/query/stream", rca_body("a")))
        _, _, text = run(call_text(app, "POST", "/sre-rca/query/stream", rca_body("b")))
        self.assertEqual(len(down.bodies), 1)
        self.assertIn("skipped", frames_of(text)[0]["content"].lower())

    def test_a_query_shaped_request_the_matcher_rejects_is_logged(self):
        """The failure mode: the gate ran, the traffic arrived on a path it did not
        accept, and NOTHING was logged. Any rejected query-shaped request must say so."""
        lines = []
        down = Downstream()
        app = G.RcaGate(down, lookup=lookup_of({}), clock=lambda: 0.0, log=lines.append)
        run(call(app, "POST", "/sre-rca/query/stream/", rca_body(severity="P4")))
        self.assertEqual(len(down.bodies), 1, "an unmatched path still reaches the app")
        self.assertTrue(any("UNMATCHED" in line and "/sre-rca/query/stream/" in line for line in lines),
                        lines)

    def test_every_query_shaped_post_the_gate_does_not_inspect_is_logged(self):
        """A query-shaped POST that escapes the matcher must leave a trace, or a silent
        bypass is indistinguishable from a silent match failure."""
        lines = []
        app = G.RcaGate(Downstream(), lookup=lookup_of({}), clock=lambda: 0.0, log=lines.append)
        run(call(app, "GET", "/health", b""))
        run(call(app, "POST", "/sre-rca/chat", b"{}"))
        self.assertEqual(lines, [], "health probes and non-query POSTs stay quiet")
        run(call(app, "POST", "/sre-rca/query/extra", b"{}"))
        self.assertEqual(len(lines), 1)
        self.assertIn("UNMATCHED POST /sre-rca/query/extra", lines[0])

    # --- root_path: what production actually sends -----------------------------
    # Measured 2026-11-08 on the live pod: `POST /o2_agent/sre-rca/query` with
    # root_path='/o2_agent'. Every unit test above drives the app WITHOUT a
    # root_path, which is exactly why the gate passed its tests for a day while
    # gating zero real requests.

    def test_a_request_behind_a_root_path_is_gated(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        status, body = run(call(app, "POST", "/o2_agent/sre-rca/query",
                                rca_body(severity="P4"), root_path="/o2_agent"))
        self.assertEqual(status, 200)
        self.assertEqual(down.bodies, [], "a P4 behind root_path must not reach the model")
        self.assertIn("skipped", body["response"].lower())

    def test_a_stream_request_behind_a_root_path_answers_with_sse(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        status, headers, text = run(call_text(app, "POST", "/o2_agent/sre-rca/query/stream",
                                              rca_body(severity="P4"), root_path="/o2_agent"))
        self.assertEqual(status, 200)
        self.assertEqual(down.bodies, [])
        self.assertTrue(headers[b"content-type"].startswith(b"text/event-stream"))
        self.assertIn("skipped", frames_of(text)[0]["content"].lower())

    def test_an_allowed_request_behind_a_root_path_still_passes(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P1"}})
        raw = rca_body(severity="P1")
        status, body = run(call(app, "POST", "/o2_agent/sre-rca/query", raw, root_path="/o2_agent"))
        self.assertEqual((status, body), (200, {"response": "stock"}))
        self.assertEqual(down.bodies, [raw])

    def test_root_path_is_stripped_only_when_it_is_a_prefix(self):
        app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
        run(call(app, "POST", "/sre-rca/query", rca_body(severity="P4"), root_path="/o2_agent"))
        self.assertEqual(down.bodies, [], "no prefix: the path is already a route path")

    def test_both_query_routes_are_gated(self):
        """The matcher must not depend on the exact suffix again."""
        for path in ("/sre-rca/query/stream", "/sre-rca/query"):
            app, down = self.make({"inc1": {"title": "T", "severity": "P4"}})
            run(call_text(app, "POST", path, rca_body(severity="P4")))
            self.assertEqual(down.bodies, [], path)

    def test_lifespan_and_websocket_scopes_pass_through(self):
        seen = []

        async def down(scope, receive, send):
            seen.append(scope["type"])

        app = G.RcaGate(down, lookup=lookup_of({}), clock=lambda: 0.0)
        run(app({"type": "lifespan"}, None, None))
        self.assertEqual(seen, ["lifespan"])


class Replay(unittest.TestCase):
    def test_replay_delivers_the_body_once_then_the_callers_own_receive(self):
        async def upstream():
            return {"type": "http.disconnect"}
        receive = G._replay(b"xyz", upstream)
        self.assertEqual(run(receive()), {"type": "http.request", "body": b"xyz",
                                          "more_body": False})
        self.assertEqual(run(receive()), {"type": "http.disconnect"})

    def test_replay_does_not_invent_a_disconnect_while_the_client_is_still_here(self):
        async def upstream():
            await asyncio.Event().wait()          # a live socket: nothing to report
        receive = G._replay(b"xyz", upstream)
        run(receive())
        with self.assertRaises(asyncio.TimeoutError):
            run(asyncio.wait_for(receive(), timeout=0.05))


async def stream_call(app, path, body: bytes):
    """Drive a streaming app with a client that STAYS CONNECTED.

    ``receive`` answers the request body once and then blocks, which is what a live
    socket does; the harness for the JSON routes instead answers ``http.disconnect``
    as soon as the body is spent, and that difference is the whole bug below.
    """
    sent = []
    body_sent = False

    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.Event().wait()

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "method": "POST", "path": path, "root_path": "", "headers": []}
    await asyncio.wait_for(app(scope, receive, send), timeout=5)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


class StreamingSurvivesTheGate(unittest.TestCase):
    """An ALLOWED stream must reach its last frame (broke 2026-11-25 -> 11-28).

    O2 v1.2.0 runs autonomous RCAs on POST /<agent>/query/stream, and Starlette's
    StreamingResponse runs a disconnect listener beside the generator: the moment
    receive() answers ``http.disconnect`` the stream is cancelled. The gate handed the
    app a receive() that FABRICATED that disconnect as soon as the replayed body was
    spent, so every allowed RCA died on its first frame — the app logged
    "Generator cancelled", O2 stored the run as failed ("The analysis was interrupted")
    and no RCA has been usable since the upgrade. Reproduced 2026-11-28 against the
    live agent: a patient client got ``status`` then EOF, while the same request to the
    stock app (no shim) streamed through title, tool calls and complete.
    """

    def test_an_allowed_stream_reaches_its_last_frame(self):
        async def downstream(scope, receive, send):
            while True:                                  # FastAPI reads the body first
                if not (await receive()).get("more_body"):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            cancelled = asyncio.Event()

            async def listen():                          # Starlette's listener, verbatim
                while True:
                    if (await receive())["type"] == "http.disconnect":
                        cancelled.set()
                        return

            listener = asyncio.create_task(listen())
            for i in range(3):
                await asyncio.sleep(0)                   # let the listener look
                if cancelled.is_set():
                    break
                await send({"type": "http.response.body", "body": b"f%d" % i})
            listener.cancel()

        app = G.RcaGate(downstream, clock=lambda: 0.0,
                        lookup=lookup_of({"inc1": {"title": "T", "severity": "P1"}}))
        status, raw = run(stream_call(app, "/sre-rca/query/stream", rca_body(severity="P1")))
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"f0f1f2")


class SkipEndsTheRunCancelled(unittest.TestCase):
    """A policy SKIP must leave O2 a `cancelled` run, not a `failed` one (2026-12-09).

    O2 v1.2.x saves a run's transcript from the opencode event log the agent forwards
    (`sync` frames) and wants a submitted report; the gate's message+complete pair is
    neither, so every skip was stored as failed, "The analysis transcript could not be
    saved" — 1,356 of the last 3,000 runs. O2's own cancel route (DELETE
    /api/v2/{org}/alerts/incidents/{id}/rca) ends the run `cancelled`, cancelled_by the
    agent's service account. Measured 2026-12-09 on incident 3NDyMSdycdMMnO7emBZ0KN1iYCZ:
    a cancel that lands while the gate still holds the request leaves the run cancelled,
    and the reply sent afterwards does not turn it back into a failure. So the gate
    cancels FIRST, then answers.
    """

    def make(self, table, cancel):
        down = Downstream()
        lines = []
        app = G.RcaGate(down, lookup=lookup_of(table), cancel=cancel, clock=lambda: 0.0,
                        log=lines.append)
        return app, down, lines

    def test_a_skip_cancels_the_incident_run_before_answering(self):
        order = []

        async def cancel(incident_id):
            order.append(("cancel", incident_id))

        app, down, lines = self.make({"inc1": {"title": "T", "severity": "P4"}}, cancel)
        sent = []

        async def receive():
            return {"type": "http.request", "body": rca_body(severity="P4"), "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                order.append(("reply", None))
            sent.append(msg)

        scope = {"type": "http", "method": "POST", "path": "/sre-rca/query/stream",
                 "root_path": "", "headers": []}
        run(app(scope, receive, send))
        self.assertEqual(order, [("cancel", "inc1"), ("reply", None)])
        self.assertEqual(down.bodies, [])
        self.assertTrue(any("SKIP" in line and "cancelled" in line for line in lines), lines)

    def test_an_allowed_run_is_never_cancelled(self):
        calls = []

        async def cancel(incident_id):
            calls.append(incident_id)

        app, down, _ = self.make({"inc1": {"title": "T", "severity": "P1"}}, cancel)
        run(call(app, "POST", "/sre-rca/query", rca_body(severity="P1")))
        self.assertEqual(calls, [])
        self.assertEqual(len(down.bodies), 1)

    def test_a_failed_cancel_still_answers_the_skip(self):
        async def cancel(incident_id):
            raise RuntimeError("o2 said 400")

        app, down, lines = self.make({"inc1": {"title": "T", "severity": "P4"}}, cancel)
        status, body = run(call(app, "POST", "/sre-rca/query", rca_body(severity="P4")))
        self.assertEqual(status, 200)
        self.assertIn("skipped", body["response"].lower())
        self.assertEqual(down.bodies, [])
        self.assertTrue(any("cancel failed" in line and "o2 said 400" in line for line in lines), lines)

    def test_an_alert_subject_skip_does_not_call_the_incident_cancel(self):
        """subject_id names an alert run, which the incident cancel route cannot end."""
        calls = []

        async def cancel(incident_id):
            calls.append(incident_id)

        app, down, _ = self.make({"al1": {"title": "T", "severity": "P4"}}, cancel)
        body = json.dumps({"query": "q", "context": {"subject_id": "al1", "severity": "P4"}}).encode()
        run(call(app, "POST", "/sre-rca/query", body))
        self.assertEqual(calls, [])
        self.assertEqual(down.bodies, [])


class Wiring(unittest.TestCase):
    def test_entrypoint_installs_the_gate_and_the_limit_and_fails_open(self):
        src = shim_data()["entrypoint.py"]
        for needle in ("rca_gate", "build_gateway_provider", "create_app", "NOT applied", "run_app()"):
            self.assertIn(needle, src)

    def test_old_health_probe_shim_is_gone(self):
        docs = [d for d in yaml.safe_load_all(CONFIG.read_text()) if d]
        names = [d["metadata"]["name"] for d in docs if d.get("kind") == "ConfigMap"]
        self.assertNotIn("o2-sre-agent-health-probe", names)

    def test_agent_runs_local_first_never_on_the_paid_api_tier(self):
        # infra-96aj3 (user, 2026-12-13): RCA leaves the paid tiers. claude-api-haiku fell
        # back to cn-deepseek-flash all week (Anthropic credit empty) and drained the
        # DeepSeek balance. 2026-12-15 (user, after the graded shadow replay): local first,
        # with cn-deepseek-flash as the ONLY fallback, via O2's own route. Where that
        # route can go is pinned by tests/test_litellm_o2_route_tails_only_to_flash.py.
        docs = [d for d in yaml.safe_load_all(CONFIG.read_text()) if d]
        (dep,) = [d for d in docs if d.get("kind") == "Deployment"]
        env = {e["name"]: e.get("value") for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["O2_AI_MODEL"], "local-tail-cn-flash-best-nothink-o2")



H = 3600.0


class P1P2OncePerTitlePerDay(unittest.TestCase):
    """P1/P2 were always analysed: 210 P1 runs in 9.6 days, 47 of them one Windmill title.

    Measured on the 2026-12-09 run records: once per title per 24 h saves ~10 runs and
    ~0.74 $ a day. A rise in severity (P2 -> P1) still runs, and so does a different
    incident's re-run of its own title (the title memory names the incident).
    """

    def test_second_p1_incident_of_a_title_within_a_day_is_skipped(self):
        hi = {}
        allow, _ = G.decide("P1", "X on y", False, {}, now=0.0, hi_seen=hi, incident_id="a")
        self.assertTrue(allow)
        G.record("P1", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        allow, reason = G.decide("P1", "X on y", False, {}, now=DAY - 1, hi_seen=hi, incident_id="b")
        self.assertFalse(allow)
        self.assertIn("24 h", reason)

    def test_after_a_day_the_title_runs_again(self):
        hi = {}
        G.record("P2", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        self.assertTrue(G.decide("P2", "X on y", False, {}, now=DAY, hi_seen=hi, incident_id="b")[0])

    def test_a_rise_in_severity_runs(self):
        hi = {}
        G.record("P2", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        allow, reason = G.decide("P1", "X on y", False, {}, now=H, hi_seen=hi, incident_id="b")
        self.assertTrue(allow)
        self.assertIn("P1", reason)

    def test_the_same_or_a_lower_severity_is_skipped(self):
        hi = {}
        G.record("P1", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        for sev in ("P1", "P2"):
            self.assertFalse(G.decide(sev, "X on y", False, {}, now=H, hi_seen=hi, incident_id="b")[0], sev)

    def test_the_same_incident_is_not_deduplicated_against_itself(self):
        hi = {}
        G.record("P1", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        self.assertTrue(G.decide("P1", "X on y", False, {}, now=H, hi_seen=hi, incident_id="a")[0])

    def test_other_titles_and_reanalysis_are_untouched(self):
        hi = {}
        G.record("P1", "X on y", {}, now=0.0, hi_seen=hi, incident_id="a")
        self.assertTrue(G.decide("P1", "Z on y", False, {}, now=H, hi_seen=hi, incident_id="b")[0])
        self.assertTrue(G.decide("P1", "X on y", True, {}, now=H, hi_seen=hi, incident_id="b")[0])

    def test_record_keeps_p3_and_p1_p2_apart(self):
        seen, hi = {}, {}
        G.record("P3", "T", seen, now=5.0, hi_seen=hi, incident_id="a")
        G.record("P1", "U", seen, now=6.0, hi_seen=hi, incident_id="b")
        G.record("P4", "V", seen, now=7.0, hi_seen=hi, incident_id="c")
        self.assertEqual(seen, {"T": 5.0})
        self.assertEqual(hi, {"U": (6.0, "P1", "b")})


def run_rec(trigger, state, start_h, dur_s=600.0):
    start = start_h * H * 1e6
    return {"trigger": trigger, "state": state, "started_at": int(start),
            "ended_at": None if state == "running" else int(start + dur_s * 1e6)}


class AlertTypeRerunCap(unittest.TestCase):
    """auto_new_alert_type re-runs: at most ONE per incident, never within 6 h of the
    incident's last analysis. Read from the incident's own run list (O2 keeps it), so a
    pod restart does not reset the count. Measured: 290 re-runs in 9.6 days, up to 26 on
    one incident; the cap saves ~5 analysed runs and ~0.44 $ a day."""

    NOW = 100 * H

    def test_not_a_rerun_gives_no_verdict(self):
        runs = [run_rec("auto_new_incident", "running", 100)]
        self.assertIsNone(G.rerun_decision(runs, self.NOW))
        self.assertIsNone(G.rerun_decision([], self.NOW))
        self.assertIsNone(G.rerun_decision(None, self.NOW))

    def test_a_newest_run_that_is_not_running_gives_no_verdict(self):
        """The current run is the newest RUNNING one; anything else is a race, not a re-run."""
        runs = [run_rec("auto_new_alert_type", "completed", 100), run_rec("auto_new_incident", "completed", 99)]
        self.assertIsNone(G.rerun_decision(runs, self.NOW))

    def test_a_short_completed_run_still_counts_as_an_analysis(self):
        runs = [run_rec("auto_new_alert_type", "running", 100),
                run_rec("auto_new_incident", "completed", 99, dur_s=10)]
        self.assertFalse(G.rerun_decision(runs, self.NOW)[0])

    def test_first_rerun_long_after_the_analysis_runs(self):
        runs = [run_rec("auto_new_alert_type", "running", 100), run_rec("auto_new_incident", "completed", 90)]
        allow, reason = G.rerun_decision(runs, self.NOW)
        self.assertTrue(allow)

    def test_rerun_within_6h_of_the_last_analysis_is_skipped(self):
        runs = [run_rec("auto_new_alert_type", "running", 100), run_rec("auto_new_incident", "completed", 95)]
        allow, reason = G.rerun_decision(runs, self.NOW)
        self.assertFalse(allow)
        self.assertIn("6 h", reason)

    def test_exactly_6h_later_runs(self):
        runs = [run_rec("auto_new_alert_type", "running", 100), run_rec("auto_new_incident", "completed", 94)]
        self.assertTrue(G.rerun_decision(runs, self.NOW)[0])

    def test_second_analysed_rerun_is_skipped_however_late(self):
        runs = [run_rec("auto_new_alert_type", "running", 100),
                run_rec("auto_new_alert_type", "completed", 50),
                run_rec("auto_new_incident", "completed", 10)]
        allow, reason = G.rerun_decision(runs, self.NOW)
        self.assertFalse(allow)
        self.assertIn("1", reason)

    def test_skipped_runs_do_not_count(self):
        """A gate skip lasts under a second (cancelled, or the old failed record): it
        analysed nothing, so it neither uses the allowance nor starts the 6 h."""
        runs = [run_rec("auto_new_alert_type", "running", 100),
                run_rec("auto_new_alert_type", "cancelled", 99, dur_s=0.4),
                run_rec("auto_new_alert_type", "failed", 98, dur_s=0.4),
                run_rec("auto_new_incident", "completed", 10)]
        self.assertTrue(G.rerun_decision(runs, self.NOW)[0])

    def test_a_long_failed_run_counts_as_an_analysis(self):
        runs = [run_rec("auto_new_alert_type", "running", 100),
                run_rec("auto_new_incident", "failed", 97, dur_s=300)]
        self.assertFalse(G.rerun_decision(runs, self.NOW)[0])


class GateAppliesTheDedup(unittest.TestCase):
    def make(self, table, runs_of, clock):
        lines, cancelled = [], []

        async def cancel(incident_id):
            cancelled.append(incident_id)

        async def runs(incident_id):
            return runs_of(incident_id)

        down = Downstream()
        app = G.RcaGate(down, lookup=lookup_of(table), cancel=cancel, runs=runs, clock=clock,
                        log=lines.append)
        return app, down, lines, cancelled

    def test_second_p1_incident_of_a_title_is_cancelled_and_never_reaches_the_model(self):
        table = {"a": {"title": "X on y", "severity": "P1"}, "b": {"title": "X on y", "severity": "P1"}}
        app, down, lines, cancelled = self.make(
            table, lambda i: [run_rec("auto_new_incident", "running", 0)], clock=lambda: 1000.0)
        run(call(app, "POST", "/sre-rca/query", rca_body("a", severity="P1")))
        run(call(app, "POST", "/sre-rca/query", rca_body("b", severity="P1")))
        self.assertEqual(len(down.bodies), 1)
        self.assertEqual(cancelled, ["b"])
        self.assertTrue(any("incident=b SKIP" in line and "(run cancelled)" in line for line in lines), lines)

    def test_a_capped_rerun_is_cancelled(self):
        table = {"a": {"title": "X on y", "severity": "P1"}}
        runs = [run_rec("auto_new_alert_type", "running", 100), run_rec("auto_new_incident", "completed", 99)]
        app, down, lines, cancelled = self.make(table, lambda i: runs, clock=lambda: 100 * H)
        run(call(app, "POST", "/sre-rca/query", rca_body("a", severity="P1")))
        self.assertEqual(down.bodies, [])
        self.assertEqual(cancelled, ["a"])

    def test_a_run_list_failure_fails_open(self):
        def boom(i):
            raise RuntimeError("o2 500")
        app, down, lines, _ = self.make({"a": {"title": "X", "severity": "P1"}}, boom, clock=lambda: 0.0)
        run(call(app, "POST", "/sre-rca/query", rca_body("a", severity="P1")))
        self.assertEqual(len(down.bodies), 1)
        self.assertTrue(any("run list" in line and "o2 500" in line for line in lines), lines)

    def test_reanalysis_skips_the_run_list(self):
        calls = []

        def runs_of(i):
            calls.append(i)
            return []
        app, down, _, _ = self.make({"a": {"title": "X", "severity": "P4"}}, runs_of, clock=lambda: 0.0)
        run(call(app, "POST", "/sre-rca/query", rca_body("a", severity="P4", is_reanalysis=True)))
        self.assertEqual((len(down.bodies), calls), (1, []))


if __name__ == "__main__":
    unittest.main()
