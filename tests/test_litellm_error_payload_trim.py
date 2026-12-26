"""litellm ERROR spans do not ship the whole prompt to OpenObserve.

infra-eoec1 (2026-12-18): while the Anthropic API credit was empty the Claude Code
sessions on the jump seat retried claude-sonnet-5-5 / claude-opus-5-5 through litellm
with their full ~0.5-1.2 MB prompts. Every failed attempt (400 credit / 429) was
exported as an ERROR span carrying the prompt in gen_ai.input.messages: 414 ERROR
spans = 219 MB in 5 minutes, ~2.6 GB/hour, and it roughly doubled openobserve-0's
20-minute compaction burst on quo (the node that stalled at 04:17Z, infra-waegu).

Content logging stays ON for successful calls (the 2026-09-29 decision: option a).
What must not ship is the payload of an ERROR span. litellm now exports OTLP to the
in-cluster otel-collector instead of straight to O2 (its own header no longer needed
for auth), and the collector deletes the message attributes on ERROR spans before
batching. The collector's netpol is pinned separately in
test_otel_collector_enforce_policy.py.
"""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "litellm" / "litellm-deploy.yml"
COLLECTOR = ROOT / "openobserve" / "o2-otel-collector.yml"
TRANSFORM = "transform/strip-litellm-error-payload"
PAYLOAD_KEYS = (
    "gen_ai.input.messages",
    "gen_ai.output.messages",
    "gen_ai.system_instructions",
)


def _docs(path: pathlib.Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def _deploy() -> dict:
    return next(d for d in _docs(DEPLOY) if d["kind"] == "Deployment")


def _collector_config() -> dict:
    cm = next(d for d in _docs(COLLECTOR) if d["kind"] == "ConfigMap")
    return yaml.safe_load(cm["data"]["config.yaml"])


class LitellmExportsThroughTheCollector(unittest.TestCase):
    def test_endpoint_is_the_in_cluster_collector(self):
        env = {
            e["name"]: e.get("value")
            for e in _deploy()["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(
            env["OTEL_EXPORTER_OTLP_ENDPOINT"],
            "http://otel-collector.openobserve.svc.cluster.local:4318",
        )
        self.assertEqual(env["OTEL_EXPORTER_OTLP_PROTOCOL"], "http/protobuf")


class CollectorStripsErrorPayloads(unittest.TestCase):
    def test_error_payload_attributes_are_deleted_on_error_spans(self):
        statements = _collector_config()["processors"][TRANSFORM]["trace_statements"]
        span_stmt = next(s for s in statements if s["context"] == "span")["statements"]
        for key in PAYLOAD_KEYS:
            with self.subTest(key=key):
                matching = [
                    st
                    for st in span_stmt
                    if f'delete_key(attributes, "{key}")' in st
                    and "STATUS_CODE_ERROR" in st
                ]
                self.assertEqual(len(matching), 1, f"no ERROR-only delete for {key}")

    def test_transform_runs_before_batch_in_the_traces_pipeline(self):
        processors = _collector_config()["service"]["pipelines"]["traces"]["processors"]
        self.assertIn(TRANSFORM, processors)
        self.assertLess(processors.index(TRANSFORM), processors.index("batch"))


if __name__ == "__main__":
    unittest.main()
