"""Code traffic that lands on the org API key must be marked as unattended.

WHY THIS EXISTS (2026-12-05):

api.anthropic.com buckets a request by the CLIENT USER-AGENT. A `claude-cli/<v>
(external, cli)` request is billed against the subscription and refused with
"credit balance is too low" when that bucket has no credit, while the same key and
body sent as `(external, sdk-cli)` is billed as unattended API usage and answers 200
(measured 2026-11-28, re-probed 2026-12-05).

The `us-to-cn` door sends Code traffic, so when its subscription hop refuses the
fallback reaches `claude-api-sonnet` still looking like an interactive CLI session and
is refused too; litellm then masks the refusal with a 200 from cn-deepseek-flash, so
the API credit is never drawn. `custom_callbacks.unattended_billing_marker` rewrites
only the entrypoint marker on an org-key deployment whose caller really is Code; the
caller-login (subscription) deployments keep the client's own header.

CI has no litellm, so its CustomLogger base class is stubbed -- same harness as
test_anthropic_beta_stripper.py.
"""

import asyncio
import pathlib
import sys
import types
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
CODE_CLI = "claude-cli/2.1.335 (external, cli)"
CODE_SDK = "claude-cli/2.1.335 (external, sdk-cli)"


def load_module() -> types.ModuleType:
    source = yaml.safe_load(CONFIG.read_text())["data"]["custom_callbacks.py"]
    stub = types.ModuleType("litellm.integrations.custom_logger")
    stub.CustomLogger = type("CustomLogger", (), {})
    saved = {k: sys.modules.get(k) for k in
             ("litellm", "litellm.integrations", "litellm.integrations.custom_logger")}
    sys.modules.update({"litellm": types.ModuleType("litellm"),
                        "litellm.integrations": types.ModuleType("litellm.integrations"),
                        "litellm.integrations.custom_logger": stub})
    try:
        module = types.ModuleType("custom_callbacks")
        exec(compile(source, "custom_callbacks.py", "exec"), module.__dict__)
        return module
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


class UnattendedBillingMarkerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hook = load_module().unattended_billing_marker

    def run_hook(self, kwargs):
        return asyncio.run(self.hook.async_pre_call_deployment_hook(dict(kwargs)))

    @staticmethod
    def req(user_agent, **extra):
        return {"metadata": {"user_agent": user_agent}, **extra}

    def test_registered_after_the_stripper(self):
        cfg = yaml.safe_load(CONFIG.read_text())
        config = yaml.safe_load(cfg["data"]["config.yaml"])
        callbacks = config["litellm_settings"]["callbacks"]
        self.assertIn("custom_callbacks.unattended_billing_marker", callbacks)
        self.assertLess(callbacks.index("custom_callbacks.anthropic_beta_stripper"),
                        callbacks.index("custom_callbacks.unattended_billing_marker"))

    def test_org_key_cli_becomes_sdk_cli(self):
        out = self.run_hook({"api_key": "sk-ant-api03-ORG", **self.req(CODE_CLI)})
        self.assertEqual(out["extra_headers"]["user-agent"], CODE_SDK)

    def test_litellm_metadata_is_read_too(self):
        out = self.run_hook({"api_key": "sk-ant-api03-ORG",
                             "litellm_metadata": {"user_agent": CODE_CLI}})
        self.assertEqual(out["extra_headers"]["user-agent"], CODE_SDK)

    def test_sdk_cli_needs_no_change(self):
        self.assertIsNone(self.run_hook({"api_key": "sk-ant-api03-ORG", **self.req(CODE_SDK)}))

    def test_caller_login_keeps_the_client_header(self):
        self.assertIsNone(self.run_hook({"api_key": "client-login-required", **self.req(CODE_CLI)}))

    def test_non_code_client_untouched(self):
        # O2, Windmill and dsh are not Code traffic; do not relabel them.
        self.assertIsNone(self.run_hook({"api_key": "sk-ant-api03-ORG",
                                         **self.req("python-httpx/0.28")}))

    def test_other_client_headers_are_preserved(self):
        out = self.run_hook({"api_key": "sk-ant-api03-ORG",
                             "extra_headers": {"x-trace": "1"},
                             **self.req(CODE_CLI)})
        self.assertEqual(out["extra_headers"], {"x-trace": "1", "user-agent": CODE_SDK})
