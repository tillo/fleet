"""Tests for custom_callbacks.unattended_router.

Unattended Code traffic (`-p`, SDK runs, anything sending `(external, sdk-cli)`) that asks
for a subscription door must reach the API-credit group instead. Measured 2026-12-06: 1,748
sdk-cli requests in 7 days, 1,723 of them on cn-deepseek-flash and none on claude-api-*.

The rewrite is deliberately narrow: only names that mean "Claude on the subscription" are
moved, only for Code unattended callers, and only when the key is already allowed to use the
target. A deliberate flash request, a guarded `-gheim` twin, and an interactive TUI (`cli`)
are all left alone.
"""

import asyncio
import pathlib
import sys
import types
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
SDK_TUI = "claude-cli/2.1.335 (external, cli)"
SDK_UNATTENDED = "claude-cli/2.1.335 (external, sdk-cli)"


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


class Key:
    def __init__(self, models=None):
        self.models = models


class UnattendedRouterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hook = load_module().unattended_router

    def run_hook(self, data, models=None):
        return asyncio.run(self.hook.async_pre_call_hook(
            user_api_key_dict=Key(models), cache=None, data=data, call_type="anthropic_messages"))

    @staticmethod
    def req(model, user_agent=SDK_UNATTENDED):
        return {"model": model, "metadata": {"user_agent": user_agent}}

    def test_registered_after_the_marker(self):
        cfg = yaml.safe_load(CONFIG.read_text())
        callbacks = yaml.safe_load(cfg["data"]["config.yaml"])["litellm_settings"]["callbacks"]
        self.assertIn("custom_callbacks.unattended_router", callbacks)
        self.assertLess(callbacks.index("custom_callbacks.unattended_billing_marker"),
                        callbacks.index("custom_callbacks.unattended_router"))

    def test_unattended_subscription_door_moves_to_the_credit(self):
        out = self.run_hook(self.req("us-to-cn"))
        self.assertEqual(out["model"], "claude-api-sonnet")

    def test_work_alias_moves_too(self):
        self.assertEqual(self.run_hook(self.req("work"))["model"], "claude-api-sonnet")

    def test_picker_twin_moves_with_its_door(self):
        self.assertEqual(self.run_hook(self.req("us-to-cn--anthropic-picker"))["model"],
                         "claude-api-sonnet")

    def test_interactive_tui_is_untouched(self):
        self.assertIsNone(self.run_hook(self.req("us-to-cn", SDK_TUI)))

    def test_guarded_twin_is_untouched(self):
        # Moving gheim traffic to the unguarded group would drop the PII guard.
        self.assertIsNone(self.run_hook(self.req("us-to-cn-gheim")))

    def test_deliberate_flash_request_is_untouched(self):
        self.assertIsNone(self.run_hook(self.req("cn-deepseek-flash")))

    def test_unrelated_model_is_untouched(self):
        self.assertIsNone(self.run_hook(self.req("claude-sonnet-5-5")))

    def test_key_without_the_target_scope_is_untouched(self):
        self.assertIsNone(self.run_hook(self.req("us-to-cn"), models=["cn-deepseek-flash"]))

    def test_key_with_the_target_scope_is_rewritten(self):
        out = self.run_hook(self.req("us-to-cn"), models=["us-to-cn", "claude-api-sonnet"])
        self.assertEqual(out["model"], "claude-api-sonnet")

    def test_unrestricted_key_models_none(self):
        self.assertEqual(self.run_hook(self.req("us-to-cn"), models=None)["model"],
                         "claude-api-sonnet")

    def test_empty_scope_list_means_unrestricted(self):
        self.assertEqual(self.run_hook(self.req("us-to-cn"), models=[])["model"],
                         "claude-api-sonnet")

    def test_user_agent_falls_back_to_the_request_headers(self):
        data = {"model": "us-to-cn",
                "proxy_server_request": {"headers": {"User-Agent": SDK_UNATTENDED}}}
        self.assertEqual(self.run_hook(data)["model"], "claude-api-sonnet")

    def test_missing_user_agent_is_untouched(self):
        self.assertIsNone(self.run_hook({"model": "us-to-cn", "metadata": {}}))

    def test_non_dict_data_is_untouched(self):
        self.assertIsNone(self.run_hook(["not", "a", "dict"]))
