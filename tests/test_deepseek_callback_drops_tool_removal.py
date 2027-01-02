"""The litellm DeepSeek callback must drop `tool_removal` blocks from the history.

WHY THIS EXISTS (2026-12-17):

Claude Code 2.1.351 declares deferred/MCP tool changes mid-conversation in a
`role: system` message as `{"type": "tool_removal", "tool": {"type":
"tool_reference", "name": ...}}` blocks, beside the `tool_addition` blocks the
callback already rewrites. DeepSeek's Anthropic endpoint has no such variant:

    400 Failed to deserialize the JSON body into the target type:
        messages[48].content: unknown variant `tool_removal`, expected one of
        `text`, `image`, `document`, `thinking`, `server_tool_use`, `tool_use`,
        `tool_result`, `web_search_tool_result`, `web_fetch_tool_result`,
        `tool_addition`

so a session whose history carries one loses its DeepSeek tail: the subscription
hop 429s, the API-credit hop 400s on the empty balance, DeepSeek rejects the
message shape, and litellm hands the client the original 429. Sessions without
that block fail over fine, which is why only some sessions broke.

The removal names a tool that earlier history may still reference; those
references must keep resolving against `tools[]`, so the tool stays lifted and
only the unsupported block is dropped. An emptied message is removed rather than
sent with `content: []`. Like the other repairs, it must never edit the caller's
messages in place.

The module is loaded the same way as in
test_deepseek_callback_fills_tool_call_reasoning.py.
"""

import asyncio
import copy
import unittest

from test_deepseek_callback_fills_tool_call_reasoning import load_module

USER = {"role": "user", "content": [{"type": "text", "text": "Search for cats."}]}
READ = {"name": "Read", "description": "Read a file", "input_schema": {"type": "object"}}
SEARCH = {"name": "mcp__web__search", "description": "Search the web",
          "input_schema": {"type": "object"}}


def removal(name):
    return {"type": "tool_removal", "tool": {"type": "tool_reference", "name": name}}


def addition(name):
    return {"type": "tool_addition", "tool": {"type": "tool_definition", "definition": SEARCH}}


def system(*blocks):
    return {"role": "system", "content": list(blocks)}


class DeepSeekToolRemovalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hook = load_module().deepseek_tool_schema_sanitizer.async_pre_call_deployment_hook

    def run_hook(self, model, messages, tools=None):
        kwargs = {"model": model, "messages": messages}
        if tools is not None:
            kwargs["tools"] = tools
        return asyncio.run(self.hook(kwargs, "anthropic_messages"))

    def test_removal_blocks_are_dropped_and_the_rest_kept(self):
        text = {"type": "text", "text": "# Environment update"}
        messages = [USER, system(text, removal("Artifact"), removal("mcp__web__search")), USER]
        tools = [READ]
        before = copy.deepcopy((messages, tools))
        out = self.run_hook("deepseek/deepseek-v4-flash", messages, tools)
        self.assertEqual((messages, tools), before, "the caller's messages or tools were modified in place")
        self.assertEqual(out["messages"][1]["content"], [text])
        self.assertEqual(out["tools"], [READ])

    def test_removal_and_addition_in_one_message(self):
        out = self.run_hook("deepseek/deepseek-v4-flash",
                            [USER, system(removal("Artifact"), addition("mcp__web__search")), USER], [READ])
        self.assertEqual(out["messages"][1]["content"],
                         [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "mcp__web__search"}}])
        self.assertEqual([t["name"] for t in out["tools"]], ["Read", "mcp__web__search"])

    def test_a_message_of_only_removals_is_dropped(self):
        out = self.run_hook("deepseek/deepseek-v4-pro",
                            [USER, system(removal("Artifact"), removal("mcp__web__search")), USER], [READ])
        self.assertEqual(len(out["messages"]), 2)
        self.assertEqual([m["role"] for m in out["messages"]], ["user", "user"])

    def test_messages_without_removals_are_passed_through_as_is(self):
        messages = [system({"type": "text", "text": "reminder"}), USER]
        out = self.run_hook("deepseek/deepseek-v4-flash", messages, [READ])
        self.assertTrue(all(a is b for a, b in zip(out["messages"], messages)), "an acceptable message was rebuilt")

    def test_other_providers_are_not_touched(self):
        for model in ("anthropic/claude-opus-5-5", "openai/ornith-reap-19b"):
            with self.subTest(model):
                self.assertIsNone(self.run_hook(model, [USER, system(removal("Artifact"))], [READ]))


if __name__ == "__main__":
    unittest.main()
