"""Cloud chains end on the local brain after DeepSeek, so a spent DeepSeek balance fails over.

User decision 2026-12-29: DeepSeek was the last hop with nothing behind it, so a zero
balance failed every automation run (2026-09-30, 10-25, 10-28). Each chain whose own head
is a CLOUD model now ends ..., cn-deepseek-flash[-gheim], local-closed-best. That makes an
exhausted balance the designed failover (memory
feedback_no_alert_when_api_credit_is_fully_spent_2026_12_06), and the balance alerts stop
paging.

Left alone, by the policy in ~/.config/llm-doors/FAILOVER.md:
- the cn-deepseek-* / eu-mistral-* direct controls keep no row (a row on a shared hop
  imposes its tail on every parent);
- O2's route keeps exactly ["cn-deepseek-flash"];
- cn-to-us keeps its own row; it reaches the local tail only through us-claude-sonnet;
- local-headed doors (local-tail-*, auto, auto-fable, auto-nothink, casa, infra-sre) already
  started on the local brain, so a second local attempt after DeepSeek adds only latency.
local-closed-best has no row of its own, so every chain stops there and the fail-closed
doors gain no cloud reach.
"""

import pathlib
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
LOCAL = "local-closed-best"
DEEPSEEK = {"cn-deepseek-flash", "cn-deepseek-flash-gheim"}
CLOUD_HEADED = {
    "api-fable",
    "api-opus",
    "api-sonnet",
    "auto-heuristic-local-cn",
    "auto-local-cn-pro",
    "auto-local-tiel-cn-pro",
    "claude-api-fable",
    "claude-api-haiku",
    "claude-api-opus",
    "claude-api-sonnet",
    "claude-api-sonnet-gheim",
    "claude-fable-5-2",
    "claude-haiku-4-5-20251001",
    "claude-haiku-4-5-20251001-gheim",
    "claude-mythos-5-2",
    "claude-mythos-5-2-gheim",
    "claude-opus-4-8",
    "claude-opus-5",
    "claude-opus-5-5",
    "claude-opus-5-5-gheim",
    "claude-sonnet-5",
    "claude-sonnet-5-5",
    "claude-sonnet-5-5-gheim",
    "fable",
    "mythos",
    "opus",
    "sonnet",
    "us-claude-fable",
    "us-claude-opus",
    "us-claude-sonnet",
    "us-claude-sonnet-gheim",
    "us-to-cn",
    "us-to-cn--anthropic-picker",
    "us-to-cn-gheim",
    "us-to-cn-gheim--anthropic-picker",
    "work",
    "work--anthropic-picker",
    "work-gheim",
    "work-gheim--anthropic-picker",
}


def rows():
    cfg = yaml.safe_load(yaml.safe_load(CONFIG.read_text())["data"]["config.yaml"])
    out = {}
    for row in cfg["litellm_settings"]["fallbacks"]:
        out.update(row)
    return out


class CloudChainsEndLocal(unittest.TestCase):
    def setUp(self):
        self.rows = rows()

    def test_every_cloud_headed_chain_ends_deepseek_then_local(self):
        for group in sorted(CLOUD_HEADED):
            with self.subTest(group=group):
                chain = self.rows[group]
                self.assertIn(chain[-2], DEEPSEEK)
                self.assertEqual(chain[-1], LOCAL)

    def test_no_other_chain_gains_the_local_tail(self):
        extra = sorted(g for g, ch in self.rows.items() if ch and ch[-1] == LOCAL and g not in CLOUD_HEADED)
        self.assertEqual(extra, [])

    def test_the_local_tail_has_no_row_of_its_own(self):
        self.assertNotIn(LOCAL, self.rows)


if __name__ == "__main__":
    unittest.main()
