"""The model ids Claude Code's refusal fallback hardcodes are served as API-key groups.

On a safeguard flag Claude Code retries the turn on a fixed model id, whatever door the
session uses: `claude-opus-4-8` for cyber, `claude-opus-5` for bio and frontier_llm,
`claude-sonnet-5` for cyber from sonnet-5-5. Each id is a DB deployment
(anthropic/<id> on ANTHROPIC_API_KEY), so this file only has to give it the same tail as
`us-to-cn` and must not alias it: an alias shadows the DB row of the same name, and the
retired shim aliases sent these ids to the tool-less claude-shim (infra-hwq4k).
"""

import pathlib
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
REFUSAL_RETRY_IDS = ("claude-opus-4-8", "claude-opus-5", "claude-sonnet-5")


def load_config() -> dict:
    return yaml.safe_load(yaml.safe_load(CONFIG.read_text())["data"]["config.yaml"])


class RefusalRetryIds(unittest.TestCase):
    def setUp(self):
        config = load_config()
        self.rows = {}
        for row in config["litellm_settings"]["fallbacks"]:
            self.rows.update(row)
        self.aliases = config["router_settings"].get("model_group_alias") or {}

    def test_every_retry_id_tails_like_us_to_cn(self):
        for model in REFUSAL_RETRY_IDS:
            with self.subTest(model=model):
                self.assertEqual(self.rows.get(model), self.rows["us-to-cn"])

    def test_no_retry_id_is_aliased_over_its_db_row(self):
        for model in REFUSAL_RETRY_IDS:
            with self.subTest(model=model):
                self.assertNotIn(model, self.aliases)


if __name__ == "__main__":
    unittest.main()
