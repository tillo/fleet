"""Every cloud chain tries Mistral, then Exoscale, then DeepSeek; direct provider doors stay no-tail.

User decision 2026-12-21: spend Mistral Pro's included monthly API allowance before
metered DeepSeek. User decision 2026-12-31: Exoscale Qwen4-35B-A3B (metered, ~3x cheaper
per call than DeepSeek flash on the bench) sits between them. Each chain that contains
DeepSeek ends Mistral -> Exoscale -> DeepSeek. The cn-deepseek-*, eu-mistral-* and
eu-exoscale-* groups keep no fallback row: direct
provider doors remain controls, and a row on a shared hop would impose its tail on every
parent because the fallback handler recurses into that hop's own row.

O2's own route remains "flash and nothing else" (user, 2026-12-15), pinned by
tests/test_litellm_o2_route_tails_only_to_flash.py.
"""

import pathlib
import unittest

import yaml

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "litellm" / "litellm-cm.yml"
LADDERS = {"cn-deepseek-flash": ["eu-mistral-flash", "eu-exoscale-qwen4", "cn-deepseek-flash"],
           "cn-deepseek-flash-gheim": ["eu-mistral-flash-gheim", "eu-exoscale-qwen4-gheim",
                                       "cn-deepseek-flash-gheim"]}
EXEMPT = {"local-tail-cn-flash-best-nothink-o2"}
NO_TAIL_PREFIXES = ("cn-deepseek-", "eu-mistral-", "eu-exoscale-", "eu-codestral")


def load_config() -> dict:
    return yaml.safe_load(yaml.safe_load(CONFIG.read_text())["data"]["config.yaml"])


def fallback_rows(config: dict) -> dict:
    rows = {}
    for row in config["litellm_settings"]["fallbacks"]:
        rows.update(row)
    return rows


class CloudChainsLadderMistralExoscaleDeepseek(unittest.TestCase):
    def setUp(self):
        self.rows = fallback_rows(load_config())

    def test_every_chain_through_deepseek_ends_mistral_exoscale_deepseek(self):
        checked = 0
        for group, chain in self.rows.items():
            if group in EXEMPT:
                continue
            for deepseek, ladder in LADDERS.items():
                if deepseek in chain:
                    checked += 1
                    with self.subTest(group=group):
                        # since 2026-12-29 a cloud-headed chain may end on the local brain
                        # after DeepSeek (tests/test_litellm_cloud_chains_end_local.py)
                        tail = chain[chain.index(ladder[0]):] if ladder[0] in chain else chain
                        self.assertIn(tail, (ladder, ladder + ["local-closed-best"]))
        self.assertGreater(checked, 30)  # prove the loop measured the real ladder

    def test_deepseek_and_mistral_groups_have_no_tail(self):
        tailed = [g for g in self.rows if g.startswith(NO_TAIL_PREFIXES)]
        self.assertEqual(tailed, [])


if __name__ == "__main__":
    unittest.main()
