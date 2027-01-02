"""O2's RCA route runs on the local brain and, when the laptop cannot answer, on
DeepSeek flash and nothing else.

User decision 2026-12-15, after the shadow replay (~/swaptests/o2/grade-20261215):
local first, with a cloud fallback. The ready-made `local-tail-cn-flash-best-nothink`
door is the wrong one for O2: its tail starts with `claude-api-sonnet`, and O2 sends
~2.5k calls a day at 50k+ tokens (the 2026-10-26 exemption in litellm-cm.yml).

So O2 gets its own alias. An alias resolves to its target's deployment (timeout 1800 s
included, set on the DB row) but does NOT inherit the target's fallback row: the
Router looks the chain up by the name the client SENT. The alias therefore needs a
row of its own, and the target must be the fail-closed `local-closed-best-nothink`,
which has no row, so nothing but this row decides where an O2 call can go.
"""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFIG = ROOT / "litellm" / "litellm-cm.yml"
AGENT = ROOT / "openobserve" / "o2-sre-agent.yml"
ROUTE = "local-tail-cn-flash-best-nothink-o2"
TARGET = "local-closed-best-nothink"


def load_config() -> dict:
    return yaml.safe_load(yaml.safe_load(CONFIG.read_text())["data"]["config.yaml"])


def fallback_rows(config: dict) -> dict:
    rows = {}
    for row in config["litellm_settings"]["fallbacks"]:
        rows.update(row)
    return rows


def agent_env() -> dict:
    for doc in yaml.safe_load_all(AGENT.read_text()):
        if doc and doc.get("kind") == "Deployment":
            (container,) = [c for c in doc["spec"]["template"]["spec"]["containers"]
                            if c["name"] == "agent"]
            return {e["name"]: e.get("value") for e in container["env"]}
    raise AssertionError("no Deployment in o2-sre-agent.yml")


class O2RouteTailsOnlyToFlash(unittest.TestCase):
    def setUp(self):
        config = load_config()
        self.aliases = config["router_settings"]["model_group_alias"]
        self.rows = fallback_rows(config)

    def test_the_route_is_an_alias_of_the_fail_closed_local_group(self):
        self.assertEqual(self.aliases.get(ROUTE), TARGET)

    def test_the_target_has_no_tail_of_its_own(self):
        self.assertNotIn(TARGET, self.rows)

    def test_the_route_tails_to_flash_and_nothing_else(self):
        self.assertEqual(self.rows.get(ROUTE), ["cn-deepseek-flash"])

    def test_the_agent_sends_the_route(self):
        self.assertEqual(agent_env().get("O2_AI_MODEL"), ROUTE)


if __name__ == "__main__":
    unittest.main()
