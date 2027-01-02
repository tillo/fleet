"""Renovate runs tools/prepull-follow.mjs in every fleet MR that updates a docker image.

infra-r9mzd.142 (2026-12-07): a Renovate digest bump of a pre-pulled image (3acaa399,
envuassu Keycloak) left jump/seat-prepull/ on the old digest, and RecoveryImageNotPrepulled
fired until a hand run. The fix is a postUpgradeTask that moves the pre-puller in the same MR.
Same trust model as repin-sha256 (tests/test_renovate_repin_sha256_is_allowed.py): the command
names the copy the renovate job installs from THIS checkout, and the allow-list admits exactly
that command with no arguments, so nothing a repo carries can run under the bot token.
"""

import json
import re
import unittest

import yaml

import fleetlib

SCRIPT = "tools/prepull-follow.mjs"
INSTALLED = "/tmp/renovate-tools/prepull-follow.mjs"
COMMAND = "node %s" % INSTALLED


def renovate_job() -> dict:
    ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    return ci["renovate"]


def allowed(cmd: str) -> bool:
    patterns = json.loads(renovate_job()["variables"]["RENOVATE_ALLOWED_COMMANDS"]["value"])
    return any(re.search(p, cmd) for p in patterns)


def docker_rules() -> list[dict]:
    rules = json.loads((fleetlib.repo_root() / "renovate.json").read_text())["packageRules"]
    return [r for r in rules if COMMAND in json.dumps(r.get("postUpgradeTasks", {}))]


class PrepullFollowIsAllowed(unittest.TestCase):
    def test_the_exact_command_is_admitted_and_nothing_more(self):
        self.assertTrue(allowed(COMMAND))
        for cmd in (COMMAND + " /etc", COMMAND + "; id", "node %s" % SCRIPT,
                    "node -e x " + INSTALLED, "sh -c '%s'" % COMMAND):
            with self.subTest(cmd=cmd):
                self.assertFalse(allowed(cmd))

    def test_the_job_installs_this_repos_script_where_the_command_names_it(self):
        self.assertIn("install -D -m 0555 %s %s" % (SCRIPT, INSTALLED), renovate_job()["before_script"])

    def test_every_docker_update_runs_it_and_may_only_touch_the_prepullers(self):
        rules = docker_rules()
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule.get("matchDatasources"), ["docker"])
        task = rule["postUpgradeTasks"]
        self.assertEqual(task["commands"], [COMMAND])
        self.assertEqual(task["fileFilters"], ["jump/seat-prepull/**"])
        self.assertEqual(task.get("executionMode"), "branch")


if __name__ == "__main__":
    unittest.main()
