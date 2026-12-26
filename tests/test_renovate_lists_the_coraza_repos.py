#!/usr/bin/env python3
"""mdapi/coraza-extproc and mdapi/coraza-wasm are among the bot's repositories.

coraza-wasm builds the edge WAF module eg-edge/waf.yml pins, and coraza-extproc is
the engine it is compared against (CRS parity). Both renovate.json files extend
local>mdapi/renovate-config:image-repo and keep every pin that reaches the edge
MR-only. Unlisted here, the bot never visited them: CRS, TinyGo and the wasilibs
engine pins only moved by hand (infra-qwet.20).
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib


class CorazaReposAreRenovateRepositories(unittest.TestCase):
    def test_the_renovate_job_lists_both_coraza_repos(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        repos = ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(",")
        for repo in ("mdapi/coraza-extproc", "mdapi/coraza-wasm"):
            with self.subTest(repo=repo):
                self.assertIn(repo, repos)


if __name__ == "__main__":
    unittest.main()
