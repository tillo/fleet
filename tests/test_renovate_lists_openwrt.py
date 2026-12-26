#!/usr/bin/env python3
"""mdapi/openwrt is one of the bot's repositories.

Its renovate.json (on main) tracks the bpi-r4 break-glass vault packages, gopass and age,
which pin a GitHub codeload tarball by PKG_VERSION + PKG_HASH in package/mdapi/*/Makefile
on openwrt-25.12-tillo (infra-b7n.15). repin-sha256.mjs moves PKG_HASH in the same MR.
Unlisted here, the bot never visits it and a new upstream release goes unnoticed.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib


class OpenwrtIsARenovateRepository(unittest.TestCase):
    def test_the_renovate_job_lists_mdapi_openwrt(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        repos = ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(",")
        self.assertIn("mdapi/openwrt", repos)


if __name__ == "__main__":
    unittest.main()
