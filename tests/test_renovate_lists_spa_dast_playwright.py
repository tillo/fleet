#!/usr/bin/env python3
"""mdapi/spa-dast-playwright is one of the bot's repositories.

The QA DAST journey image (qa/spa-dast): the official Playwright base plus the npm package
of the same version, grouped in its renovate.json. Unlisted here, the bot never visits it
and the bundled Chromium ages: it sat on Playwright 1.59.1 (Chromium 147) eight months
after release, the second-largest Chrome finding group in DefectDojo.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib


class SpaDastPlaywrightIsARenovateRepository(unittest.TestCase):
    def test_the_renovate_job_lists_mdapi_spa_dast_playwright(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        repos = ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(",")
        self.assertIn("mdapi/spa-dast-playwright", repos)


if __name__ == "__main__":
    unittest.main()
