#!/usr/bin/env python3
"""open-terminal runs mdapi/open-terminal, the upstream image with chromium current.

Upstream apt-installs chromium at release time and never upgrades it, so the pin on
ghcr.io/open-webui/open-terminal carried 26 chromium CVEs by 2026-12-30 while Debian
already shipped the fix (infra-hyt09). The overlay rebuilds every 4h. Three things
keep that working: the Deployment pulls the overlay, the Renovate job reads the
overlay repo (it moves the upstream FROM pin there), and this repo's renovate.json
no longer carries rules for the upstream name, which nothing here pins any more.
"""

from __future__ import annotations

import json
import unittest

import yaml

import fleetlib

OVERLAY = "zot.mdapi.ch/mdapi/open-terminal"
UPSTREAM = "ghcr.io/open-webui/open-terminal"


class OpenTerminalRunsTheChromiumOverlay(unittest.TestCase):
    def test_the_deployment_pulls_the_overlay_by_digest(self):
        docs = yaml.safe_load_all((fleetlib.repo_root() / "openwebui/open-terminal-deploy.yml").read_text(encoding="utf-8"))
        (deploy,) = [d for d in docs if d and d["kind"] == "Deployment"]
        (container,) = deploy["spec"]["template"]["spec"]["containers"]
        ref, _, digest = container["image"].partition("@")
        self.assertEqual(ref.rsplit(":", 1)[0], OVERLAY)
        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")

    def test_the_renovate_job_reads_the_overlay_repo(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        self.assertIn("mdapi/open-terminal", ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(","))

    def test_no_rule_here_names_the_upstream_image(self):
        rules = json.loads((fleetlib.repo_root() / "renovate.json").read_text(encoding="utf-8"))["packageRules"]
        self.assertEqual([r.get("description", "")[:60] for r in rules if UPSTREAM in r.get("matchPackageNames", [])], [])


if __name__ == "__main__":
    unittest.main()
