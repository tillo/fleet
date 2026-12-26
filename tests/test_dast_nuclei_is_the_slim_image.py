#!/usr/bin/env python3
"""The DAST nuclei containers run mdapi/nuclei, the upstream binary without Chromium.

Upstream projectdiscovery/nuclei installs Chromium for headless templates. These scans
never load one (ssl/, network/, javascript/, http/ only), yet the browser package was
the bulk of the image's open findings in DefectDojo (~2.3k). mdapi/nuclei is the same
binary on plain Alpine. Pulling it from zot needs the `zot-pull` Secret in ns dast, and
Renovate must both read the image repo and move the fleet pin.
"""

from __future__ import annotations

import json
import re
import unittest

import yaml

import fleetlib

ROOT = fleetlib.repo_root()
CRONJOBS = ("dast/cronjob.yml", "dast/service-cronjob.yml")
IMAGE = "zot.mdapi.ch/mdapi/nuclei"
PIN = re.compile(r"^zot\.mdapi\.ch/mdapi/nuclei:\d+\.\d+\.\d+-mdapi\.\d+@sha256:[0-9a-f]{64}$")


def _pod_specs():
    for rel in CRONJOBS:
        for doc in yaml.safe_load_all((ROOT / rel).read_text(encoding="utf-8")):
            if doc and doc.get("kind") == "CronJob":
                yield f"{rel}:{doc['metadata']['name']}", doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]


class DastNucleiIsTheSlimImage(unittest.TestCase):
    def test_every_nuclei_container_pins_the_slim_image(self):
        seen = 0
        for where, spec in _pod_specs():
            for c in spec.get("containers", []) + spec.get("initContainers", []):
                if "nuclei" in c["image"]:
                    seen += 1
                    with self.subTest(where=where, container=c["name"]):
                        self.assertRegex(c["image"], PIN)
        self.assertEqual(seen, 3, "edge-dast nuclei + nuclei-net, service-dast nuclei")

    def test_pods_that_pull_from_zot_carry_the_pull_secret(self):
        for where, spec in _pod_specs():
            images = [c["image"] for c in spec.get("containers", []) + spec.get("initContainers", [])]
            if any(i.startswith("zot.mdapi.ch/") for i in images):
                with self.subTest(where=where):
                    self.assertIn({"name": "zot-pull"}, spec.get("imagePullSecrets", []))

    def test_the_dast_namespace_gets_the_pull_secret(self):
        docs = yaml.safe_load_all((ROOT / "zot-pull-secrets/zot-pull-es.yml").read_text(encoding="utf-8"))
        self.assertIn("dast", {d["metadata"]["namespace"] for d in docs if d})

    def test_renovate_reads_the_image_repo(self):
        ci = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        repos = ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(",")
        self.assertIn("mdapi/nuclei", repos)

    def test_renovate_moves_the_fleet_pin_as_an_in_house_image(self):
        rules = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))["packageRules"]
        versioned = [r for r in rules if IMAGE in r.get("matchPackageNames", []) and "versioning" in r]
        self.assertTrue(versioned, "no rule gives the -mdapi.N tag its versioning")
        self.assertIn("-mdapi", versioned[0]["versioning"])
        rebuilds = [r for r in rules if IMAGE in r.get("matchPackageNames", []) and r.get("automerge")]
        self.assertTrue(rebuilds, "the -mdapi.N rebuilds must automerge like the other in-house images")


if __name__ == "__main__":
    unittest.main()
