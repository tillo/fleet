#!/usr/bin/env python3
"""fleet's secret-scan override keeps the gitleaks ENTRYPOINT cleared (infra-ufnp6.6).

ci-templates moves `.secret-scan` to the cloud `spot` runner, whose docker executor keeps
an image's own ENTRYPOINT; the home Kubernetes executor overrode it. The gitleaks image's
entrypoint is `gitleaks`, so the job script reached it as arguments and the job failed with
`unknown command "sh" for "gitleaks"` (ci-templates pipeline 75581). This job overrides
`image:` to pin its own scanner, and an override replaces the template's whole value, so
it has to clear the entrypoint itself.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib


class SecretScanClearsTheGitleaksEntrypoint(unittest.TestCase):

    def test_the_pinned_scanner_image_has_an_empty_entrypoint(self):
        doc = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        image = doc["secret-scan"]["image"]
        self.assertIsInstance(image, dict, "a plain-string image keeps gitleaks as ENTRYPOINT")
        self.assertEqual([""], image.get("entrypoint"))
        self.assertIn("/zricethezav/gitleaks:", image["name"])


if __name__ == "__main__":
    unittest.main()
