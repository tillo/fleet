#!/usr/bin/env python3
"""mdapi/keycloak-webhook-providers is one of the bot's repositories.

The image the envuassu Keycloak init container installs its provider jars from
(infra-8f4.58). Its Dockerfile pins the vymalo/keycloak-webhook release and the
alpine/curl and busybox bases. Unlisted here, the bot never visits it and those pins
never move.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib


class KeycloakWebhookProvidersIsARenovateRepository(unittest.TestCase):
    def test_the_renovate_job_lists_mdapi_keycloak_webhook_providers(self):
        ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        repos = ci["renovate"]["variables"]["RENOVATE_REPOSITORIES"].split(",")
        self.assertIn("mdapi/keycloak-webhook-providers", repos)


if __name__ == "__main__":
    unittest.main()
