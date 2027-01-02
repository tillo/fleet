"""Vaultwarden's login and mail settings are decisions, not defaults (infra-6i2).

User decisions: no password signups (2026-12-26); SSO through Keycloak for every
Person, with password login kept as the fallback when Keycloak is down, and mail
through our own server (2026-12-29). Each assertion below names what silently breaks
when the setting drifts.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import load_docs, repo_root

DEPLOY = "vaultwarden/vaultwarden-deploy.yml"
ES = "vaultwarden/vaultwarden-es.yml"
KCC = "keycloak/keycloak-config-cli-cm.yml"
ROLES = "tests/data/ns-store-roles.yml"


def container_env():
    (deploy,) = [d for d in load_docs(DEPLOY) if d.get("kind") == "Deployment"]
    (c,) = deploy["spec"]["template"]["spec"]["containers"]
    env = {e["name"]: e.get("value") for e in c.get("env") or []}
    refs = [s["secretRef"]["name"] for s in c.get("envFrom") or [] if "secretRef" in s]
    return env, refs


def kcc_client(client_id):
    (cm,) = [d for d in load_docs(KCC) if d.get("kind") == "ConfigMap"]
    realm = yaml.safe_load(cm["data"]["tilloch.yaml"])
    return [c for c in realm["clients"] if c["clientId"] == client_id]


class VaultwardenContract(unittest.TestCase):
    def setUp(self):
        self.env, self.env_from = container_env()

    def test_admin_panel_cannot_override_git(self):
        # 2026-12-29: one Save in /admin wrote /data/config.json, which outranks env,
        # and pinned sso_enabled=false over this manifest. The config file must point
        # at a path that cannot be written (read-only root fs, not the data volume and
        # not the /tmp emptyDir), so Save fails visibly instead of drifting silently.
        path = self.env.get("CONFIG_FILE") or "/data/config.json"
        self.assertFalse(path.startswith(("/data/", "/tmp/")), path)

    def test_password_signups_stay_off(self):
        # true = anyone on the internet can create an account on a public login endpoint
        self.assertEqual(self.env["SIGNUPS_ALLOWED"], "false")

    def test_sso_is_on_but_not_the_only_door(self):
        self.assertEqual(self.env["SSO_ENABLED"], "true")
        # true = no new device can log in while Keycloak is down
        self.assertEqual(self.env["SSO_ONLY"], "false")
        self.assertEqual(self.env["SSO_AUTHORITY"], "https://idp.mdapi.ch/realms/tilloch")
        self.assertEqual(self.env["SSO_CLIENT_ID"], "vaultwarden")
        self.assertNotIn("SSO_CLIENT_SECRET", self.env, "the secret comes from the ES")

    def test_unverified_emails_cannot_claim_accounts(self):
        # with SSO_SIGNUPS_MATCH_EMAIL on, unknown verification = account takeover
        self.assertEqual(self.env["SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION"], "false")

    def test_refresh_token_scope_is_requested(self):
        self.assertIn("offline_access", self.env["SSO_SCOPES"].split())

    def test_mail_logs_in_on_submission(self):
        self.assertEqual(self.env["SMTP_PORT"], "587")
        self.assertEqual(self.env["SMTP_SECURITY"], "starttls")
        self.assertEqual(self.env["SMTP_USERNAME"], "vaultwarden@smtp.mdapi.ch")
        # mdapi.ch has aspf=s + sp=reject: a subdomain From fails DMARC
        self.assertTrue(self.env["SMTP_FROM"].endswith("@mdapi.ch"))

    def test_integration_secrets_reach_the_pod(self):
        self.assertIn("vaultwarden-integrations", self.env_from)
        (es,) = [d for d in load_docs(ES) if d["metadata"]["name"] == "vaultwarden-integrations"]
        keys = {d["secretKey"]: d["remoteRef"]["key"] for d in es["spec"]["data"]}
        self.assertEqual(keys["SMTP_PASSWORD"], "/mdapi/mail/smtp-senders/vaultwarden")
        self.assertEqual(keys["SSO_CLIENT_SECRET"], "/mdapi/vaultwarden/oidc-client-secret")

    def test_namespace_role_may_read_the_shared_sender_item(self):
        roles = yaml.safe_load(open(repo_root() / ROLES, encoding="utf-8"))
        self.assertIn("/mdapi/mail/smtp-senders/vaultwarden",
                      roles["k8s-ns-vaultwarden"]["shared"])

    def test_push_relay_matches_the_registered_region(self):
        # The installation was registered in the EU region (user, 2026-12-29). An id/key
        # from bitwarden.eu against the default US relay fails auth: phones never get push.
        self.assertEqual(self.env["PUSH_ENABLED"], "true")
        self.assertEqual(self.env["PUSH_RELAY_URI"], "https://api.bitwarden.eu")
        self.assertEqual(self.env["PUSH_IDENTITY_URI"], "https://identity.bitwarden.eu")
        (es,) = [d for d in load_docs(ES) if d["metadata"]["name"] == "vaultwarden-push"]
        keys = {d["secretKey"]: d["remoteRef"]["key"] for d in es["spec"]["data"]}
        self.assertEqual(keys, {
            "PUSH_INSTALLATION_ID": "/mdapi/vaultwarden/push/installation-id",
            "PUSH_INSTALLATION_KEY": "/mdapi/vaultwarden/push/installation-key"})
        self.assertIn("vaultwarden-push", self.env_from)

    def test_keycloak_client_keeps_gate_and_token_lifespan(self):
        (client,) = kcc_client("vaultwarden")
        self.assertEqual(client["authenticationFlowBindingOverrides"], {"browser": "browser gated"})
        # Bitwarden clients treat a token as expired 5 min early: 5 min = refresh loop
        self.assertGreaterEqual(int(client["attributes"]["access.token.lifespan"]), 600)


if __name__ == "__main__":
    unittest.main()
