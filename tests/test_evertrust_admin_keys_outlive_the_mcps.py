"""The Horizon and Stream admin keys the Windmill jobs read live in their own Secret.

infra-az8.20 (pentest F31): horizon-mcp and stream-mcp shared one static bearer and
had zero authenticated callers in 30 days, so they are retired. Their Secrets also
carried the admin keys for four Windmill jobs (horizon_license_usage,
horizon_cert_metrics, horizon_lic001_heal, stream_license_usage). Those keys move to
evertrust-admin-keys, which holds the admin keys and nothing else (no MCP bearer),
and stays readable by the two Windmill service accounts that run those jobs.
"""

from __future__ import annotations

import unittest

import fleetlib

NAMESPACE = "evertrust-mcp"
SECRET = "evertrust-admin-keys"
EXPECTED = {
    "HORIZON_API_KEY": "/mdapi/horizon/admin/password",
    "STREAM_API_KEY": "/mdapi/stream/admin/password",
}


def bundle_docs() -> list[dict]:
    return [d for rel in fleetlib.files_under(NAMESPACE) for d in fleetlib.load_docs(rel)]


def rbac_docs() -> list[dict]:
    return fleetlib.load_docs("windmill/rbac/rbac.yml")


class AdminKeysSecret(unittest.TestCase):
    def external_secret(self) -> dict:
        found = [d for d in bundle_docs()
                 if d.get("kind") == "ExternalSecret" and d["metadata"]["name"] == SECRET]
        self.assertEqual(len(found), 1, f"one ExternalSecret {SECRET} in {NAMESPACE}/")
        return found[0]

    def test_carries_exactly_the_two_admin_keys(self):
        spec = self.external_secret()["spec"]
        self.assertEqual(spec["target"]["name"], SECRET)
        got = {e["secretKey"]: e["remoteRef"]["key"] for e in spec["data"]}
        self.assertEqual(got, EXPECTED)

    def test_windmill_jobs_may_read_it(self):
        role = next(d for d in rbac_docs()
                    if d.get("kind") == "Role"
                    and d["metadata"] == {"name": "windmill-worker-secrets", "namespace": NAMESPACE})
        names = {n for r in role["rules"] for n in r.get("resourceNames", [])}
        self.assertIn(SECRET, names)


if __name__ == "__main__":
    unittest.main()
