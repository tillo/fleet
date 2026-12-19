"""agentgateway waits for Keycloak's JWKS before it starts, for a bounded time (infra-sglaj).

agentgateway v1.8.1 fetches every remote JWKS while it loads its config at startup. One
failed fetch makes the process exit 1, and that takes down every route, including the
API-key ones. During the 11-27 Harvester upgrade both pods restarted ~40 times while
Keycloak moved. After each failure, CrashLoopBackOff waited up to 5 min before it tried
again, even when Keycloak was already back.

The init container `wait-for-jwks` polls the realm's certs URL. It hands over to the
gateway as soon as the URL answers. After WAIT_S it hands over anyway, so behaviour is
never worse than before: a wrong URL here costs one bounded delay, never a pod that
cannot start.

Remove it once agentgateway fixes upstream issue #3616 (PR #4394: a failed JWKS fetch
no longer fails the whole config).
"""

import os
import stat
import subprocess
import tempfile
import time
import unittest

import fleetlib

BUNDLE = "agentgateway-standalone/fleet.yaml"
JWKS = "https://idp.mdapi.ch/realms/tilloch/protocol/openid-connect/certs"


def init_container():
    values = fleetlib.load_docs(BUNDLE)[0]["helm"]["values"]
    found = [c for c in values.get("extraInitContainers") or [] if c["name"] == "wait-for-jwks"]
    return found[0] if found else None


def env(container):
    return {e["name"]: e["value"] for e in container.get("env") or []}


def run_script(container, wget_rc, wait_s):
    """Run the init container's script with a stub wget exiting `wget_rc`."""
    with tempfile.TemporaryDirectory() as d:
        stub = os.path.join(d, "wget")
        with open(stub, "w") as f:
            f.write(f"#!/bin/sh\nexit {wget_rc}\n")
        os.chmod(stub, stat.S_IRWXU)
        e = {**os.environ, **env(container), "WAIT_S": str(wait_s), "STEP_S": "1",
             "PATH": f"{d}:{os.environ['PATH']}"}
        start = time.monotonic()
        p = subprocess.run(container["command"], env=e, capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout + p.stderr, time.monotonic() - start


class WaitForJwks(unittest.TestCase):
    def setUp(self):
        self.c = init_container()
        self.assertIsNotNone(self.c, f"{BUNDLE}: no extraInitContainers entry wait-for-jwks")

    def test_polls_the_realm_certs_url(self):
        self.assertEqual(env(self.c)["JWKS_URL"], JWKS)

    def test_reachable_jwks_starts_at_once(self):
        rc, out, took = run_script(self.c, 0, wait_s=60)
        self.assertEqual(rc, 0, out)
        self.assertLess(took, 3)

    def test_unreachable_jwks_still_starts_after_the_bound(self):
        rc, out, took = run_script(self.c, 1, wait_s=2)
        self.assertEqual(rc, 0, out)
        self.assertGreaterEqual(took, 2)
        self.assertIn("starting anyway", out)

    def test_bound_is_minutes_not_forever(self):
        self.assertLessEqual(int(env(self.c)["WAIT_S"]), 900)

    def test_image_pinned_by_digest_and_hardened(self):
        self.assertIn("@sha256:", self.c["image"])
        sc = self.c["securityContext"]
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertEqual(sc["capabilities"]["drop"], ["ALL"])


if __name__ == "__main__":
    unittest.main()
