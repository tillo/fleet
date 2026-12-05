"""The jump pod carries a short-lived MCP token, and it is the account the gateway expects.

infra-qo96q.2: the seat's MCP key was a never-expiring secret on its PVC. The pod now
carries a projected ServiceAccount token instead (audience mcp.mdapi.ch, one hour,
rotated by the kubelet, on tmpfs, never written to the home PVC). The gateway checks it
against the cluster's signing keys in the /sa/<server>/ routes owned by
agentgateway-sa-routes.yml, whose authorization rule names one subject: this test keeps
that subject and the ServiceAccount in jump/bastion.yml from drifting apart.

The token file is mode 0444 on purpose: sshd runs the container as root but every
session runs as tillo, and a 0600 root-owned token would be unreadable to the seat.
"""

from __future__ import annotations

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASTION = ROOT / "jump" / "bastion.yml"
SA_ROUTES = ROOT / "agentgateway-standalone-wiring" / "agentgateway-sa-routes.yml"
SA_NAME = "jump-seat-mcp"
AUDIENCE = "mcp.mdapi.ch"


def docs(path: pathlib.Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def one(path, kind, name):
    (d,) = [d for d in docs(path) if d["kind"] == kind and d["metadata"]["name"] == name]
    return d


def deployment() -> dict:
    return one(BASTION, "Deployment", "jump-bastion")


def pod() -> dict:
    return deployment()["spec"]["template"]["spec"]


def container() -> dict:
    return next(c for c in pod()["containers"] if c["name"] == "bastion")


def token_volume() -> dict:
    return next(v for v in pod()["volumes"] if v["name"] == "mcp-token")


class TheAccount(unittest.TestCase):
    def test_the_pod_runs_as_it(self):
        self.assertEqual(pod().get("serviceAccountName"), SA_NAME)

    def test_the_account_is_declared_in_the_bundle(self):
        one(BASTION, "ServiceAccount", SA_NAME)

    def test_the_pod_still_mounts_no_legacy_token(self):
        self.assertIs(pod().get("automountServiceAccountToken"), False)

    def test_the_account_fleet_holds_grants_nothing(self):
        # A token good for one audience and no RBAC: nothing to escalate from it.
        for f in ROOT.rglob("*.yml"):
            if "/.claude/" in str(f) or f.name == "fleet.yaml":
                continue
            try:
                items = docs(f)
            except yaml.YAMLError:
                continue
            for d in items:
                subjects = (d.get("subjects") or []) + ([d["roleRef"]] if d.get("roleRef") else [])
                for s in subjects:
                    if isinstance(s, dict) and s.get("name") == SA_NAME and s.get("kind") == "ServiceAccount":
                        self.fail(f"{f} grants the MCP-only account RBAC")


class TheToken(unittest.TestCase):
    def test_projected_with_the_gateways_audience_and_one_hour(self):
        src = token_volume()["projected"]["sources"]
        (tok,) = [s["serviceAccountToken"] for s in src if "serviceAccountToken" in s]
        self.assertEqual(tok["audience"], AUDIENCE)
        self.assertEqual(tok["expirationSeconds"], 3600)
        self.assertEqual(tok["path"], "token")

    def test_readable_by_the_seat_session_and_mounted_read_only(self):
        # projected token sources ignore defaultMode (the file is 0600 root:root), so
        # readability comes from the pod's fsGroup, proved on a throwaway pod 2026-12-05.
        self.assertEqual(pod()["securityContext"].get("fsGroup"), 1000)
        self.assertEqual(pod()["securityContext"].get("fsGroupChangePolicy"), "OnRootMismatch")
        self.assertNotIn("defaultMode", token_volume()["projected"])
        mounts = [m for m in container()["volumeMounts"] if m["name"] == "mcp-token"]
        self.assertEqual(len(mounts), 1)
        self.assertTrue(mounts[0].get("readOnly"))

    def test_mounted_under_the_seats_config(self):
        mount = next(m for m in container()["volumeMounts"] if m["name"] == "mcp-token")
        self.assertEqual(mount["mountPath"], "/home/tillo/.config/jump/mcp-token")

    def test_never_a_long_lived_secret(self):
        # a Secret would be the thing this change removes
        self.assertNotIn("secret", token_volume())
        self.assertNotIn("secretName", token_volume())


class TheOtherSide(unittest.TestCase):
    def test_the_gateway_expects_exactly_this_account(self):
        cm = one(SA_ROUTES, "ConfigMap", "agentgateway-sa-routes")
        cj = one(SA_ROUTES, "CronJob", "agentgateway-sa-routes")
        env = {e["name"]: e.get("value") for e in
               cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["SUBJECT"], f"system:serviceaccount:jump:{SA_NAME}")
        self.assertEqual(env["SEAT"], "seat-jump")
        self.assertIn("mcp.mdapi.ch", cm["data"]["sync.py"])

    def test_the_gateway_network_policy_still_admits_the_jump_namespace(self):
        np = one(ROOT / "agentgateway-standalone-wiring" / "agentgateway-netpol.yml",
                 "NetworkPolicy", "agentgateway-known-callers")
        mcp = [r for r in np["spec"]["ingress"] if any(p.get("port") == 8080 for p in r.get("ports") or [])]
        names = [f["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                 for r in mcp for f in r["from"]]
        self.assertIn("jump", names)


if __name__ == "__main__":
    unittest.main()
