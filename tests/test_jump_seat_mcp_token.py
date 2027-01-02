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
MINT_FILE = "jump/jump-seat-direct.yml"
MINT_ROLE = "jump-seat-direct-mint"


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

    def test_its_only_rbac_is_minting_the_seat_direct_token(self):
        # infra-az8.65: the pod's API-audience projected token lets kube-seat-token mint a
        # 1 h jump-seat-direct token. That one binding is the whole grant; anything more
        # would turn a copied pod token into standing cluster access of its own.
        found = []
        # Skip nested worktrees by their path INSIDE the repo: the repo itself may sit in
        # one (.claude/worktrees/...), and an absolute-path test then skipped every file.
        for f in ROOT.rglob("*.yml"):
            if f.relative_to(ROOT).parts[0] == ".claude" or f.name == "fleet.yaml":
                continue
            try:
                items = docs(f)
            except yaml.YAMLError:
                continue
            for d in items:
                subjects = (d.get("subjects") or []) + ([d["roleRef"]] if d.get("roleRef") else [])
                for s in subjects:
                    if isinstance(s, dict) and s.get("name") == SA_NAME and s.get("kind") == "ServiceAccount":
                        found.append((f.relative_to(ROOT).as_posix(), d["kind"], d["metadata"]["name"]))
        self.assertEqual(found, [(MINT_FILE, "RoleBinding", MINT_ROLE)])


class TheMintGrant(unittest.TestCase):
    """jump-seat-mcp may create a token for jump-seat-direct, and nothing else."""

    def test_the_role_allows_one_verb_on_one_named_account(self):
        role = one(ROOT / MINT_FILE, "Role", MINT_ROLE)
        self.assertEqual(role["metadata"]["namespace"], "jump")
        self.assertEqual(role["rules"], [{"apiGroups": [""], "resources": ["serviceaccounts/token"],
                                          "verbs": ["create"], "resourceNames": ["jump-seat-direct"]}])

    def test_the_binding_gives_that_role_to_the_pod_account_only(self):
        rb = one(ROOT / MINT_FILE, "RoleBinding", MINT_ROLE)
        self.assertEqual(rb["metadata"]["namespace"], "jump")
        self.assertEqual(rb["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                                         "name": MINT_ROLE})
        self.assertEqual(rb["subjects"], [{"kind": "ServiceAccount", "name": SA_NAME,
                                           "namespace": "jump"}])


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


class TheApiToken(unittest.TestCase):
    """infra-az8.65: the pod's API-audience token, the only input kube-seat-token needs."""

    def volume(self):
        return next(v for v in pod()["volumes"] if v["name"] == "kube-token")

    def test_projected_for_the_apiserver_and_one_hour(self):
        (src,) = self.volume()["projected"]["sources"]
        # No audience = the apiserver's own (--api-audiences). Naming one would make
        # the token useless for TokenRequest; naming mcp.mdapi.ch would hand the
        # gateway's token to the API, which is what keeping two volumes prevents.
        self.assertEqual(src, {"serviceAccountToken": {"expirationSeconds": 3600, "path": "token"}})

    def test_mounted_read_only_where_the_plugin_reads_it(self):
        (mount,) = [m for m in container()["volumeMounts"] if m["name"] == "kube-token"]
        self.assertEqual(mount, {"name": "kube-token", "mountPath": "/home/tillo/.config/jump/kube-token",
                                 "readOnly": True})

    def test_never_a_long_lived_secret(self):
        self.assertNotIn("secret", self.volume())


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
