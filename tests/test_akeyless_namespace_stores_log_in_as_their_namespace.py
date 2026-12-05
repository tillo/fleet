"""Per-namespace Akeyless SecretStores log in as their own namespace (infra-p6q07.11 option C).

The shared ClusterSecretStore cm-akeyless reads through one never-expiring API key that
opens every /mdapi item. A namespace moved off it gets a SecretStore of its own that logs
in through the Akeyless Kubernetes auth method /mdapi-prod-k8s: ESO requests a short-lived
token for a ServiceAccount in that namespace, the gateway checks it with TokenReview, and
the Akeyless role bound to namespace=<ns> grants /mdapi/<ns>/* only.

What would silently undo that:
  * a namespaced store that carries an API key (secretRef) instead of kubernetesAuth;
  * a store pointing at another k8s-auth config or another auth method;
  * the login SA living in another namespace, or mounting its own token into pods;
  * the gateway's TokenReview SA gaining more than system:auth-delegator.
"""

from __future__ import annotations

import unittest

from tests.fleetlib import load_docs, tracked_yaml

AUTH_METHOD_ACCESS_ID = "p-kha6pqtrjaigkm"
K8S_CONF = "mdapi-prod"


def _docs():
    for rel in tracked_yaml():
        for doc in load_docs(rel):
            if isinstance(doc, dict):
                yield rel, doc


def akeyless_namespace_stores():
    return [
        (rel, d) for rel, d in _docs()
        if d.get("kind") == "SecretStore"
        and "akeyless" in ((d.get("spec") or {}).get("provider") or {})
    ]


def service_accounts_in(rel_dir: str):
    return {
        d["metadata"]["name"]: d for rel, d in _docs()
        if d.get("kind") == "ServiceAccount" and rel.startswith(rel_dir + "/")
    }


class NamespaceStoresUseKubernetesAuth(unittest.TestCase):
    def test_there_is_at_least_the_pilot_store(self):
        self.assertTrue(any(rel.startswith("ups/") for rel, _ in akeyless_namespace_stores()))

    def test_every_store_logs_in_with_k8s_auth_not_a_key(self):
        for rel, d in akeyless_namespace_stores():
            auth = d["spec"]["provider"]["akeyless"]["authSecretRef"]
            with self.subTest(rel=rel):
                self.assertNotIn("secretRef", auth)
                k8s = auth["kubernetesAuth"]
                self.assertEqual(k8s["accessID"], AUTH_METHOD_ACCESS_ID)
                self.assertEqual(k8s["k8sConfName"], K8S_CONF)
                self.assertNotIn("namespace", k8s["serviceAccountRef"])

    def test_login_sa_is_local_and_never_mounted(self):
        for rel, d in akeyless_namespace_stores():
            sa_name = d["spec"]["provider"]["akeyless"]["authSecretRef"]["kubernetesAuth"]["serviceAccountRef"]["name"]
            sas = service_accounts_in(rel.split("/")[0])
            with self.subTest(rel=rel):
                self.assertIn(sa_name, sas)
                self.assertIs(sas[sa_name].get("automountServiceAccountToken"), False)


class TokenReviewerIsOnlyADelegator(unittest.TestCase):
    def test_reviewer_binds_auth_delegator_only(self):
        bindings = [
            d for _, d in _docs()
            if d.get("kind") in ("ClusterRoleBinding", "RoleBinding")
            and any(s.get("name") == "akeyless-token-reviewer" for s in d.get("subjects") or [])
        ]
        self.assertEqual([b["roleRef"]["name"] for b in bindings], ["system:auth-delegator"])


if __name__ == "__main__":
    unittest.main()


MIGRATED_NAMESPACES = ("appdaemon", "home-assistant", "mdapiorg", "mqtt", "plex-auth", "showcase", "tillo", "timemachine", "transit", "ups")


class MigratedNamespacesReadOnlyThroughTheirStore(unittest.TestCase):
    """A namespace that has moved must not keep reading through cm-akeyless."""

    def test_external_secrets_use_the_local_store(self):
        for ns in MIGRATED_NAMESPACES:
            for rel, d in _docs():
                if d.get("kind") != "ExternalSecret" or not rel.startswith(ns + "/"):
                    continue
                ref = d["spec"]["secretStoreRef"]
                with self.subTest(rel=rel, name=d["metadata"]["name"]):
                    self.assertEqual(ref.get("kind"), "SecretStore")
                    self.assertEqual(ref.get("name"), "akeyless")

    def test_every_migrated_namespace_has_a_store(self):
        stores = {rel.split("/")[0] for rel, _ in akeyless_namespace_stores()}
        for ns in MIGRATED_NAMESPACES:
            with self.subTest(ns=ns):
                self.assertIn(ns, stores)


MANIFEST = "external-secrets/ns-store-roles.yml"


def _manifest():
    import yaml
    try:
        return yaml.safe_load(tracked_read(MANIFEST)) or {}
    except FileNotFoundError:
        return {}


def tracked_read(rel):
    from pathlib import Path
    return (Path(__file__).resolve().parent.parent / rel).read_text()


def _uncovered(ns, keys, shared):
    declared = shared.get(ns) or []
    missing = []
    for key in keys:
        if key.startswith("/mdapi/%s/" % ns):
            continue
        if key in declared:
            continue
        if any(p.endswith("/*") and key.startswith(p[:-1]) for p in declared):
            continue
        missing.append(key)
    return sorted(set(missing))


class CrossFolderRefsAreDeclared(unittest.TestCase):
    """A migrated namespace may only reach outside its folder through the explicit
    `shared` list in the roles manifest, so every widening shows up in review."""

    def test_guard_refuses_an_undeclared_item(self):
        self.assertEqual(_uncovered("znc", ["/mdapi/zot/zot-auth/password"], {}),
                         ["/mdapi/zot/zot-auth/password"])

    def test_guard_accepts_a_declared_item(self):
        self.assertEqual(_uncovered("znc", ["/mdapi/zot/zot-auth/password"],
                                    {"znc": ["/mdapi/zot/zot-auth/password"]}), [])

    def test_every_migrated_namespace_is_covered(self):
        manifest = _manifest()
        for ns in MIGRATED_NAMESPACES:
            keys = []
            for rel, d in _docs():
                if d.get("kind") == "ExternalSecret" and rel.startswith(ns + "/"):
                    keys += local_es_keys(d)
            with self.subTest(ns=ns):
                self.assertEqual(_uncovered(ns, keys,
                                            {r["namespace"]: r.get("shared") or []
                                             for r in manifest.values()}), [])


def local_es_keys(doc):
    spec = doc.get("spec") or {}
    keys = [x["remoteRef"]["key"] for x in spec.get("data") or []
            if (x.get("remoteRef") or {}).get("key")]
    for item in spec.get("dataFrom") or []:
        for k in ((item.get("extract") or {}).get("key"),
                  (item.get("find") or {}).get("path")):
            if k:
                keys.append(k)
    return keys
