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

import functools
import unittest

from tests.fleetlib import load_docs, tracked_yaml

AUTH_METHOD_ACCESS_ID = "p-kha6pqtrjaigkm"
K8S_CONF = "mdapi-prod"


@functools.lru_cache(maxsize=1)
def _docs() -> tuple[tuple[str, dict], ...]:
    """Every mapping document in the repo, read once per process.

    The tests below walk this list many times, and two of them used to walk it once
    per migrated namespace (89 of them): with load_docs' deep copy per file that was
    85 s of the suite (2026-12-11). Callers must treat the documents as read-only.
    """
    return tuple((rel, doc) for rel in tracked_yaml() for doc in load_docs(rel))


@functools.lru_cache(maxsize=1)
def akeyless_namespace_stores() -> tuple[tuple[str, dict], ...]:
    return tuple(
        (rel, d) for rel, d in _docs()
        if d.get("kind") == "SecretStore"
        and "akeyless" in ((d.get("spec") or {}).get("provider") or {})
    )


@functools.lru_cache(maxsize=None)
def service_accounts_in(rel_dir: str) -> dict:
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


MIGRATED_NAMESPACES = ("agentgateway", "akeyless-pg-bridge", "appdaemon", "atlas", "backlog", "backstage", "bootstrap", "bussola", "cattle-logging-system", "cert-manager", "certspotter", "coiffuredreams", "cribl", "dast", "default", "defectdojo", "dellambrogio", "dependency-track", "eg-edge", "envuassu", "esphome", "evertrust-mcp", "external-dns", "findmy", "frigate", "gitlab-ci-jobs", "gitlab-runner-builder", "home-assistant", "honeypot", "horizon", "horizon-discovery", "horizon-issuer", "iast", "ivodellambrogio", "joplin", "joplin-mcp-user", "jump", "k8s-mcp", "kagent", "keycloak", "kube-bench", "kustodyan-mcp", "kyverno", "litellm", "longhorn-system", "mac-rules", "macos-vm", "mail", "mail-mcp", "mdapiorg", "memsearch", "meshcentral", "mirror", "monitoring", "mqtt", "nameserver", "nextcloud", "nextcloud-mcp", "nixos-lab", "node-diag", "ntfy", "ntppool", "ntppool-agent", "oauth2-proxy", "openbao", "openldap", "opennic", "openobserve", "openwebui", "openwrt-repo", "paperless", "paperless-kustodyan", "paperless-mcp", "plex-auth", "portal", "rum-assets", "shortlinks", "showcase", "sigstore", "sigstore-log", "spider3", "split-horizon", "squid", "stream", "technitium", "tillo", "timemachine", "transit", "tv", "ups", "vaultwarden", "webtunnel-bridge", "windmill-pg", "znc")


class MigratedNamespacesReadOnlyThroughTheirStore(unittest.TestCase):
    """A namespace that has moved must not keep reading through cm-akeyless."""

    def test_external_secrets_use_the_local_store(self):
        # A bundle directory can carry manifests for another namespace
        # (windmill/cnpg/*.yml renders into windmill-pg): judge those by the
        # namespace the document declares, not by the directory it sits in.
        for rel, d in _docs():
            if d.get("kind") != "ExternalSecret":
                continue
            ns = rel.split("/")[0]
            if ns not in MIGRATED_NAMESPACES:
                continue
            meta = d["metadata"]
            target_ns = meta.get("namespace") or ns
            ref = d["spec"]["secretStoreRef"]
            with self.subTest(rel=rel, name=meta["name"], namespace=target_ns):
                self.assertIn(target_ns, MIGRATED_NAMESPACES)
                self.assertEqual(ref.get("kind"), "SecretStore")
                self.assertEqual(ref.get("name"), "akeyless")

    def test_every_migrated_namespace_has_a_store(self):
        stores = {rel.split("/")[0] for rel, _ in akeyless_namespace_stores()}
        for ns in MIGRATED_NAMESPACES:
            with self.subTest(ns=ns):
                self.assertIn(ns, stores)


MANIFEST = "tests/data/ns-store-roles.yml"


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
        shared = {r["namespace"]: r.get("shared") or [] for r in manifest.values()}
        keys = {ns: [] for ns in MIGRATED_NAMESPACES}
        for rel, d in _docs():
            if d.get("kind") == "ExternalSecret" and rel.split("/")[0] in keys:
                keys[rel.split("/")[0]] += local_es_keys(d)
        for ns in MIGRATED_NAMESPACES:
            with self.subTest(ns=ns):
                self.assertEqual(_uncovered(ns, keys[ns], shared), [])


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


class PushSecretsWriteThroughTheirOwnStore(unittest.TestCase):
    """A PushSecret writes to Akeyless. Through cm-akeyless it uses a key that can
    read all of /mdapi; through the namespace store it can only write the paths
    that namespace's role declares under `write:` in the manifest."""

    @functools.lru_cache(maxsize=1)
    def _pushes(self):
        return tuple((rel, d) for rel, d in _docs() if d.get("kind") == "PushSecret")

    def test_there_is_a_push_to_check(self):
        self.assertTrue(self._pushes())

    def test_pushes_use_the_namespace_store(self):
        for rel, d in self._pushes():
            with self.subTest(rel=rel, name=d["metadata"]["name"]):
                self.assertEqual(d["spec"]["secretStoreRefs"],
                                 [{"kind": "SecretStore", "name": "akeyless"}])

    def test_every_pushed_key_is_a_declared_write(self):
        roles = _manifest()
        for rel, d in self._pushes():
            ns = d["metadata"].get("namespace") or rel.split("/")[0]
            write = (roles.get("k8s-ns-%s" % ns) or {}).get("write") or []
            for item in d["spec"].get("data") or []:
                key = item["match"]["remoteRef"]["remoteKey"]
                with self.subTest(rel=rel, key=key):
                    self.assertTrue(any(key == p or (p.endswith("/*") and key.startswith(p[:-1]))
                                        for p in write),
                                    "%s pushes %s, which k8s-ns-%s may not write" % (rel, key, ns))


class TheSharedStoreIsRetired(unittest.TestCase):
    """cm-akeyless logged in with the API key /k8s-20261205, which could read all of /mdapi
    and /kyos and had no IP fence and no expiry. infra-p6q07.16 moved every reader and the
    one writer off it and removed it; nothing may bring it back or point at it."""

    STORE = "cm-akeyless"

    def test_no_cluster_store_by_that_name_is_declared(self):
        names = [d["metadata"]["name"] for _, d in _docs() if d.get("kind") == "ClusterSecretStore"]
        self.assertNotIn(self.STORE, names)

    def test_no_manifest_or_values_file_names_it(self):
        from pathlib import Path
        from tests.fleetlib import repo_root, tracked_files
        root = Path(repo_root())
        hits = []
        for rel in tracked_files():
            if not rel.endswith((".yml", ".yaml")) or rel.startswith(("tests/", "docs/")):
                continue
            for n, line in enumerate((root / rel).read_text(errors="replace").splitlines(), 1):
                code = line.split("#", 1)[0]
                if self.STORE in code:
                    hits.append("%s:%d: %s" % (rel, n, line.strip()))
        self.assertEqual(hits, [])

    def test_the_key_copy_is_not_synced_any_more(self):
        es = [(rel, d) for rel, d in _docs() if d.get("kind") == "ExternalSecret"
              and any("/mdapi/external-secrets/akeyless/" in (x.get("remoteRef") or {}).get("key", "")
                      for x in d["spec"].get("data") or [])]
        self.assertEqual(es, [])
