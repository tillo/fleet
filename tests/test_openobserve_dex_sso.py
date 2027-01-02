"""OpenObserve SSO through Dex -> Keycloak keeps its URLs, roles and secrets in step (infra-3av5).

The chain: browser -> O2 /web/cb -> Dex https://logs.mdapi.ch/dex -> Keycloak client o2-dex
(kc-gated to /MDAPI/o2-admin) -> Dex /dex/callback -> O2 /config/redirect.
Every hop names the next one by URL, and a mismatch shows only as a failed interactive
login. So the URLs are checked here, against each other, not against a remembered value.

Two choices come from reading the v1.3.0 source (src/api/common/src/auth/jwt.rs):
- O2_MAP_GROUP_TO_ROLE stays false. With it true, a group becomes the CUSTOM role
  default/<group> and never the built-in Admin. With it false, a group in DN form
  "ou=<org>,role=<role>" sets the org and base role; Keycloak emits "ou=default,role=admin"
  as `groups` for members of o2-admin.
- O2 refuses an SSO email that belongs to a native user. The native root is the user's
  Keycloak email, so client o2-dex emits a hardcoded claim o2_email, and Dex takes the
  email from it (overrideClaimMapping, or Dex keeps the standard `email` claim).
"""

from __future__ import annotations

import json
import unittest
from urllib.parse import urlparse

import yaml

from tests.fleetlib import repo_root

BUNDLE = repo_root() / "openobserve"


def docs(name: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((BUNDLE / name).read_text()) if d]


def one(name: str, kind: str, obj: str) -> dict:
    return next(d for d in docs(name) if d["kind"] == kind and d["metadata"]["name"] == obj)


def o2_config() -> dict:
    return one("o2-cm.yml", "ConfigMap", "openobserve-config")["data"]


def dex_config() -> dict:
    return yaml.safe_load(one("dex.yml", "ConfigMap", "dex-config")["data"]["config.yaml"])


def dex_deployment() -> dict:
    return one("dex.yml", "Deployment", "dex")


def es_items(es: dict) -> dict[str, str]:
    return {d["secretKey"]: d["remoteRef"]["key"] for d in es["spec"]["data"]}


def keycloak_connector() -> dict:
    (conn,) = [c for c in dex_config()["connectors"] if c["id"] == "keycloak"]
    return conn


class DexUrlsAgree(unittest.TestCase):
    def test_o2_points_at_the_dex_issuer(self):
        self.assertEqual(o2_config()["O2_DEX_BASE_URL"], dex_config()["issuer"])

    def test_o2_client_id_and_redirect_match_the_dex_static_client(self):
        (client,) = dex_config()["staticClients"]
        self.assertEqual(o2_config()["O2_DEX_CLIENT_ID"], client["id"])
        self.assertEqual([o2_config()["O2_DEX_REDIRECT_URL"]], client["redirectURIs"])

    def test_o2_urls_are_on_the_o2_host(self):
        cfg = o2_config()
        host = urlparse(cfg["O2_DEX_BASE_URL"]).netloc
        self.assertEqual(cfg["O2_CALLBACK_URL"], f"https://{host}/web/cb")
        self.assertEqual(cfg["O2_DEX_REDIRECT_URL"], f"https://{host}/config/redirect")

    def test_connector_redirect_is_the_issuer_callback(self):
        self.assertEqual(keycloak_connector()["config"]["redirectURI"],
                         dex_config()["issuer"] + "/callback")

    def test_ingress_serves_the_issuer_path_from_the_dex_service(self):
        issuer = urlparse(dex_config()["issuer"])
        ing = one("o2-ing.yml", "Ingress", "openobserve")
        (rule,) = [r for r in ing["spec"]["rules"] if r["host"] == issuer.netloc]
        paths = {p["path"]: p["backend"]["service"] for p in rule["http"]["paths"]}
        self.assertEqual(paths[issuer.path], {"name": "dex", "port": {"number": 5556}})
        svc = one("dex.yml", "Service", "dex")
        self.assertEqual([p["port"] for p in svc["spec"]["ports"]], [5556])

    def test_dex_listens_where_the_service_points(self):
        self.assertEqual(dex_config()["web"]["http"], "0.0.0.0:5556")


class RolesComeFromTheDnClaim(unittest.TestCase):
    def test_group_to_role_mapping_is_off(self):
        self.assertEqual(o2_config()["O2_MAP_GROUP_TO_ROLE"], "false")

    def test_dn_attributes_and_claim(self):
        # The v1.3.0 binary reads the DN attributes ONLY under the LDAP_ names. The chart's
        # O2_DEX_GROUP_ATTRIBUTE / O2_DEX_ROLE_ATTRIBUTE appear nowhere in it (counted in the
        # pinned image), so they were ignored and role=admin fell to the viewer default.
        cfg = o2_config()
        self.assertEqual((cfg["O2_DEX_LDAP_GROUP_ATTRIBUTE"], cfg["O2_DEX_LDAP_ROLE_ATTRIBUTE"],
                          cfg["O2_DEX_GROUP_CLAIM"]), ("ou", "role", "groups"))
        self.assertIn("groups", cfg["O2_DEX_SCOPES"].split())

    def test_no_dex_key_the_binary_does_not_read(self):
        dead = {"O2_DEX_GROUP_ATTRIBUTE", "O2_DEX_ROLE_ATTRIBUTE"}
        self.assertEqual(set(), dead & set(o2_config()))

    def test_fallback_role_is_viewer_and_native_login_stays(self):
        cfg = o2_config()
        self.assertEqual(cfg["O2_DEX_DEFAULT_ROLE"], "viewer")
        self.assertEqual(cfg["O2_DEX_NATIVE_LOGIN_ENABLED"], "true")

    def test_connector_passes_groups_and_takes_email_from_o2_email(self):
        conf = keycloak_connector()["config"]
        self.assertTrue(conf["insecureEnableGroups"])
        self.assertTrue(conf["overrideClaimMapping"])
        self.assertEqual(conf["claimMapping"]["email"], "o2_email")


class SecretsAreSharedNotCopied(unittest.TestCase):
    def test_o2_and_dex_read_the_same_client_secret_item(self):
        dex_es = es_items(one("dex.yml", "ExternalSecret", "dex"))
        o2_es = es_items(one("dex.yml", "ExternalSecret", "openobserve-dex"))
        (client,) = dex_config()["staticClients"]
        self.assertNotIn("secret", client)
        self.assertEqual(dex_es[client["secretEnv"]], o2_es["O2_DEX_CLIENT_SECRET"])

    def test_connector_secret_comes_from_the_dex_secret(self):
        ref = keycloak_connector()["config"]["clientSecret"]
        self.assertTrue(ref.startswith("$"))
        self.assertIn(ref[1:], es_items(one("dex.yml", "ExternalSecret", "dex")))
        (ctr,) = dex_deployment()["spec"]["template"]["spec"]["containers"]
        self.assertIn({"secretRef": {"name": "dex"}}, ctr["envFrom"])

    def test_o2_statefulset_loads_the_dex_client_secret(self):
        sts = one("o2-sts.yml", "StatefulSet", "openobserve")
        ctr = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertIn({"secretRef": {"name": "openobserve-dex"}}, ctr["envFrom"])


class DexRunsAsDesigned(unittest.TestCase):
    def test_liveness_goes_through_storage(self):
        # 12-28: Dex wedged with every storage-backed endpoint (/dex/keys, /dex/auth) hanging,
        # while /healthz/ready (a cached result) and /healthz/live kept answering. The pod
        # stayed Ready and available, so neither kubelet nor OpenObserveDexUnavailable saw it.
        # /dex/keys reads the signing keys from storage, so a wedged Dex fails the probe.
        (ctr,) = dex_deployment()["spec"]["template"]["spec"]["containers"]
        probe = ctr["livenessProbe"]
        self.assertEqual(probe["httpGet"], {"path": dex_config()["issuer"].split("logs.mdapi.ch")[1]
                                            + "/keys", "port": "http"})
        self.assertLessEqual(probe["timeoutSeconds"], 5)

    def test_single_replica_memory_storage(self):
        self.assertEqual(dex_deployment()["spec"]["replicas"], 1)
        self.assertEqual(dex_config()["storage"]["type"], "memory")

    def test_image_is_pinned_and_synced_by_zot(self):
        (ctr,) = dex_deployment()["spec"]["template"]["spec"]["containers"]
        ref, _, digest = ctr["image"].partition("@sha256:")
        self.assertTrue(ref.startswith("zot.mdapi.ch/dexidp/dex:v"))
        self.assertEqual(len(digest), 64)
        zot = (repo_root() / "zot" / "zot-s3-config-es.yml").read_text()
        self.assertIn('{ "prefix": "dexidp/dex", ', zot)

    def test_no_password_db_and_no_extra_clients(self):
        cfg = dex_config()
        self.assertFalse(cfg.get("enablePasswordDB", False))
        self.assertEqual([c["type"] for c in cfg["connectors"]], ["oidc"])
        json.dumps(cfg)  # the config must stay plain data (Dex parses YAML as JSON)


if __name__ == "__main__":
    unittest.main()
