"""openbao-mirror reads Akeyless as its own ServiceAccount, never with a stored API key.

WHY THIS EXISTS (2026-12-08, infra-p6q07.16):

The mirror logged in with the API key /k8s-20261205, copied by hand into the Secret
openbao/akeyless-mirror-creds. That key also backed the shared ClusterSecretStore
cm-akeyless and could read all of /mdapi and /kyos and write the findmy session, with no
IP fence and no expiry. Retiring it means the mirror needs its own identity: it now sends
its ServiceAccount token to the Akeyless Kubernetes auth method /mdapi-prod-k8s, and the
role `openbao-mirror` is bound to namespace=openbao AND service_account_name=openbao-mirror
with read,list on /mdapi/* only. Another ServiceAccount in the namespace does not get it.

What would silently undo that:
  * mirror.py going back to an api_key login, or the CronJob mounting a creds Secret;
  * the login body naming another auth method or k8s config;
  * the ServiceAccount token being switched off for the pod (it is the credential now).
"""

import base64
import pathlib
import types
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent / "openbao-mirror"
CM = ROOT / "openbao-mirror-configmap.yml"
CRON = ROOT / "openbao-mirror-cronjob.yml"
SA = ROOT / "openbao-mirror-serviceaccount.yml"

AUTH_METHOD_ACCESS_ID = "p-kha6pqtrjaigkm"
K8S_CONF = "mdapi-prod"


def load(key: str) -> str:
    return yaml.safe_load(CM.read_text())["data"][key]


def aklogin() -> types.ModuleType:
    mod = types.ModuleType("aklogin")
    exec(compile(load("aklogin.py"), "aklogin.py", "exec"), mod.__dict__)
    return mod


def pod_spec() -> dict:
    return yaml.safe_load(CRON.read_text())["spec"]["jobTemplate"]["spec"]["template"]["spec"]


class LoginBody(unittest.TestCase):
    JWT = "header.payload.signature"

    def test_is_a_kubernetes_login_with_the_service_account_token(self):
        body = aklogin().body(self.JWT)
        self.assertEqual(body["access-type"], "k8s")
        self.assertEqual(base64.b64decode(body["k8s-service-account-token"]).decode(), self.JWT)

    def test_targets_the_mdapi_prod_auth_method_and_config(self):
        body = aklogin().body(self.JWT)
        self.assertEqual(body["access-id"], AUTH_METHOD_ACCESS_ID)
        self.assertEqual(body["k8s-auth-config-name"], K8S_CONF)

    def test_carries_no_api_key(self):
        body = aklogin().body(self.JWT)
        self.assertNotIn("access-key", body)
        self.assertNotEqual(body["access-type"], "api_key")

    def test_surrounding_whitespace_in_the_token_file_is_not_sent(self):
        body = aklogin().body("  " + self.JWT + "\n")
        self.assertEqual(base64.b64decode(body["k8s-service-account-token"]).decode(), self.JWT)


class Wiring(unittest.TestCase):
    def test_mirror_logs_in_through_aklogin(self):
        src = load("mirror.py")
        self.assertIn("import aklogin", src)
        self.assertIn("aklogin.body(", src)

    def test_mirror_reads_no_stored_key(self):
        src = load("mirror.py")
        self.assertNotIn("/creds/", src)
        self.assertNotIn("api_key", src)

    def test_cronjob_mounts_no_akeyless_credential(self):
        spec = pod_spec()
        secrets = [v["secret"]["secretName"] for v in spec.get("volumes") or [] if "secret" in v]
        self.assertNotIn("akeyless-mirror-creds", secrets)
        mounts = [m["mountPath"] for c in spec["containers"] for m in c.get("volumeMounts") or []]
        self.assertNotIn("/creds", mounts)

    def test_the_pod_runs_as_the_bound_service_account_with_its_token(self):
        spec = pod_spec()
        self.assertEqual(spec["serviceAccountName"], "openbao-mirror")
        self.assertIsNot(spec.get("automountServiceAccountToken"), False)
        self.assertIsNot(yaml.safe_load(SA.read_text()).get("automountServiceAccountToken"), False)


if __name__ == "__main__":
    unittest.main()
