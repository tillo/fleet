"""Stream's MongoDB requires authentication (infra-73425).

stream-mongodb accepted unauthenticated connections while db `stream` held
`software_keys` (5 CA keys). The fix, and what would silently undo it:
  * mongod runs with --keyFile (implies --auth); the key comes from Akeyless via ESO
    and is copied 0400 into an emptyDir by an init container, because a Secret volume
    is group-readable and mongod refuses a key other users can read;
  * Stream's URI (stream-mongo-uri) is ESO-rendered with the app password, never a
    plain Secret with a credential-less URI;
  * first-start seeding (fresh /data/db only) creates the app and metrics users on
    the entrypoint's temporary standalone server, and the rs-init Job authenticates
    as the root admin;
  * the OpenObserve dbmetrics collector authenticates as its own clusterMonitor user.
"""

import unittest

import yaml

from tests.fleetlib import repo_root

ROOT = repo_root()


def extra_objects() -> dict:
    values = yaml.safe_load((ROOT / "stream" / "values.yml").read_text())
    return {(o["kind"], o["metadata"]["name"]): o for o in values.get("extraObjects") or []}


def mongodb_pod() -> dict:
    return extra_objects()[("Deployment", "stream-mongodb")]["spec"]["template"]["spec"]


class StreamMongodbRequiresAuth(unittest.TestCase):
    def setUp(self):
        self.pod = mongodb_pod()
        self.objects = extra_objects()

    def test_mongod_requires_a_key_file(self):
        (c,) = [c for c in self.pod["containers"] if c["name"] == "mongo"]
        args = c["args"]
        self.assertIn("--keyFile", args)
        self.assertTrue(any(v.get("name") == "keyfile" and "emptyDir" in v for v in self.pod["volumes"]))

    def test_keyfile_is_copied_read_only_by_owner(self):
        (init,) = [c for c in self.pod.get("initContainers", []) if c["name"] == "keyfile"]
        self.assertIn("0400", " ".join(init["command"]))
        mounts = {m["name"]: m["mountPath"] for m in init["volumeMounts"]}
        self.assertIn("/src", mounts.values())
        self.assertEqual(init["securityContext"]["runAsUser"], 1001)

    def test_root_bootstrap_env_comes_from_eso_secret(self):
        (c,) = [c for c in self.pod["containers"] if c["name"] == "mongo"]
        env = {e["name"]: e for e in c.get("env", [])}
        self.assertEqual(env["MONGO_INITDB_ROOT_USERNAME"]["value"], "admin")
        ref = env["MONGO_INITDB_ROOT_PASSWORD"]["valueFrom"]["secretKeyRef"]
        self.assertEqual(ref["name"], "stream-mongodb-auth")
        self.assertIn(("ExternalSecret", "stream-mongodb-auth"), self.objects)
        self.assertIn(("ExternalSecret", "stream-mongodb-keyfile"), self.objects)

    def test_fresh_install_seeds_users_before_auth(self):
        cm = self.objects[("ConfigMap", "stream-mongodb-bootstrap")]["data"]["10-users.sh"]
        self.assertIn('createUser({user: "stream"', cm)
        self.assertIn('role: "readWrite", db: "stream"', cm)
        self.assertIn('createUser({user: "o2dbm"', cm)
        self.assertIn('"clusterMonitor"', cm)
        (c,) = [c for c in self.pod["containers"] if c["name"] == "mongo"]
        self.assertIn("/docker-entrypoint-initdb.d", {m["mountPath"] for m in c["volumeMounts"]})

    def test_stream_uri_is_eso_rendered_with_credentials(self):
        es = self.objects[("ExternalSecret", "stream-mongo-uri")]
        self.assertNotIn(("Secret", "stream-mongo-uri"), self.objects)
        uri = es["spec"]["target"]["template"]["data"]["mongoUri"]
        # tpl-escaped in values.yml: the chart renders this to `{{ .appPassword }}`.
        self.assertTrue(uri.startswith('mongodb://stream:{{ "{{ .appPassword }}" }}@'))
        self.assertEqual(es["spec"]["data"][0]["remoteRef"]["key"], "/mdapi/stream/stream-mongodb/app-password")

    def test_rs_init_job_authenticates_as_admin(self):
        (job,) = [o for (k, _), o in self.objects.items() if k == "Job"]
        (c,) = job["spec"]["template"]["spec"]["containers"]
        ref = c["env"][0]["valueFrom"]["secretKeyRef"]
        self.assertEqual(ref, {"name": "stream-mongodb-auth", "key": "ADMIN_PASSWORD"})
        script = "".join(c["args"])
        self.assertIn("mongodb://admin:$MONGODB_URI_ADMIN@", script)

    def test_collector_authenticates_as_o2dbm_monitor(self):
        text = (ROOT / "openobserve" / "o2-dbmetrics-collector.yml").read_text()
        docs = [d for d in yaml.safe_load_all(text) if d]
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "o2-dbmetrics-collector")
        cfg = yaml.safe_load(cm["data"]["config.yaml"])
        stream = cfg["receivers"]["mongodb/stream"]
        self.assertEqual(stream["username"], "o2dbm")
        self.assertEqual(stream["password"], "${env:MONGODB_STREAM_PASSWORD}")
        es = next(d for d in docs if d["kind"] == "ExternalSecret" and d["metadata"]["name"] == "o2-dbmetrics-targets")
        self.assertEqual(
            es["spec"]["target"]["template"]["data"]["MONGODB_STREAM_PASSWORD"], "{{ .mongodb_stream }}"
        )
        self.assertIn(
            {"remoteRef": {"key": "/mdapi/stream/stream-mongodb-o2dbm/password"}, "secretKey": "mongodb_stream"},
            es["spec"]["data"],
        )
        roles = yaml.safe_load((ROOT / "tests" / "data" / "ns-store-roles.yml").read_text())
        self.assertIn("/mdapi/stream/stream-mongodb-o2dbm/password", roles["k8s-ns-openobserve"]["shared"])


if __name__ == "__main__":
    unittest.main()
