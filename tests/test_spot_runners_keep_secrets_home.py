"""The cloud `spot` runners keep every credential at home (infra-22b4a.8, infra-22b4a.10).

Rackspace Spot was breached (2026-12-09): its runner manager AND job pods lived in the
provider's cluster, so the runner token and every CI variable a job received were exposed.
The replacements (Hetzner, Exoscale) run the manager on mdapi-prod and only the job
containers on throwaway servers. These tests pin what makes that true, so a later edit
cannot quietly move a token into the config the plugin hands to the provider, or lift the
cost cap.
"""
from __future__ import annotations

import re
import tomllib
import unittest

import yaml

from tests.fleetlib import load_docs, repo_root

# bundle -> the Akeyless paths its ExternalSecrets must read, the env var carrying the
# provider credential, and the server cap. Hetzner's is 7: the account's shared-core limit
# refused the 8th CPX32 (28 vCPU in use) on 2026-12-09, and the autoscaler kept retrying.
BUNDLES = {
    "hetzner": {
        "max": 7,
        "paths": ["/mdapi/gitlab/runner-hetzner-token", "/mdapi/hetzner/ci-runner-token"],
        "env": ["HCLOUD_TOKEN"],
    },
    "exoscale": {
        "max": 8,
        "paths": ["/mdapi/gitlab-runner-builder/runner-exoscale-token", "/mdapi/exoscale/ci-runner-key",
                  "/mdapi/exoscale/ci-runner-secret", "/mdapi/gitlab-runner-builder/exoscale-ci-ssh-key",
                  "/mdapi/gitlab-runner-builder/exoscale-plugin-deploy-token"],
        "env": ["EXOSCALE_API_KEY", "EXOSCALE_API_SECRET"],
    },
}


def _values(bundle: str) -> dict:
    return yaml.safe_load((repo_root() / "gitlab-runner-builder" / bundle / "values.yml").read_text())


def _runner_toml(bundle: str) -> dict:
    return tomllib.loads(_values(bundle)["runners"]["config"])["runners"][0]


def _external_secrets(bundle: str) -> list[dict]:
    return [o for o in _values(bundle)["extraObjects"] if o["kind"] == "ExternalSecret"]


class TheRunnersKeepSecretsHome(unittest.TestCase):
    def test_jobs_run_on_autoscaled_servers_not_in_the_cluster(self):
        # The chart registers with RUNNER_EXECUTOR from runners.executor (default
        # "kubernetes"), which wins over the executor line in runners.config: on
        # 2026-12-09 the first canary jobs ran as Kubernetes pods and died on RBAC.
        for b in BUNDLES:
            with self.subTest(bundle=b):
                self.assertEqual(_values(b)["runners"]["executor"], "docker-autoscaler")
                self.assertEqual(_runner_toml(b)["executor"], "docker-autoscaler")

    def test_the_plugin_config_carries_no_credential(self):
        for b in BUNDLES:
            with self.subTest(bundle=b):
                text = _values(b)["runners"]["config"].lower()
                for word in ("token", "secret", "api_key", "password"):
                    self.assertNotRegex(text, rf"^\s*\w*{word}\w*\s*=", f"{word} set in runners.config")

    def test_provider_credentials_come_from_external_secrets(self):
        for b, spec in BUNDLES.items():
            with self.subTest(bundle=b):
                targets = [o["spec"]["target"]["name"] for o in _external_secrets(b)]
                for env in spec["env"]:
                    self.assertIn(_values(b)["extraEnvFrom"][env]["secretKeyRef"]["name"], targets)
                keys = [d["remoteRef"]["key"] for o in _external_secrets(b) for d in o["spec"]["data"]]
                self.assertCountEqual(keys, spec["paths"])

    def test_every_akeyless_path_is_declared_for_the_namespace_role(self):
        shared = load_docs("tests/data/ns-store-roles.yml")[0]["k8s-ns-gitlab-runner-builder"]["shared"]
        for b, spec in BUNDLES.items():
            for path in spec["paths"]:
                if path.startswith("/mdapi/gitlab-runner-builder/"):
                    continue  # the namespace's own folder is in the role already
                with self.subTest(bundle=b, path=path):
                    self.assertIn(path, shared)

    def test_the_plugin_binary_is_checksum_pinned(self):
        for b in BUNDLES:
            with self.subTest(bundle=b):
                script = _values(b)["preEntrypointScript"]
                self.assertIn(_runner_toml(b)["autoscaler"]["plugin"], script)
                self.assertRegex(script, r"sha256sum -c")
                self.assertTrue(re.search(r"\b[0-9a-f]{64}\b", script), "no sha256 in the download step")


class TheExoscaleRunnerSpecifics(unittest.TestCase):
    def test_the_download_token_is_read_from_a_file_not_the_environment(self):
        v = _values("exoscale")
        self.assertNotIn("PLUGIN_DEPLOY_TOKEN", v["extraEnvFrom"])
        self.assertIn("/opt/exoscale-secrets/deploy-token", v["preEntrypointScript"])

    def test_the_ssh_key_is_a_file_readable_only_by_the_pod_group(self):
        v = _values("exoscale")
        vol = [x for x in v["volumes"] if x["name"] == "exoscale-secrets"][0]
        self.assertEqual(vol["secret"]["defaultMode"], 0o440)
        conn = _runner_toml("exoscale")["autoscaler"]["connector_config"]
        self.assertEqual(conn["key_path"], "/opt/exoscale-secrets/ssh-key")
        # root works too (Exoscale docs); debian reaches Docker through the docker group
        # from the pool's user-data, so job sessions do not run as root (live test 12-09).
        self.assertEqual(conn["username"], "debian")


class TheCostIsCapped(unittest.TestCase):
    def test_a_server_cap_with_one_job_each(self):
        for b, spec in BUNDLES.items():
            with self.subTest(bundle=b):
                a = _runner_toml(b)["autoscaler"]
                self.assertEqual(a["max_instances"], spec["max"])
                self.assertEqual(a["capacity_per_instance"], 1)
                self.assertEqual(_values(b)["concurrent"], spec["max"])

    def test_no_server_is_kept_warm(self):
        for b in BUNDLES:
            for policy in _runner_toml(b)["autoscaler"]["policy"]:
                with self.subTest(bundle=b):
                    self.assertEqual(policy["idle_count"], 0)

    def test_servers_carry_the_label_the_firewall_selects(self):
        # ~/src/hetzner-ci/firewall.py applies the SSH-from-home-only firewall to this label;
        # on Exoscale the pool's own security group does the same (~/src/exoscale-ci).
        labels = _runner_toml("hetzner")["autoscaler"]["plugin_config"]["labels"]
        self.assertEqual(labels, {"gitlab-runner": "spot"})
        self.assertEqual(_runner_toml("exoscale")["autoscaler"]["plugin_config"]["max_size"], 8)


if __name__ == "__main__":
    unittest.main()
