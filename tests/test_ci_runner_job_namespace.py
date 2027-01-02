"""The shared runner starts its CI job pods in gitlab-ci-jobs, not next to GitLab.

infra-sdkfl (user decision 2026-12-27, Q1 A): the job pods carry apparmor=unconfined on
container `build` (buildkit rootless needs it), which PodSecurity baseline refuses. While
they ran in `bootstrap`, GitLab's own namespace could only warn. They now run in
gitlab-ci-jobs (enforce=privileged, warn/audit baseline, its own Calico fence).

Three settings must agree, or every job fails with Forbidden or never leaves bootstrap:
- the TOML `[runners.kubernetes] namespace`, where the executor creates the job pods;
- `runners.jobNamespace`, where the chart renders the Role and RoleBinding that let the
  manager's service account create them (role.yaml: coalesce(jobNamespace, namespace,
  Release.Namespace));
- gitlab/fleet.yaml dependsOn the bundle that owns that namespace, so a cold cluster has
  the namespace (and its zot-pull secret) before the release renders a Role into it.
"""

import unittest

import yaml

from tests.fleetlib import repo_root
from tests.test_ci_runner_pull_policy import kubernetes, runner_config

JOB_NAMESPACE = "gitlab-ci-jobs"


def runner_values() -> dict:
    values = yaml.safe_load((repo_root() / "gitlab" / "values.yaml").read_text())
    return values["gitlab-runner"]


def owner_bundle(ns: str) -> dict:
    return yaml.safe_load((repo_root() / ns / "fleet.yaml").read_text())


class RunnerJobNamespace(unittest.TestCase):
    def test_job_pods_are_created_in_gitlab_ci_jobs(self):
        self.assertEqual(kubernetes(runner_config()).get("namespace"), JOB_NAMESPACE)

    def test_the_chart_renders_the_job_role_there_too(self):
        self.assertEqual(runner_values()["runners"].get("jobNamespace"), JOB_NAMESPACE)

    def test_gitlab_waits_for_the_namespace_owner(self):
        deps = {d["name"] for d in yaml.safe_load(
            (repo_root() / "gitlab" / "fleet.yaml").read_text()).get("dependsOn", [])}
        self.assertIn("mdapi-prod-" + JOB_NAMESPACE, deps)

    def test_the_owner_declares_the_namespace_and_its_psa(self):
        bundle = owner_bundle(JOB_NAMESPACE)
        self.assertEqual(bundle.get("namespace"), JOB_NAMESPACE)
        labels = bundle["namespaceLabels"]
        self.assertEqual(labels["pod-security.kubernetes.io/enforce"], "privileged")
        self.assertEqual(labels["pod-security.kubernetes.io/audit"], "baseline")

    def test_job_pods_can_pull_from_zot_there(self):
        self.assertIn("zot-pull", kubernetes(runner_config())["image_pull_secrets"])
        docs = yaml.safe_load_all((repo_root() / "zot-pull-secrets" / "zot-pull-es.yml").read_text())
        self.assertIn(JOB_NAMESPACE, {d["metadata"]["namespace"] for d in docs if d})


if __name__ == "__main__":
    unittest.main()
