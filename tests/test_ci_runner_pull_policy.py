"""The bootstrap runner lets a job ask for `pull_policy: always`, and only that.

The CI scan jobs (mdapi/ci-templates scan.yml, .grype-scan) run grype-scanner:current, a tag
that moves with every DB rebuild. Kyverno disallow-latest-tag refuses :latest, and any other
tag defaults to IfNotPresent, so the job sets `image: pull_policy: always` (infra-yo6x7.5.2).

gitlab-runner 19.6.2 (helpers/pull_policies ComputeEffectivePullPolicies) refuses a job-level
policy that is not in allowed_pull_policies. With that list unset it falls back to pull_policy,
and with pull_policy unset that is [""] (the cluster default), so every job-level policy was
refused: "pull_policy ([Always]) defined in GitLab pipeline config is not one of the
allowed_pull_policies ([])" (grype-scanner pipeline 82293, 2026-12-26).

So allowed_pull_policies is set, and pull_policy is set to a member of it. A job that names no
policy gets pull_policy; were that left unset, its [""] would not be in the allowed list and
EVERY job would fail. if-not-present is what the cluster default already gave every pod
Kyverno admits (a versioned tag or a digest). `never` stays out: no job needs it.
"""

import re
import tomllib
import unittest

import yaml

from tests.fleetlib import repo_root


def runner_config() -> dict:
    values = yaml.safe_load((repo_root() / "gitlab" / "values.yaml").read_text())
    return tomllib.loads(values["gitlab-runner"]["runners"]["config"])


def kubernetes(config: dict) -> dict:
    (runner,) = config["runners"]
    return runner["kubernetes"]


class BootstrapRunnerPullPolicy(unittest.TestCase):
    def test_a_job_may_ask_for_always(self):
        self.assertIn("always", kubernetes(runner_config())["allowed_pull_policies"])

    def test_a_job_naming_no_policy_gets_an_allowed_one(self):
        k8s = kubernetes(runner_config())
        self.assertTrue(k8s["pull_policy"], "unset pull_policy is [''], outside any allowed list")
        self.assertLessEqual(set(k8s["pull_policy"]), set(k8s["allowed_pull_policies"]))

    def test_the_default_stays_what_the_cluster_gave_admitted_pods(self):
        self.assertEqual(kubernetes(runner_config())["pull_policy"], ["if-not-present"])

    def test_never_is_not_offered(self):
        self.assertEqual(sorted(kubernetes(runner_config())["allowed_pull_policies"]),
                         ["always", "if-not-present"])


if __name__ == "__main__":
    unittest.main()
