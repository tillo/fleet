"""The estate's Kyverno policies: tested, audit-only until a deliberate MR, one scope.

WHY THIS FILE EXISTS (2026-12-04, infra-yo6x7.5)
User decisions 2026-12-04: policies are hand-written CEL ValidatingPolicies in
kyverno-mdapi/policies/, each with `kyverno test` cases run by fleet-validate; every one
starts in Audit and is switched to Deny only after 14 days with zero unexplained
violations, in its own MR. Platform namespaces (Kubernetes, Rancher, Harvester, Fleet,
Longhorn, Rook, MetalLB) are outside every policy, so they are neither judged at
admission nor reported in the background — the same set the Kyverno webhook already
skips (kyverno/values.yml config.webhooks).

WHAT IS ASSERTED
- every policy has tests/kyverno/<name>/kyverno-test.yaml that loads it, and every test
  directory belongs to a policy (CI runs `kyverno test tests/kyverno`);
- a policy whose validationActions include Deny is listed in ENFORCED, with the date its
  quiet window ended — adding Deny is never a side effect;
- every policy matches the same platform exclusion (namespaceSelector + matchCondition);
- fleet-validate actually runs the Kyverno tests.
"""
from __future__ import annotations

import pathlib
import unittest

import fleetlib

POLICY_DIR = "kyverno-mdapi/policies/"
MAX_TIMEOUT = 3  # seconds; kyverno/values.yml --webhookTimeout, which per-policy webhooks ignore
# Policies that call out at admission and were measured to need longer, each with its own
# timeout. verify-mdapi-image-signatures (zot + sigstore lookups): 2026-12-07..14, 2.5% of
# its 61,956 admissions took 2.5-5 s and only ~25 over 5 s, so at 3 s it failed open 1,582
# times in 7 d (o2 infra-vm1on, infra-r9mzd.190; user decision 2026-12-14: 10 s). At 10 s
# it still failed open 8 times on 2026-12-18 03:20-03:30 UTC, when a 20-Deployment Fleet
# wave first-verified new digests while a VPA-evicted zot replica ran its startup scrub
# (RGW latency 4-5 ms -> 65-82 ms; user decision 2026-12-18: 20 s). Steady-state fail-opens
# since !3893 are ~0.2/day, so only the burst headroom changes.
CALLOUT_TIMEOUTS = {"verify-mdapi-image-signatures": 20}
TEST_DIR = "tests/kyverno/"
# policy -> "YYYY-MM-DD: why it may refuse requests now" (quiet window, exceptions).
ENFORCED: dict[str, str] = {
    "disallow-latest-tag":
        "2026-12-18: only CI scan pods violated; they run grype-scanner:current since infra-yo6x7.5.2",
}

# Every Kyverno policy kind the estate writes; each one is held to the same contract.
POLICY_KINDS = ("ValidatingPolicy", "ImageValidatingPolicy", "MutatingPolicy")
# Kinds that judge requests (validationActions, Audit before Deny). A MutatingPolicy changes
# objects instead: there is nothing to audit, and its CLI test proves the patch it makes.
VALIDATING_KINDS = ("ValidatingPolicy", "ImageValidatingPolicy")
# A policy matching only cluster-scoped resources has no namespace to exclude.
CLUSTER_SCOPED = {"persistentvolumes"}
PLATFORM_NAMES = ["kube-system", "kube-public", "kube-node-lease", "local", "longhorn-system",
                  "rook-ceph", "metallb-system"]
PLATFORM_PREFIXES = ("cattle-", "harvester-", "fleet-", "cluster-fleet-")


def policies() -> dict[str, dict]:
    out = {}
    for path in fleetlib.tracked_yaml():
        if path.startswith(POLICY_DIR):
            for doc in fleetlib.load_docs(path):
                if doc.get("kind") in POLICY_KINDS:
                    out[doc["metadata"]["name"]] = doc
    return out


def test_dirs() -> set[str]:
    return {p[len(TEST_DIR):].split("/", 1)[0] for p in fleetlib.tracked_files()
            if p.startswith(TEST_DIR) and p.endswith("/kyverno-test.yaml")}


class KyvernoPolicies(unittest.TestCase):
    def test_discovery_sees_the_policies(self):
        self.assertGreaterEqual(len(policies()), 2)

    def test_discovery_sees_the_image_signature_policy(self):
        self.assertIn("verify-mdapi-image-signatures", policies())

    def test_every_policy_has_its_cli_tests_and_every_test_a_policy(self):
        self.assertEqual(sorted(test_dirs()), sorted(policies()))
        for name in policies():
            with self.subTest(policy=name):
                test = fleetlib.load_docs(f"{TEST_DIR}{name}/kyverno-test.yaml")[0]
                self.assertIn(f"../../../{POLICY_DIR}{name}.yml", test["policies"])
                if policies()[name]["kind"] == "MutatingPolicy":
                    # a patched resource that differs from the expected one fails the run
                    self.assertTrue(any(r.get("patchedResources") for r in test["results"]),
                                    "a mutating test must compare the patched resources")
                else:
                    self.assertTrue(any(r["result"] == "fail" for r in test["results"]),
                                    "a test that never expects a failure proves nothing")

    def test_deny_only_through_enforced(self):
        for name, doc in policies().items():
            if doc["kind"] not in VALIDATING_KINDS:
                continue
            with self.subTest(policy=name):
                actions = doc["spec"]["validationActions"]
                if name in ENFORCED:
                    self.assertIn("Deny", actions)
                else:
                    self.assertEqual(actions, ["Audit"],
                                     "Audit until 14 quiet days; then list it in ENFORCED in its own MR")

    def test_every_policy_leaves_the_platform_namespaces_alone(self):
        for name, doc in policies().items():
            resources = {r for rule in doc["spec"]["matchConstraints"]["resourceRules"]
                         for r in rule["resources"]}
            if resources <= CLUSTER_SCOPED:
                continue
            with self.subTest(policy=name):
                sel = doc["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"]
                self.assertIn({"key": "kubernetes.io/metadata.name", "operator": "NotIn",
                               "values": PLATFORM_NAMES}, sel)
                cond = next(c["expression"] for c in doc["spec"]["matchConditions"]
                            if c["name"] == "not-a-platform-namespace")
                for prefix in PLATFORM_PREFIXES:
                    self.assertIn(f"!object.metadata.namespace.startsWith('{prefix}')", cond)

    def test_renovate_leaves_the_fixtures_alone(self):
        # tests/kyverno/*/resources.yaml are Pods with fake images (ghcr.io/x/y, nginx:1.27):
        # Renovate's kubernetes manager reads every .yml and would open MRs against them.
        import json
        cfg = json.loads((fleetlib.repo_root() / "renovate.json").read_text(encoding="utf-8"))
        self.assertIn("tests/**", cfg["ignorePaths"])
        self.assertTrue(fleetlib.is_test_fixture(TEST_DIR + "x/resources.yaml"))
        # every repo-wide manifest scanner reads tracked_yaml(); the fixtures stay out of it
        self.assertFalse([p for p in fleetlib.tracked_yaml() if p.startswith(TEST_DIR)])

    def test_the_schema_gate_checks_the_fixtures_but_not_the_cli_test_files(self):
        # kubeconform has no schema for cli.kyverno.io Test (it is CLI input, never applied),
        # while the fixture Pods and Namespaces are real kinds worth validating.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "validate_manifests", fleetlib.repo_root() / "tools/ci/validate-manifests.py")
        vm = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vm)
        manifests, skipped = vm.tracked_manifests(fleetlib.repo_root())
        rel = {str(pathlib.Path(m).relative_to(fleetlib.repo_root())) for m in manifests}
        for name in policies():
            with self.subTest(policy=name):
                self.assertIn(f"{TEST_DIR}{name}/resources.yaml", rel)
                self.assertNotIn(f"{TEST_DIR}{name}/kyverno-test.yaml", rel)
        self.assertGreaterEqual(skipped["kyverno CLI test input"], len(policies()))

    def test_every_policy_caps_its_own_webhook_timeout(self):
        # Kyverno gives each policy its own "fine-grained" webhook, and --webhookTimeout
        # (kyverno/values.yml) does NOT reach it: measured 2026-12-04, both first policies'
        # webhooks came up with timeoutSeconds 10. failurePolicy Ignore still waits the full
        # timeout, so a stalled admission replica would add 10 s to every matched request.
        for name, doc in policies().items():
            with self.subTest(policy=name):
                self.assertEqual(
                    doc["spec"].get("webhookConfiguration", {}).get("timeoutSeconds", 10),
                    CALLOUT_TIMEOUTS.get(name, MAX_TIMEOUT),
                    "set spec.webhookConfiguration.timeoutSeconds (3 unless the policy calls"
                    " out and is listed in CALLOUT_TIMEOUTS)")

    def test_audit_only_callout_policies_run_in_background_not_admission(self):
        # 2026-12-29: the Audit-only signature check calls zot at admission (p99 ~8 s) on
        # the same admission replicas as the enforcing policies, whose 3 s webhooks then
        # time out and fail open during node events. An Audit verdict loses nothing by
        # coming from the background scan; re-enable admission when it moves to Enforce.
        for name in CALLOUT_TIMEOUTS:
            spec = policies()[name]["spec"]
            if spec.get("validationActions") != ["Audit"]:
                continue
            with self.subTest(policy=name):
                ev = spec.get("evaluation", {})
                self.assertIs(ev.get("admission", {}).get("enabled"), False)
                self.assertIs(ev.get("background", {}).get("enabled"), True)

    def test_callout_timeouts_name_real_policies(self):
        self.assertLessEqual(set(CALLOUT_TIMEOUTS), set(policies()))

    def test_ci_runs_the_kyverno_tests(self):
        ci = (fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8")
        self.assertIn("/.bin/kyverno test tests/kyverno", ci)


if __name__ == "__main__":
    unittest.main()


class ImageSignaturePolicyTrustRoot(unittest.TestCase):
    """The policy inlines the estate trust root; it must be the one TUF serves.

    tuf/tuf-baseline.yml carries the repository's trusted_root.json (the target every
    verifier fetches from tuf.mdapi.ch). A Fulcio CA rotation or a new Rekor/CT key
    lands there first; this keeps the policy's copy from silently going stale.
    """

    def test_inlined_trust_root_equals_the_tuf_target(self):
        import json
        pol = policies()["verify-mdapi-image-signatures"]
        attestor = next(a for a in pol["spec"]["attestors"] if a["name"] == "gitlab")
        inlined = json.loads(attestor["cosign"]["trustedRoot"]["value"])
        baseline = next(d for d in fleetlib.load_docs("tuf/tuf-baseline.yml")
                        if d.get("kind") == "ConfigMap")
        served = json.loads(baseline["data"]["trusted_root.json"])
        self.assertEqual(inlined, served)


class ImageSignatureIdentities(unittest.TestCase):
    """Which certificate SANs (GitLab ci_config_ref_uri) the policy accepts.

    A project's SAN is <project>//<CI config path>@<pipeline ref>. The tenant projects
    keep their CI in mdapi/ci-templates (projects/<name>.gitlab-ci.yml), so their SAN
    names that file. User decision 2026-12-29 (infra-yo6x7.7.8): accept exactly those,
    one subject per project, never a projects/* pattern that lets a project sign with
    another tenant's pipeline file.
    """

    G = "https://gitlab.mdapi.ch/mdapi/"
    TENANTS = ("kustodyan-mcp", "paperless-kustodyan", "formbricks-kustodyan")

    @staticmethod
    def accepted(san: str) -> bool:
        import re
        pol = policies()["verify-mdapi-image-signatures"]
        attestor = next(a for a in pol["spec"]["attestors"] if a["name"] == "gitlab")
        for ident in attestor["cosign"]["keyless"]["identities"]:
            if ident["issuer"] != "https://gitlab.mdapi.ch":
                continue
            if ident.get("subject") == san:
                return True
            if "subjectRegExp" in ident and re.search(ident["subjectRegExp"], san):
                return True
        return False

    def tenant_san(self, project: str, pipeline_file: str, ref: str = "main") -> str:
        return (f"{self.G}{project}//projects/{pipeline_file}.gitlab-ci.yml"
                f"@mdapi/ci-templates@refs/heads/{ref}")

    def test_the_attestor_carries_exactly_one_identity(self):
        # Kyverno 1.20 fails EVERY image ("multiple identities are not supported at
        # this time") once a second identity is listed: alternatives go in one regex.
        pol = policies()["verify-mdapi-image-signatures"]
        attestor = next(a for a in pol["spec"]["attestors"] if a["name"] == "gitlab")
        self.assertEqual(len(attestor["cosign"]["keyless"]["identities"]), 1)

    def test_a_project_main_pipeline_from_its_own_repo_is_accepted(self):
        self.assertTrue(self.accepted(f"{self.G}bussola//.gitlab-ci.yml@refs/heads/main"))

    def test_a_branch_pipeline_is_rejected(self):
        self.assertFalse(self.accepted(f"{self.G}bussola//.gitlab-ci.yml@refs/heads/dev"))

    def test_each_tenant_main_pipeline_from_ci_templates_is_accepted(self):
        for p in self.TENANTS:
            with self.subTest(project=p):
                self.assertTrue(self.accepted(self.tenant_san(p, p)))

    def test_a_tenant_branch_pipeline_is_rejected(self):
        for p in self.TENANTS:
            with self.subTest(project=p):
                self.assertFalse(self.accepted(self.tenant_san(p, p, ref="dev")))

    def test_a_project_using_another_tenants_pipeline_file_is_rejected(self):
        self.assertFalse(self.accepted(self.tenant_san("bussola", "kustodyan-mcp")))
        self.assertFalse(self.accepted(self.tenant_san("kustodyan-mcp", "paperless-kustodyan")))

    def test_an_unlisted_project_with_a_ci_templates_file_is_rejected(self):
        self.assertFalse(self.accepted(self.tenant_san("newtenant", "newtenant")))


class ImagePolicyLeavesManifestsAlone(unittest.TestCase):
    """mutateDigest rewrites tag -> tag@digest at admission (Kyverno's default is true).

    Fleet then sees every mdapi workload differ from git and parks its bundle on
    Modified: seen 2026-12-07 on sigstore/tuf-refresh the first time an image moved.
    User decision 2026-12-07: verify only; pinning digests stays Renovate's job in git.
    """

    def test_image_policies_never_rewrite_images(self):
        for name, doc in policies().items():
            if doc["kind"] != "ImageValidatingPolicy":
                continue
            with self.subTest(policy=name):
                cfg = doc["spec"].get("validationConfigurations") or {}
                self.assertIs(cfg.get("mutateDigest"), False,
                              "set validationConfigurations.mutateDigest: false")
