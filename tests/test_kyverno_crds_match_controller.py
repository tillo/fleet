"""kyverno-crds-*/ hold Kyverno's CRDs as RENDERED manifests, and they must be the ones
for the chart version kyverno/fleet.yaml installs.

Why vendored (2026-12-03, infra-yo6x7.1): with its CRDs the kyverno 3.10.0 chart's
release Secret estimated 1,014,824 B = 96.8% of the 1 MiB limit (render-bundles gate,
fails at 90%). The 22 CRDs are 3.1 MB of JSON; ClusterPolicy and Policy alone are 52%
of the limit EACH as a raw bundle, which stores every file twice. So the chart runs
with crds.install=false, and the CRDs ship as four raw bundles, each well under the
gate — the envoy-gateway-crds pattern (test_envoy_gateway_crds_match_controller.py).

The cost of vendoring is drift: Renovate bumps kyverno/fleet.yaml and nothing bumps
rendered YAML. These tests turn that drift into a red pipeline, so a bump MR cannot
merge until tools/vendor-kyverno-crds.sh has been re-run. The script also fails on a
CRD it has no bundle for, so a new upstream CRD is a decision, never a silent omission.
"""
import re
import unittest

import yaml

from tests import fleetlib

CRD_BUNDLES = ("kyverno-crds-clusterpolicies", "kyverno-crds-policies",
               "kyverno-crds-cel", "kyverno-crds-cel-more")
CONTROLLER = "kyverno"

KINDS = sorted([
    # kyverno.io
    "ClusterPolicy", "Policy", "ClusterCleanupPolicy", "CleanupPolicy",
    "GlobalContextEntry", "PolicyException", "UpdateRequest",
    # policies.kyverno.io (CEL)
    "ValidatingPolicy", "NamespacedValidatingPolicy", "ImageValidatingPolicy",
    "NamespacedImageValidatingPolicy", "MutatingPolicy", "NamespacedMutatingPolicy",
    "GeneratingPolicy", "NamespacedGeneratingPolicy", "DeletingPolicy",
    "NamespacedDeletingPolicy", "PolicyException",
    # reports
    "EphemeralReport", "ClusterEphemeralReport", "PolicyReport", "ClusterPolicyReport",
])


def text(rel: str) -> str:
    return (fleetlib.repo_root() / rel).read_text()


def vendored_version(bundle: str) -> str:
    m = re.search(r"^# rendered from https://kyverno\.github\.io/kyverno/ kyverno (\S+)$",
                  text(f"{bundle}/crds.yaml"), re.M)
    assert m, f"{bundle}/crds.yaml must start with its '# rendered from ... <version>' header"
    return m.group(1)


def crds(bundle: str) -> list:
    return [d for d in yaml.safe_load_all(text(f"{bundle}/crds.yaml")) if d]


def fleet(bundle: str) -> dict:
    return yaml.safe_load(text(f"{bundle}/fleet.yaml"))


class VendoredKyvernoCrds(unittest.TestCase):
    def test_vendored_crds_are_the_controller_version(self):
        chart = fleet(CONTROLLER)["helm"]["version"]
        for b in CRD_BUNDLES:
            self.assertEqual(vendored_version(b), chart,
                             f"{b} was rendered for {vendored_version(b)} but {CONTROLLER}/fleet.yaml "
                             f"installs {chart}: run tools/vendor-kyverno-crds.sh {chart}")

    def test_every_kind_is_vendored_exactly_once(self):
        kinds = sorted(d["spec"]["names"]["kind"] for b in CRD_BUNDLES for d in crds(b))
        self.assertEqual(kinds, KINDS)

    def test_the_chart_does_not_also_install_them(self):
        values = yaml.safe_load(text(f"{CONTROLLER}/values.yml"))
        self.assertIs(values["crds"]["install"], False,
                      "the chart's own CRDs push its release Secret past the 1 MiB gate")

    def test_the_crd_bundles_are_raw_and_keep_their_resources(self):
        for b in CRD_BUNDLES:
            f = fleet(b)
            self.assertNotIn("chart", f.get("helm", {}), f"{b}: a chart release would not fit")
            # deleting a CRD deletes every policy and exception of that kind
            self.assertIs(f.get("keepResources"), True, f"{b}: keepResources must be true")

    def test_the_controller_waits_for_every_crd_bundle(self):
        deps = {d["name"] for d in fleet(CONTROLLER)["dependsOn"]}
        self.assertLessEqual({f"mdapi-prod-{b}" for b in CRD_BUNDLES}, deps)


if __name__ == "__main__":
    unittest.main()
