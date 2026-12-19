#!/usr/bin/env python3
"""A prod namespace that warns at a Pod Security level also enforces one.

WHY THIS FILE EXISTS (2026-12-03, infra-5g6sf)
`warn` + `audit` = baseline was rolled out from 2026-09-21 as the measuring phase:
every violation reported, nothing refused. Ten weeks later 126 of 135 namespaces still
enforced nothing, so a pod asking for hostPath, hostPID or privileged was admitted
everywhere and the only trace was a warning printed to whoever applied it. The measured
quiet set (30 days of f/probe/psa_coverage history plus a server-side dry run of
enforce=baseline, zero violations) now carries `enforce`; this test keeps a new
warn-only declaration from silently reopening the gap.

WHAT IS ASSERTED
Every prod declaration (fleet.yaml `namespaceLabels`, or a `Namespace` manifest) that
sets `warn` to baseline or restricted also sets `enforce` -- unless the namespace is in
WARN_ONLY, each entry with the reason it cannot enforce yet. Off-prod bundles (qa/,
spot-ci/) render on their own clusters and are not judged here.

Every such declaration also pairs `warn` with `audit`, except the entries in
PARTIAL_LABEL_OK. A warn-only declaration is half a promise: the probe counts it in
`psa_namespaces_partial_label`, and PsaPartialLabel fires above the accepted baseline of 1
(`jump`, which is deliberately warn-only). egress-proxy shipped 2026-12-05 with
enforce+warn=restricted and no audit, so the alert ran from 12-06 until the label was
declared on 2026-12-18 (o2 mirror infra-tk1hx).

⚠️ GIT ALONE DOES NOT RELABEL AN EXISTING NAMESPACE. Measured 2026-12-03 (fleet !3200):
the agent applied the bundle revision carrying the new namespaceLabels (appliedDeploymentID
current, Ready) and the live namespace still had no `enforce`. A changed namespaceLabels
list with no change to the rendered manifests does not touch the namespace. Apply the same
labels live (`kubectl label ns`) after the merge, and check the live object.
"""

from __future__ import annotations

import unittest

import fleetlib
from test_namespace_labels_agree_across_bundles import cluster_of

PSA = "pod-security.kubernetes.io/"
MEASURED = {"baseline", "restricted"}

# namespace -> why it still only warns. Remove an entry once its reason is gone.
WARN_ONLY = {
    "bootstrap": "GitLab CI job pods carry apparmor=unconfined from the runner; "
                 "enforce=baseline was tried 2026-10-19 and reverted the same hour",
    "gitlab-runner-builder": "GitLab CI job pods carry apparmor=unconfined from the runner",
    "split-horizon": "a stale `kubectl debug` node pod (host namespaces, hostPath) still sits "
                     "here; re-measure after it is gone",
    "default": "`kubectl debug node/...` run without -n lands here and needs host namespaces; "
               "last violation 2026-11-05",
    "openobserve": "one unattributed `capabilities` violation 2026-12-01 21:54-22:53 UTC; "
                   "re-measure before enforcing",
}

# namespace -> why warn is declared without audit. Only `jump` is deliberate: it is
# enforce=privileged + warn=baseline so its own violations stay visible, and
# PsaPartialLabel accepts exactly this one partial namespace (threshold > 1).
PARTIAL_LABEL_OK = {
    "jump": "deliberately enforce=privileged + warn=baseline with no audit; "
            "the accepted baseline of PsaPartialLabel",
}


def declarations() -> list[tuple[str, str, dict]]:
    """(namespace, path, labels) for every prod declaration of PSA labels."""
    out = []
    for path in fleetlib.tracked_yaml():
        if cluster_of(path) != "mdapi-prod" or path.startswith("gitlab/charts/"):
            continue
        for doc in fleetlib.load_docs(path):
            if path.endswith(("fleet.yaml", "fleet.yml")):
                # a bundle that names no namespace deploys into `default` (infomaniak-webhook)
                ns = doc.get("namespace") or doc.get("defaultNamespace") or "default"
                labels = doc.get("namespaceLabels")
            elif doc.get("kind") == "Namespace":
                meta = doc.get("metadata") or {}
                ns, labels = meta.get("name"), meta.get("labels")
            else:
                continue
            if ns and isinstance(labels, dict) and labels.get(PSA + "warn") in MEASURED:
                out.append((ns, path, labels))
    return out


class PsaWarnIsFollowedByEnforce(unittest.TestCase):
    def test_measured_namespaces_enforce(self):
        for ns, path, labels in declarations():
            if ns in WARN_ONLY:
                continue
            with self.subTest(namespace=ns, path=path):
                self.assertIn(PSA + "enforce", labels,
                              "%s declares warn=%s for %r but enforces nothing; add enforce, "
                              "or list it in WARN_ONLY with the reason"
                              % (path, labels[PSA + "warn"], ns))

    def test_warn_only_entries_still_exist(self):
        # a stale exemption is a hole nobody remembers granting
        declared = {ns for ns, _, _ in declarations()}
        self.assertEqual(sorted(set(WARN_ONLY) - declared), [])

    def test_warn_is_paired_with_audit(self):
        for ns, path, labels in declarations():
            if ns in PARTIAL_LABEL_OK:
                continue
            with self.subTest(namespace=ns, path=path):
                self.assertIn(PSA + "audit", labels,
                              "%s declares warn=%s for %r with no audit label; PsaPartialLabel "
                              "fires on a second half-labelled namespace. Complete the pair, "
                              "or list it in PARTIAL_LABEL_OK with the reason"
                              % (path, labels[PSA + "warn"], ns))

    def test_partial_label_exemptions_are_still_partial(self):
        # an exemption whose namespace was completed or removed is stale
        partial = {ns for ns, _, labels in declarations()
                   if labels.get(PSA + "audit") not in MEASURED}
        self.assertEqual(sorted(set(PARTIAL_LABEL_OK) - partial), [])

    def test_discovery_sees_the_estate(self):
        # guards the walk itself: an empty list would pass the first test vacuously
        self.assertGreater(len(declarations()), 50)


if __name__ == "__main__":
    unittest.main()
