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

    def test_discovery_sees_the_estate(self):
        # guards the walk itself: an empty list would pass the first test vacuously
        self.assertGreater(len(declarations()), 50)


if __name__ == "__main__":
    unittest.main()
