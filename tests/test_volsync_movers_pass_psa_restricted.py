"""A VolSync mover in a PSA-restricted namespace must declare runAsNonRoot and seccomp.

infra-6i2, 2026-12-29: vaultwarden enforces pod-security `restricted` (fleet.yaml
namespaceLabels). Its ReplicationSource set only runAsUser/runAsGroup, so the API
server refused every mover pod ("runAsNonRoot != true", "seccompProfile") and the
Job sat Running 0/1 with no pod. The ReplicationSource only said SyncInProgress and
never failed, so a vault went without a backup and nothing alerted.

The mover's container context is VolSync's own. Only the pod-level
moverSecurityContext is ours, and it must carry both fields.
"""

import unittest

import fleetlib

SECCOMP_OK = {"RuntimeDefault", "Localhost"}


def namespace_enforce_levels():
    """namespace -> pod-security enforce level, from bundle fleet.yaml and Namespace docs."""
    levels = {}
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if not isinstance(doc, dict):
                continue
            if rel.endswith("fleet.yaml"):
                ns = doc.get("namespace") or doc.get("defaultNamespace")
                labels = doc.get("namespaceLabels") or {}
            elif doc.get("kind") == "Namespace":
                ns = (doc.get("metadata") or {}).get("name")
                labels = (doc.get("metadata") or {}).get("labels") or {}
            else:
                continue
            level = labels.get("pod-security.kubernetes.io/enforce")
            if ns and level:
                levels[ns] = level
    return levels


def restricted_movers():
    levels = namespace_enforce_levels()
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if not isinstance(doc, dict) or doc.get("kind") != "ReplicationSource":
                continue
            ns = (doc.get("metadata") or {}).get("namespace")
            restic = (doc.get("spec") or {}).get("restic")
            if restic is None or levels.get(ns) != "restricted":
                continue
            yield rel, f"{ns}/{doc['metadata']['name']}", restic.get("moverSecurityContext") or {}


class VolsyncMoversPassPsaRestricted(unittest.TestCase):
    def test_found_restricted_movers(self):
        keys = {k for _, k, _ in restricted_movers()}
        self.assertIn("vaultwarden/vaultwarden-data", keys, "measured nothing")

    def test_mover_is_admissible_under_restricted(self):
        for rel, key, msc in restricted_movers():
            with self.subTest(file=rel, source=key):
                self.assertIs(msc.get("runAsNonRoot"), True,
                              "restricted refuses the mover pod: runAsNonRoot != true")
                self.assertIn((msc.get("seccompProfile") or {}).get("type"), SECCOMP_OK,
                              "restricted refuses the mover pod: no seccompProfile")


if __name__ == "__main__":
    unittest.main()
