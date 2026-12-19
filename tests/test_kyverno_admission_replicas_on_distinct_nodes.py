"""No node may hold two Kyverno admission replicas.

2026-12-13 (o2 infra-vm1on, infra-r9mzd.190): two of the three admission replicas ran on
quarto under the chart's default anti-affinity (preferred, weight 1). Every burst where all
Kyverno webhooks failed open at once (05:35, 13:35, 23:05Z, up to 25 per 5 min) came from
those two pods while the replica on qui stayed fast, so one node took two thirds of the
admission calls down with it. Required anti-affinity spreads 3 replicas over 4 nodes; the
rollout (maxSurge 1, maxUnavailable 40%) still fits with one node out.
"""
from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root


def admission() -> dict:
    values = yaml.safe_load((repo_root() / "kyverno" / "values.yml").read_text())
    return values["admissionController"]


class AdmissionReplicasOnDistinctNodes(unittest.TestCase):
    def test_anti_affinity_is_required_by_hostname(self):
        terms = admission().get("podAntiAffinity", {}).get(
            "requiredDuringSchedulingIgnoredDuringExecution", [])
        self.assertTrue(any(
            t.get("topologyKey") == "kubernetes.io/hostname"
            and {"key": "app.kubernetes.io/component", "operator": "In",
                 "values": ["admission-controller"]}
            in t.get("labelSelector", {}).get("matchExpressions", [])
            for t in terms), "admissionController.podAntiAffinity needs a required hostname term")

    def test_replicas_fit_with_one_of_four_nodes_out(self):
        self.assertLessEqual(admission().get("replicas", 1), 3)


if __name__ == "__main__":
    unittest.main()
