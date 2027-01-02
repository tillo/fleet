#!/usr/bin/env python3
"""The monitoring VMAuth pairs must not put both replicas on one node.

WHY (measured 2026-12-10, infra-ppt2s): both `vmauth-pushgateway` replicas ran on `qua`,
so its reboot left nothing answering 8427 and EVERY Pushgateway write failed for 45 min
(f/heal/spot_fallback and f/probe/ci_spot_economics died at the push, and no pushed
gauge reached VictoriaMetrics). The Service kept its endpoints, so nothing looked down —
the pods were simply all on the node that was not there. `vmauth-vmsingle` carries the
same two-replica shape on the remoteWrite path, so it gets the same guard.

`ScheduleAnyway` was tried first and lost to image locality: the image was cached only
on the node the old pods ran on, so the roll put both replicas straight back there. The
rule is hard, and scoped by `app.kubernetes.io/instance` so the pushgateway and vmsingle
pairs do not count each other's pods against their own skew.
"""

from __future__ import annotations

import unittest

import yaml

import fleetlib

MANIFESTS = ("monitoring-vm/vmauth-pushgateway.yml",
             "monitoring-vm/vmauth-vmsingle.yml")


def vmauths() -> list[tuple[str, dict]]:
    out = []
    for rel in MANIFESTS:
        text = (fleetlib.repo_root() / rel).read_text(encoding="utf-8")
        for doc in yaml.safe_load_all(text):
            if isinstance(doc, dict) and doc.get("kind") == "VMAuth":
                out.append((rel, doc))
    return out


class MonitoringVMAuthSpread(unittest.TestCase):
    def test_both_manifests_carry_a_vmauth(self):
        self.assertEqual(len(vmauths()), len(MANIFESTS))

    def test_every_vmauth_spreads_across_hostnames(self):
        for rel, doc in vmauths():
            specs = doc["spec"].get("topologySpreadConstraints") or []
            self.assertTrue(
                any(c.get("topologyKey") == "kubernetes.io/hostname" for c in specs),
                f"{rel}: no hostname spread — both replicas may land on one node")

    def test_the_rule_is_hard(self):
        for rel, doc in vmauths():
            for c in doc["spec"]["topologySpreadConstraints"]:
                self.assertEqual(c.get("whenUnsatisfiable"), "DoNotSchedule", rel)

    def test_selector_is_scoped_to_this_workload(self):
        for rel, doc in vmauths():
            instance = doc["metadata"]["name"]
            labels = [c["labelSelector"]["matchLabels"]
                      for c in doc["spec"]["topologySpreadConstraints"]]
            self.assertIn({"app.kubernetes.io/name": "vmauth",
                           "app.kubernetes.io/instance": instance}, labels,
                          f"{rel}: selector must not count the other vmauth pair")


if __name__ == "__main__":
    unittest.main()
