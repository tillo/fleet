"""statuspage-adapter: one dark or drained node never takes the webhook away (infra-ize7i).

Before: one replica. The adapter is webhook[0] of both statuspage receivers, so
whatever node it sat on took Alertmanager's webhook path down with it:
AlertmanagerNotificationsFailing{integration="webhook"} fired 6 times in 7 days
(2026-12-26..2027-01-01), each one a node window or a dark node (qua, quo, qui).
On 12-31 quo was NotReady 19:24-21:46 and the webhook failed for the whole 2.5 h.

After: two replicas under a hard hostname spread (two on one node are one),
and one budget that lets a drain take only one at a time. Two adapters are safe:
each derives status from Alertmanager's full active set and both reconcile from
it every 60 s, so their PATCHes converge.
"""

from __future__ import annotations

import unittest

import fleetlib

BUNDLE = "monitoring-statuspage-adapter"
APP = {"app": "statuspage-adapter"}


def _docs(kind):
    root = fleetlib.repo_root() / BUNDLE
    out = []
    for p in sorted(root.glob("*.yml")):
        out += [d for d in fleetlib.load_docs(str(p.relative_to(fleetlib.repo_root())))
                if d.get("kind") == kind]
    return out


class StatuspageAdapterSurvivesOneNodeLoss(unittest.TestCase):
    def setUp(self):
        (self.deploy,) = _docs("Deployment")

    def test_runs_two_replicas(self):
        self.assertGreaterEqual(self.deploy["spec"]["replicas"], 2)

    def test_replicas_are_hard_spread_across_nodes(self):
        spread = self.deploy["spec"]["template"]["spec"].get("topologySpreadConstraints") or []
        hard = [c for c in spread
                if c.get("topologyKey") == "kubernetes.io/hostname"
                and c.get("whenUnsatisfiable") == "DoNotSchedule"
                and c.get("maxSkew") == 1
                and c.get("labelSelector", {}).get("matchLabels") == APP]
        self.assertEqual(1, len(hard), spread)

    def test_a_drain_takes_one_at_a_time(self):
        (pdb,) = _docs("PodDisruptionBudget")
        self.assertEqual(APP, pdb["spec"]["selector"]["matchLabels"])
        self.assertNotIn("minAvailable", pdb["spec"])
        self.assertEqual(1, pdb["spec"].get("maxUnavailable"))


if __name__ == "__main__":
    unittest.main()
