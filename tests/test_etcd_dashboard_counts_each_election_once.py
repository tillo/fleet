"""The etcd dashboard counts each election once (infra-m08j4.8).

Two things inflated the old `sum(increase(etcd_server_leader_changes_seen_total[24h]))`
about 3x (100 elections in 30 d against 34 real ones):

* every member reports the same election, so summing the 3 members triples it;
* the counters come through the etcd-metrics-proxy DaemonSet, whose pods are replaced
  every few days. Each new pod starts a new series (new `pod` label) and VictoriaMetrics'
  increase() counts that series' first sample in full, so a proxy rollout looked like
  2-6 elections even though etcd's counter did not move.

So a counter on this job is read as `max by (instance)` first (drops the pod label) and
only then increased; elections are taken as the max across members per 5 min bucket
(a rebooting member resets its counter and misses the elections held while it is down,
so a whole-day max undercounts reboot days).
"""
import json
import re
import unittest
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "monitoring-grafana" / "dashboards" / "Kubernetes" / "etcd.json"
COUNTERS = ("etcd_server_leader_changes_seen_total", "etcd_server_proposals_failed_total")


def _exprs():
    def walk(panels):
        for p in panels:
            yield p
            yield from walk(p.get("panels", []))
    d = json.loads(PATH.read_text())
    return {(p["title"], t.get("refId")): t["expr"] for p in walk(d["panels"]) for t in p.get("targets", [])
            if any(c in t.get("expr", "") for c in COUNTERS)}


EXPRS = _exprs()


class EachElectionOnce(unittest.TestCase):
    def test_the_counters_are_on_the_dashboard(self):
        self.assertEqual(len(EXPRS), 3, EXPRS)

    def test_pod_label_is_dropped_before_increase(self):
        for key, e in EXPRS.items():
            with self.subTest(panel=key):
                self.assertRegex(e, r"increase\(\(max by \(instance\) \(etcd_\w+_total\{[^}]*\}\)\)\[\w+:1m\]\)")
                self.assertNotRegex(e, r"increase\(etcd_\w+_total")

    def test_elections_are_not_summed_across_members(self):
        for key, e in EXPRS.items():
            if "leader_changes" in e:
                with self.subTest(panel=key):
                    self.assertTrue(e.startswith("sum_over_time((max(increase("), e)
                    self.assertRegex(e, r"\[5m:1m\]\)\)\)\[\w+:5m\]\)$")


if __name__ == "__main__":
    unittest.main()
