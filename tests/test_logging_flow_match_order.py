"""Logging-operator match rules: the first matching select/exclude decides.

An empty `select: {}` matches every record, so any rule after it is dead.
`all-logs` listed its excludes after `select: {}` from 2026-07-06 to
2026-12-14: kube-system, cattle-logging-system and openobserve were shipped
anyway (185k lines/h in pod_logs, 16% of the stream), OpenObserve's own
access log fed itself, and every ingress-nginx line reached Cribl twice
(once here, once via ingress-nginx-logs): infra-qwet.11.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fleetlib  # noqa: E402

KINDS = {"Flow", "ClusterFlow"}

## The Harvester event-tailer runs in cattle-logging-system and writes every
## Kubernetes event to stdout; Cribl's k8s_events route turns those lines into
## the O2 k8s_events stream. Once the namespace exclude went live (2026-12-14)
## the stream went empty for 18 days: infra-kquhj.
EVENT_TAILER = ("cattle-logging-system", {"app.kubernetes.io/name": "event-tailer"})


def rule_matches(part: dict, ns: str, labels: dict) -> bool:
    nss = part.get("namespaces") or []
    want = part.get("labels") or {}
    return (not nss or ns in nss) and all(labels.get(k) == v for k, v in want.items())


def shipped(match: list[dict], ns: str, labels: dict) -> bool:
    """First matching rule decides; no match means the record is dropped."""
    for rule in match:
        for verb, keep in (("select", True), ("exclude", False)):
            if verb in rule and rule_matches(rule[verb], ns, labels):
                return keep
    return False


def is_catch_all(rule: dict) -> bool:
    sel = rule.get("select")
    return sel is not None and not any(sel.values())


def dead_rules(match: list[dict]) -> list[dict]:
    for i, rule in enumerate(match):
        if is_catch_all(rule):
            return match[i + 1:]
    return []


def flows() -> list[tuple[str, dict]]:
    return [(rel, d) for rel in fleetlib.tracked_yaml() for d in fleetlib.load_docs(rel)
            if isinstance(d, dict) and d.get("kind") in KINDS
            and str(d.get("apiVersion", "")).startswith("logging.banzaicloud.io/")]


class MatchOrder(unittest.TestCase):
    def test_flows_are_found(self):
        self.assertTrue(any(d["metadata"]["name"] == "all-logs" for _, d in flows()))

    def test_no_rule_follows_a_select_everything(self):
        bad = [f"{rel}: {d['metadata']['name']}" for rel, d in flows()
               if dead_rules(d.get("spec", {}).get("match") or [])]
        self.assertEqual(bad, [])

    def test_dead_rules_detects_the_shape_and_spares_the_fixed_one(self):
        ex = {"exclude": {"namespaces": ["kube-system"]}}
        self.assertEqual(dead_rules([{"select": {}}, ex]), [ex])
        self.assertEqual(dead_rules([ex, {"select": {}}]), [])
        self.assertEqual(dead_rules([{"select": {"labels": {"a": "b"}}}, ex]), [])

    def test_all_logs_still_excludes_the_three_namespaces(self):
        (d,) = [d for _, d in flows() if d["metadata"]["name"] == "all-logs"]
        excluded = {ns for r in d["spec"]["match"] for ns in r.get("exclude", {}).get("namespaces", [])}
        self.assertEqual(excluded, {"kube-system", "cattle-logging-system", "openobserve"})


    def all_logs_ships(self, ns: str, labels: dict) -> bool:
        (d,) = [d for _, d in flows() if d["metadata"]["name"] == "all-logs"]
        return shipped(d["spec"]["match"], ns, labels)

    def test_all_logs_ships_the_event_tailer(self):
        self.assertTrue(self.all_logs_ships(*EVENT_TAILER))

    def test_all_logs_still_drops_the_logging_agents_and_openobserve(self):
        for ns, labels in (("cattle-logging-system", {"app.kubernetes.io/name": "fluentd"}),
                           ("cattle-logging-system", {}),
                           ("openobserve", {"app.kubernetes.io/name": "event-tailer"}),
                           ("kube-system", {})):
            self.assertFalse(self.all_logs_ships(ns, labels), (ns, labels))
        self.assertTrue(self.all_logs_ships("tv", {"app": "sonarr"}))

    def test_shipped_follows_first_match(self):
        sel = {"select": {"namespaces": ["a"], "labels": {"k": "v"}}}
        ex = {"exclude": {"namespaces": ["a"]}}
        self.assertTrue(shipped([sel, ex, {"select": {}}], "a", {"k": "v"}))
        self.assertFalse(shipped([ex, sel, {"select": {}}], "a", {"k": "v"}))
        self.assertFalse(shipped([sel, ex, {"select": {}}], "a", {"k": "w"}))
        self.assertTrue(shipped([sel, ex, {"select": {}}], "b", {}))
        self.assertFalse(shipped([sel], "b", {}))


if __name__ == "__main__":
    unittest.main()
