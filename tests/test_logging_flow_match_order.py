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


if __name__ == "__main__":
    unittest.main()
