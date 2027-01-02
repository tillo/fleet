"""Technitium: a node drain proceeds, and never takes BOTH DNS servers down (infra-5vhaj).

Before: one PDB per Deployment, each `minAvailable: 1` on a 1-replica Deployment.
That is unsatisfiable (allowed disruptions 0 for ever), so every PDB-respecting
drain hung on it for its full timeout — the 2026-10-26 openbao failure mode — and
the 11-27 live workaround (maxUnavailable on one PDB) put the whole bundle in
ErrApplied ('minAvailable and maxUnavailable cannot be both set').

After: ONE budget over both DNS servers with `maxUnavailable: 1`. Evicting the
primary is allowed while the secondary is up, and vice versa, but a drain can
never have both down at once — which is the thing a PDB here is for. The exporter
is not a DNS server and stays out.
"""

from __future__ import annotations

import unittest

import fleetlib

NS = "technitium"
DNS = ("technitium-primary", "technitium-secondary")


def _all(kind):
    root = fleetlib.repo_root() / NS
    docs = []
    for p in sorted(root.glob("*.yml")):
        docs += [d for d in fleetlib.load_docs(str(p.relative_to(fleetlib.repo_root()))) if d.get("kind") == kind]
    return docs


def selects(selector, labels):
    if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for e in selector.get("matchExpressions") or []:
        val, op, vals = labels.get(e["key"]), e["operator"], e.get("values") or []
        if (op == "In" and val not in vals) or (op == "NotIn" and val in vals) \
                or (op == "Exists" and val is None) or (op == "DoesNotExist" and val is not None):
            return False
    return True


class TechnitiumDisruptionBudget(unittest.TestCase):
    def setUp(self):
        self.pdbs = _all("PodDisruptionBudget")
        self.pods = {d["metadata"]["name"]: d["spec"]["template"]["metadata"]["labels"]
                     for d in _all("Deployment")}

    def test_one_budget_covers_exactly_the_two_dns_servers(self):
        self.assertEqual(1, len(self.pdbs), [p["metadata"]["name"] for p in self.pdbs])
        sel = self.pdbs[0]["spec"]["selector"]
        self.assertEqual(sorted(DNS), sorted(n for n, lab in self.pods.items() if selects(sel, lab)))

    def test_it_allows_one_disruption_and_never_pins_a_single_replica(self):
        spec = self.pdbs[0]["spec"]
        self.assertNotIn("minAvailable", spec)
        self.assertEqual(1, spec.get("maxUnavailable"))

    def test_the_selector_check_itself(self):
        sel = {"matchLabels": {"role": "dns"},
               "matchExpressions": [{"key": "app", "operator": "In", "values": list(DNS)}]}
        self.assertTrue(selects(sel, {"app": "technitium-primary", "role": "dns"}))
        self.assertFalse(selects(sel, {"app": "technitium-exporter", "role": "dns"}))
        self.assertFalse(selects(sel, {"app": "technitium-primary"}))


if __name__ == "__main__":
    unittest.main()
