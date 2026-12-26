#!/usr/bin/env python3
"""Fleet CI gate: no counter function over the kube-state-metrics restart counter.

WHY (infra-r9mzd.245). increase()/rate()/changes() over
kube_pod_container_status_restarts_total count the first sample in their window
as restarts. A KSM move (new `instance`) and a scrape gap both put such a
sample there with no restart behind it. That fired KubeApiserverRestarting and
PodOOMKilledRepeated through two rounds of fixes (fleet !3997, !4365). The
shared, gap-proof answer is the ksm_container:restarts:delta* records in
monitoring-rules/18e-ksm-restart-deltas.yml; a new rule should read those.

WHAT IT DOES. Reads every tracked PrometheusRule under monitoring-rules and
fails when a rule applies a counter function to the raw counter, unless the
rule is listed in restart_counter_exempt.yaml. The list only shrinks: an entry
whose rule no longer offends (or no longer exists) also fails, so a fixed rule
must leave the list in the same MR.

Exit codes: 0 clean, 1 offender or stale exemption.

Usage:        python3 tools/ci/restart_counter_gate.py
Offline tests: python3 -m unittest discover -s tools/ci -p 'test_restart_counter_gate.py'
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent.parent
EXEMPT = Path(__file__).absolute().parent / "restart_counter_exempt.yaml"
METRIC = "kube_pod_container_status_restarts_total"
GIT_LS = ["git", "ls-files", "-z", "monitoring-rules/*.yml", "monitoring-rules/*.yaml"]
CALL = re.compile(r"(?<![\w:])(increase|rate|irate|delta|idelta|changes|resets)\s*\(")


def _argument(expr: str, start: int) -> str:
    """The text between the parenthesis at expr[start - 1] and its partner."""
    depth = 1
    for i in range(start, len(expr)):
        depth += {"(": 1, ")": -1}.get(expr[i], 0)
        if depth == 0:
            return expr[start:i]
    return expr[start:]


def counter_calls(expr: str) -> list[str]:
    """Counter functions in `expr` whose argument reads the raw restart counter."""
    return [m.group(1) for m in CALL.finditer(expr) if METRIC in _argument(expr, m.end())]


def rules_of(path: str, text: str) -> list[tuple[str, str, str]]:
    """(file, alert-or-record name, expr) for every rule in a file's PrometheusRules."""
    out = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict) or doc.get("kind") != "PrometheusRule":
            continue
        for group in doc["spec"]["groups"]:
            for rule in group.get("rules", []):
                out.append((path, rule.get("alert") or rule.get("record"), str(rule.get("expr", ""))))
    return out


def verdict(rules, exempt: set) -> tuple[list, list]:
    """(offenders not exempt, exemptions that no longer match an offender)."""
    offending = {(f, n): calls for f, n, e in rules if (calls := counter_calls(e))}
    new = [(f, n, c) for (f, n), c in offending.items() if (f, n) not in exempt]
    stale = sorted(k for k in exempt if k not in offending)
    return new, stale


def report(new, stale) -> list[str]:
    lines = [f"{f} {n}: {', '.join(c + '()' for c in calls)} over {METRIC}; "
             "read ksm_container:restarts:delta15m/30m/1h (18e-ksm-restart-deltas.yml) instead"
             for f, n, calls in new]
    lines += [f"{f} {n}: listed in {EXEMPT.name} but no longer offends; remove the entry"
              for f, n in stale]
    return lines


def load(root: Path, exempt_path: Path) -> tuple[list, set]:
    """Every tracked rule under root/monitoring-rules, and the exempt (file, rule) pairs."""
    files = subprocess.run(GIT_LS, cwd=root, check=True, capture_output=True, text=True).stdout.split("\0")
    rules = [r for p in files if p for r in rules_of(p, (root / p).read_text())]
    exempt = {(e["file"], e["rule"]) for e in yaml.safe_load(exempt_path.read_text())["exempt"]}
    return rules, exempt


def main(root: Path = ROOT, exempt_path: Path = EXEMPT) -> int:
    rules, exempt = load(root, exempt_path)
    lines = report(*verdict(rules, exempt))
    print("\n".join(lines + [f"restart-counter gate: {len(rules)} rules, {len(exempt)} exempt, "
                             f"{len(lines)} problem(s)"]))
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main())
