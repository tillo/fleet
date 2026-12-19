"""The monthly DOM XSS check (infra-7rog.31.29).

service-dast turns ZAP's rule 40026 (DOM XSS) off: it starts one Firefox per scan thread and
OOMKilled the weekly scan on a JS-heavy UI (fleet !3296). Here the rule runs on its own, monthly,
against the sites built from our own code, with ONE thread so only one browser is ever alive.

Which apps are covered is the egress fence (dast/netpol.yml, dom-dast-egress) and the CronJob's
WANT list, and the two must agree: an app in WANT with no rule fails everywhere, an app in the
fence with no WANT entry is silently never scanned. The run must also fit its deadline, and a
missing target must fail the run rather than scan the rest and report clean.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

from tests.fleetlib import repo_root
from tests.test_service_dast_enrolment import named

ROOT = Path(repo_root())
OWN_CODE = {"bussola.bussola", "showcase.showcase", "tillo-pages.tillo", "rum-assets.rum-assets"}


def cron():
    cj = named("dast/dom-cronjob.yml", "CronJob", "dom-dast")
    return cj["spec"], cj["spec"]["jobTemplate"]["spec"]


def fenced_apps():
    """(namespace, pod selector, port) of each app rule of dom-dast-egress."""
    pol = named("dast/netpol.yml", "NetworkPolicy", "dom-dast-egress")
    out = set()
    for rule in pol["spec"]["egress"]:
        for peer in rule.get("to") or []:
            ns = peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
            labels = peer.get("podSelector", {}).get("matchLabels")
            if ns and ns != "kube-system" and labels:
                (port,) = rule["ports"]
                out.add((ns, tuple(sorted(labels.items())), port["port"]))
    return out


class Scope(unittest.TestCase):
    def setUp(self):
        self.spec, self.job = cron()
        (self.zap,) = [c for c in self.job["template"]["spec"]["containers"] if c["name"] == "zap"]
        self.script = self.zap["args"][0]
        self.want = self.script.split('WANT="', 1)[1].split('"', 1)[0].split()

    def test_the_scan_covers_exactly_the_own_code_sites(self):
        self.assertEqual(set(self.want), OWN_CODE)
        self.assertEqual(len(self.want), len(set(self.want)))

    def test_the_egress_fence_admits_exactly_the_scanned_apps(self):
        self.assertEqual({f"{sel[0][1]}.{ns}" for ns, sel, _ in fenced_apps()}, OWN_CODE)

    def test_an_app_with_its_own_ingress_policy_admits_the_monthly_scan(self):
        pol = named("bussola/bussola-netpol.yml", "NetworkPolicy", "bussola-solo-dal-proxy")
        sources = [p for r in pol["spec"]["ingress"] for p in r.get("from") or []]
        self.assertIn({"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "dast"}},
                       "podSelector": {"matchLabels": {"app.kubernetes.io/name": "dom-dast"}}}, sources)

    def test_the_other_sites_carry_no_ingress_policy_to_update(self):
        # If one is added later, it must admit dast/dom-dast: this test is the reminder.
        for ns in ("showcase", "tillo", "rum-assets"):
            pols = [d for f in (ROOT / ns).glob("*.yml")
                    for d in yaml.safe_load_all(f.read_text()) if d and d.get("kind") == "NetworkPolicy"]
            self.assertEqual(pols, [], ns)


class Runtime(unittest.TestCase):
    def setUp(self):
        self.spec, self.job = cron()
        (self.zap,) = [c for c in self.job["template"]["spec"]["containers"] if c["name"] == "zap"]
        self.script = self.zap["args"][0]

    def test_the_dom_xss_rule_runs_and_no_rules_file_turns_it_off(self):
        # 40026 is on by default; a `-c rules.tsv` with `40026 IGNORE` is exactly what the
        # weekly scan writes, and copying it here would test nothing.
        self.assertNotIn("40026\\tIGNORE", self.script)
        (call,) = re.findall(r"zap-full-scan\.py[^\n]*", self.script)
        self.assertNotIn(" -c ", call)
        self.assertIn("zap-full-scan.py", self.script)

    def test_one_thread_so_only_one_browser_is_alive(self):
        self.assertIn("scanner.threadPerHost=1", self.script)

    def test_the_heap_follows_the_container_not_the_node(self):
        heap = re.search(r"-Xmx(\d+)([mg])", self.script)
        self.assertIsNotNone(heap)
        mib = int(heap[1]) * (1024 if heap[2] == "g" else 1)
        limit = self.zap["resources"]["limits"]["memory"]
        limit_mib = int(limit[:-2]) * (1024 if limit.endswith("Gi") else 1)
        self.assertLessEqual(mib, limit_mib * 3 // 4)

    def test_every_site_at_its_worst_case_fits_the_deadline(self):
        spider = int(re.search(r"zap-full-scan\.py .*-m (\d+)", self.script)[1])
        active = int(re.search(r"maxScanDurationInMins=(\d+)", self.script)[1])
        worst_min = len(OWN_CODE) * (spider + active + 2)
        self.assertLessEqual(worst_min * 60, self.job["activeDeadlineSeconds"])

    def test_a_missing_target_fails_before_any_scan(self):
        # The targets file holds `<name> <url>`; `scan <name> <url>` is discovery's stdout log.
        self.assertIn("awk -v n=\"$n\" '$1 == n {found=1} END {exit !found}' /targets/targets",
                      self.script)
        self.assertNotIn("^scan $n", self.script)
        self.assertLess(self.script.index("$1 == n {found=1}"), self.script.index("zap-full-scan.py"))
        self.assertIn('echo "dom: no target for $n"', self.script)
        self.assertLess(self.script.index("exit 1"), self.script.index("for name in $WANT"))

    def test_each_scan_waits_for_the_previous_zap_to_exit(self):
        # The proof run lost the third of four sites to this race (2026-12-05).
        wait = self.script.index("pgrep -f 'zap-[0-9.]*[.]jar'")
        self.assertLess(wait, self.script.index("zap-full-scan.py"))
        self.assertLess(self.script.index("for name in $WANT"), wait)

    def test_the_report_marker_is_the_importers_tool_name(self):
        self.assertIn("-----BEGIN DAST REPORT zap-dom $name-----", self.script)
        self.assertIn("-----END DAST REPORT zap-dom $name-----", self.script)

    def test_the_scanners_hold_no_token(self):
        self.assertEqual(self.job["template"]["spec"]["automountServiceAccountToken"], False)

    def test_it_runs_monthly_and_clear_of_the_weekly_scan(self):
        schedule = self.spec["schedule"].split()
        self.assertEqual(schedule[2:], ["1", "*", "*"])
        self.assertNotEqual(schedule[1], "3")


if __name__ == "__main__":
    unittest.main()
