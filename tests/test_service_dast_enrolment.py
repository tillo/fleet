"""Which apps the active in-cluster scan (service-dast) may attack, and that it can finish.

infra-7rog.31.28 (2026-12-04): discovery enumerated 79 apps, the egress fence let 2 through.
service-dast connects to the SERVICE, so it skips the WAF *and* the ingress SSO. Measured that
day with an unauthenticated GET at every Service:

  * safe to enrol: an app a stranger at the Service sees exactly as a stranger on the internet
    does -- it answers 401 (bearer/basic) or redirects to its OWN login, or it is a static or
    public site. Those are the egress rules below.
  * never enrolled: an app whose only gate is the ingress (oauth2-proxy or nginx basic auth)
    and that serves its full UI at the Service. Unauthenticated there, an active scan would be
    an ADMIN -- POSTing to every form it finds (VPN users, device builder, NVR, tracker...).
    Discovery drops them by default (EXCLUDED_APPS), so even a broad egress rule cannot.
  * a hosted tenant's app never gets a rule (and is never named here: this repo is public).

The run must also fit its deadline once every enrolled app takes its worst case.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

from tests.fleetlib import repo_root
from tests.test_service_dast_discovers_every_app import D, ing, svc

ROOT = Path(repo_root())

# The reviewed set (namespace, pod selector, port): changing it is a decision, made here.
ENROLLED = {
    ("backstage", (("app", "backstage"),), 7007),
    ("bussola", (("app", "bussola"),), 8080),
    # 401 without a bearer / basic credential
    ("evertrust-mcp", (("app", "horizon-mcp"),), 8080),
    ("evertrust-mcp", (("app", "stream-mcp"),), 8080),
    ("kustodyan-mcp", (("app", "kustodyan-mcp"),), 8080),
    ("joplin", (("app", "joplin-mcp"),), 8080),
    ("k8s-mcp", (("app", "k8s-mcp"),), 8080),
    ("monitoring", (("app.kubernetes.io/instance", "mdapi"), ("app.kubernetes.io/name", "vmalertmanager")), "web"),
    ("monitoring", (("app.kubernetes.io/instance", "pushgateway"), ("app.kubernetes.io/name", "vmauth")), 8427),
    ("litellm", (("app", "litellm"),), 4000),
    # their own login
    ("joplin", (("app", "joplin"),), 22300),
    ("paperless", (("app", "paperless"),), "http"),
    ("tv", (("app", "seerr"),), 5055),
    ("tv", (("app", "sftpgo"),), 8080),
    ("openobserve", (("app", "openobserve"),), 5080),
    ("cribl", (("app.kubernetes.io/instance", "logstream-leader"), ("app.kubernetes.io/name", "leader")), 9000),
    ("windmill", (("app.kubernetes.io/name", "windmill-app"),), 8000),
    ("monitoring", (("app", "grafana"),), 3000),
    # static or public sites
    ("stream", (("app", "ca-pub"),), "http"),
    ("rum-assets", (("app", "rum-assets"),), 8080),
    ("mac-rules", (("app", "lsrules"),), 8080),
    ("tillo", (("app", "tillo-pages"),), 8080),
    ("showcase", (("app", "showcase"),), 8080),
}

# Measured 2026-12-04: full UI, no login, at the Service; gated only at the ingress.
OPEN_AT_SERVICE = {"ovpn-admin.jump", "guacamole.jump", "backlog-ui.backlog", "esphome.esphome",
                   "frigate.frigate", "autobrr.tv", "appdaemon.appdaemon", "portal.portal",
                   "policy-reporter-ui.kyverno", "vmalert-mdapi.monitoring", "searxng.openwebui",
                   "pushgateway.monitoring"}


def docs(path):
    return [d for d in yaml.safe_load_all((ROOT / path).read_text()) if d]


def named(path, kind, name):
    (doc,) = [d for d in docs(path) if d["kind"] == kind and d["metadata"]["name"] == name]
    return doc


def enrolled_rules():
    """The egress rules of service-dast-egress that reach an app pod (not DNS, API, internet)."""
    pol = named("dast/netpol.yml", "NetworkPolicy", "service-dast-egress")
    out = []
    for rule in pol["spec"]["egress"]:
        peers = rule.get("to") or []
        if any("podSelector" in p and p.get("namespaceSelector", {}).get("matchLabels", {}).get(
                "kubernetes.io/metadata.name") not in (None, "kube-system") for p in peers):
            out.append(rule)
    return out


class Enrolment(unittest.TestCase):
    def test_the_enrolled_apps_are_exactly_the_reviewed_set(self):
        got = set()
        for rule in enrolled_rules():
            (peer,) = rule["to"]
            ns = peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
            sel = tuple(sorted(peer["podSelector"]["matchLabels"].items()))
            (port,) = rule["ports"]
            got.add((ns, sel, port["port"]))
        self.assertEqual(got, ENROLLED)

    def test_every_rule_pins_one_namespace_one_workload_and_its_port(self):
        pol = named("dast/netpol.yml", "NetworkPolicy", "service-dast-egress")
        for rule in pol["spec"]["egress"]:
            for peer in rule.get("to") or []:
                if "ipBlock" in peer:
                    continue
                self.assertIn("kubernetes.io/metadata.name", peer["namespaceSelector"].get("matchLabels", {}), rule)
                self.assertTrue(peer.get("podSelector", {}).get("matchLabels"), rule)
            for port in rule.get("ports") or []:
                self.assertIn("port", port, rule)

    def test_no_enrolled_namespace_is_excluded_by_discovery(self):
        for ns, _, _ in ENROLLED:
            self.assertNotIn(ns, D.EXCLUDED_NAMESPACES)

    def test_a_fenced_app_admits_the_scanner(self):
        pol = named("litellm/litellm-netpol.yml", "NetworkPolicy", "litellm-only-from-known-callers")
        peers = [p for r in pol["spec"]["ingress"] for p in r.get("from") or []]
        self.assertIn({"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "dast"}},
                       "podSelector": {"matchLabels": {"app.kubernetes.io/name": "service-dast"}}}, peers)


class OpenAtService(unittest.TestCase):
    def test_an_app_open_at_its_service_is_never_a_target(self):
        for app in OPEN_AT_SERVICE:
            name, ns = app.split(".", 1)
            self.assertIn(app, D.EXCLUDED_APPS)
            self.assertTrue(D.EXCLUDED_APPS[app].strip(), app)
            self.assertEqual(D.targets([ing(ns, name, {"number": 80})], [svc(ns, name, ("h", 80))]), [], app)

    def test_its_neighbours_still_are(self):
        got = D.targets([ing("monitoring", "vmalertmanager-mdapi", {"number": 9093})],
                        [svc("monitoring", "vmalertmanager-mdapi", ("web", 9093))])
        self.assertEqual([t.name for t in got], ["vmalertmanager-mdapi.monitoring"])

    def test_the_coverage_line_names_them_as_excluded(self):
        src = yaml.safe_load((ROOT / "dast/service-discover.yml").read_text())["data"]["service-discover.py"]
        self.assertIn("EXCLUDED_APPS", src.split("def run()", 1)[1])


class Runtime(unittest.TestCase):
    def setUp(self):
        cj = named("dast/service-cronjob.yml", "CronJob", "service-dast")
        self.job = cj["spec"]["jobTemplate"]["spec"]
        (self.zap,) = [c for c in self.job["template"]["spec"]["containers"] if c["name"] == "zap"]
        self.script = self.zap["args"][0]

    def test_zap_heap_follows_the_container_not_the_node(self):
        # zap.sh sizes -Xmx from the NODE's /proc/meminfo (OOMKilled twice in QA, infra-7rog.31.24).
        heap = re.search(r"-Xmx(\d+)([mg])", self.script)
        self.assertIsNotNone(heap)
        mib = int(heap[1]) * (1024 if heap[2] == "g" else 1)
        limit = self.zap["resources"]["limits"]["memory"]
        limit_mib = int(limit[:-2]) * (1024 if limit.endswith("Gi") else 1)
        self.assertLessEqual(mib, limit_mib * 3 // 4)

    def test_every_enrolled_app_at_its_worst_case_fits_the_deadline(self):
        spider = int(re.search(r"zap-full-scan\.py .*-m (\d+)", self.script)[1])
        active = int(re.search(r"maxScanDurationInMins=(\d+)", self.script)[1])
        worst_min = len(ENROLLED) * (spider + active + 2)  # +2: ZAP start-up and report
        self.assertLessEqual(worst_min * 60, self.job["activeDeadlineSeconds"])

    def test_zap_listens_on_a_fixed_port_outside_the_ephemeral_range(self):
        # Unpinned, zap-*-scan.py picks a random port in 32768-61000 and checks only that
        # nothing LISTENS there; nuclei shares the pod netns and holds outbound sockets in
        # that range, so 11 of 23 ZAP runs died "Address already in use" (2026-12-04).
        calls = re.findall(r"zap-(?:full|api)-scan\.py[^\n]*", self.script)
        self.assertEqual(len(calls), 2)
        for call in calls:
            port = re.search(r" -P (\S+)", call)
            self.assertIsNotNone(port, call)
            self.assertEqual(port[1], '"$ZAP_PORT"', call)
        port = int(re.search(r"ZAP_PORT=(\d+)", self.script)[1])
        self.assertLess(port, 32768)

    def test_each_scan_waits_for_the_previous_zap_to_exit(self):
        # shutdown is asynchronous, and the old JVM frees its port BEFORE it releases the
        # lock on /home/zap/.ZAP: a new ZAP started in that gap exits silently (stderr is
        # /dev/null) and the scan waits 10 min for nothing (2026-12-04, port2 run).
        loop = self.script.split("while read -r name url api", 1)[1]
        wait = loop.index("pgrep -f 'zap-[0-9.]*[.]jar'")
        self.assertLess(wait, loop.index("zap-api-scan.py"))
        self.assertLess(wait, loop.index("zap-full-scan.py"))
        self.assertNotIn("/dev/tcp/", loop)

    def test_no_active_rule_starts_a_browser(self):
        # 40026 (DOM XSS) starts one Firefox per scan thread; on litellm's UI they took the
        # container past 4Gi and the OOM kill lost every later target (2026-12-04). With
        # it off, the same scan peaked at 1074 MiB and started no Firefox.
        cfg = re.search(r"printf '([^']*)' > /zap/wrk/(\S+)", self.script)
        self.assertIsNotNone(cfg, "the scan writes a rules file")
        self.assertIn("40026\\tIGNORE", cfg[1])
        for call in re.findall(r"zap-(?:full|api)-scan\.py[^\n]*", self.script):
            self.assertIn(f" -c {cfg[2]} ", call, call)


if __name__ == "__main__":
    unittest.main()
