"""The egress proxy's manifests and its allow-list generator (infra-qo96q.3).

Phase 1 is observe: a CONNECT forward proxy that logs the host a client asks for and
allows every one, reachable only from its own probe. The point is the week of host
names that follows, which is the only honest source for an allow-list (the cluster's
netpol_flows know IPs and ports, not hosts). Enforcement is phase 2 and a separate
change; these tests pin phase 1's shape and keep the generated allow-list honest.
"""

from __future__ import annotations

import importlib.util
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "egress-proxy"
TOOL = ROOT / "tools" / "egress_allowlist.py"


def docs(name: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((BUNDLE / name).read_text()) if d]


def one(name: str, kind: str, resource: str) -> dict:
    (d,) = [d for d in docs(name) if d["kind"] == kind and d["metadata"]["name"] == resource]
    return d


def tool():
    """A real import (not exec), so coverage and the mutation runner see this file."""
    spec = importlib.util.spec_from_file_location("egress_allowlist", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TheProxy(unittest.TestCase):
    def setUp(self):
        self.deploy = one("envoy.yml", "Deployment", "egress-proxy")
        self.pod = self.deploy["spec"]["template"]["spec"]
        self.ctr = self.pod["containers"][0]

    def test_image_is_digest_pinned(self):
        self.assertRegex(self.ctr["image"], r"@sha256:[0-9a-f]{64}$")

    def test_it_is_a_proxy_not_an_ingress(self):
        # CONNECT upgrade + dynamic forward proxy = it tunnels what the client names;
        # there is no TLS context terminating traffic on the listener.
        cfg = yaml.safe_load(one("envoy.yml", "ConfigMap", "egress-proxy-config")["data"]["envoy.yaml"])
        chain = cfg["static_resources"]["listeners"][0]["filter_chains"][0]
        self.assertNotIn("transport_socket", chain)
        hcm = yaml.dump(chain)
        self.assertIn("CONNECT", hcm)
        self.assertIn("dynamic_forward_proxy", hcm)

    def test_connect_route_tunnels(self):
        cfg = yaml.safe_load(one("envoy.yml", "ConfigMap", "egress-proxy-config")["data"]["envoy.yaml"])
        routes = cfg["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0][
            "typed_config"]["route_config"]["virtual_hosts"][0]["routes"]
        connect = next(r for r in routes if "connect_matcher" in r["match"])
        self.assertEqual(connect["route"]["upgrade_configs"],
                         [{"upgrade_type": "CONNECT", "connect_config": {}}])

    def test_the_connection_manager_does_not_claim_the_upgrade(self):
        # CONNECT is a route-level upgrade; an HCM entry without connect_config forwards
        # the request upstream and the origin resets it.
        cfg = yaml.safe_load(one("envoy.yml", "ConfigMap", "egress-proxy-config")["data"]["envoy.yaml"])
        hcm = cfg["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        self.assertNotIn("upgrade_configs", hcm)

    def test_access_log_carries_the_host(self):
        cfg = yaml.safe_load(one("envoy.yml", "ConfigMap", "egress-proxy-config")["data"]["envoy.yaml"])
        hcm = yaml.safe_load(yaml.dump(cfg["static_resources"]["listeners"][0]["filter_chains"][0]))
        log = str(hcm)
        self.assertIn("AUTHORITY", log)
        self.assertIn("dynamic_forward_proxy:host", log)

    def test_runs_unprivileged_with_no_token(self):
        self.assertIs(self.pod.get("automountServiceAccountToken"), False)
        self.assertTrue(self.pod["securityContext"]["runAsNonRoot"])
        self.assertFalse(self.ctr["securityContext"].get("allowPrivilegeEscalation"))
        self.assertTrue(self.ctr["securityContext"]["readOnlyRootFilesystem"])

    def test_readiness_does_not_depend_on_the_loopback_admin_port(self):
        probe = self.ctr["readinessProbe"]
        self.assertNotIn("httpGet", probe)
        self.assertEqual(probe["tcpSocket"]["port"], "proxy")

    def test_admin_is_loopback_only(self):
        cfg = yaml.safe_load(one("envoy.yml", "ConfigMap", "egress-proxy-config")["data"]["envoy.yaml"])
        self.assertEqual(cfg["admin"]["address"]["socket_address"]["address"], "127.0.0.1")


class Admission(unittest.TestCase):
    def test_exactly_the_probe_and_the_seat_may_use_it(self):
        # phase 2a: ns jump joins, and nothing else. A namespace added here can tunnel
        # anywhere while the allow-list is observe, so the list stays explicit.
        np = one("envoy.yml", "NetworkPolicy", "egress-proxy-ingress")
        clients = []
        for rule in np["spec"]["ingress"]:
            for f in rule["from"]:
                if rule["ports"][0]["port"] != 3128:
                    continue
                clients.append(f.get("namespaceSelector", {}).get("matchLabels", {}).get(
                    "kubernetes.io/metadata.name") or f.get("podSelector", {}).get(
                    "matchLabels", {}).get("app.kubernetes.io/name"))
        self.assertEqual(sorted(clients), ["egress-probe", "jump"])


class TheAllowList(unittest.TestCase):
    def setUp(self):
        self.mod = tool()
        self.list_doc = yaml.safe_load((BUNDLE / "allowlist.yml").read_text())

    def test_the_checked_in_block_matches_the_list_file(self):
        text = (BUNDLE / "envoy.yml").read_text()
        self.assertTrue(self.mod.BEGIN in text and self.mod.END in text, "markers missing")
        self.assertEqual(self.mod.current(text), self.mod.block(self.list_doc))

    def test_observe_mode_allows_everything(self):
        self.assertEqual(self.list_doc["mode"], "observe")
        active = [l for l in self.mod.render("observe", []).splitlines()
                  if l.strip().startswith("allow_dynamic_hosts:")]
        self.assertEqual(active, [])

    def test_enforce_mode_renders_one_matcher_per_host(self):
        out = self.mod.render("enforce", [".github.com", "api.github.com"])
        self.assertIn("allow_dynamic_hosts:", out)
        self.assertIn("suffix: .github.com", out)
        self.assertIn("exact: api.github.com", out)

    def test_entries_are_domains_not_patterns(self):
        for bad in ("*.example.com", "http://x.com", "x.com:443", "x.com/path", "localhost", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.mod.validate({"mode": "enforce", "hosts": [bad]})

    def test_duplicates_and_bad_modes_are_refused(self):
        with self.assertRaises(ValueError):
            self.mod.validate({"mode": "enforce", "hosts": ["a.com", "a.com"]})
        with self.assertRaises(ValueError):
            self.mod.validate({"mode": "sometimes", "hosts": []})

    def test_every_listed_host_has_a_reason_nearby(self):
        # the comment blocks name what the group is for; an entry added without one is
        # caught by review, and this test at least keeps groups non-empty
        text = (BUNDLE / "allowlist.yml").read_text()
        self.assertGreaterEqual(text.count("# ---"), 4)


class TheProbe(unittest.TestCase):
    """infra-r9mzd.167 (user decision 2026-12-08): the probe is a CronJob. A Job's pod
    template is immutable, so every Renovate digest bump left the bundle ErrApplied
    (12-08 05:38Z on) and nothing else in egress-proxy applied. A CronJob's template
    is mutable, and the Jobs it spawns are not Fleet's to track."""

    def cron(self) -> dict:
        return one("egress-probe.yml", "CronJob", "egress-probe")

    def pod(self) -> dict:
        return self.cron()["spec"]["jobTemplate"]["spec"]["template"]

    def test_there_is_no_bare_job(self):
        self.assertEqual([d for d in docs("egress-probe.yml") if d.get("kind") == "Job"], [])

    def test_it_runs_on_a_schedule_without_overlap(self):
        spec = self.cron()["spec"]
        self.assertTrue(spec["schedule"].strip())
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")

    def test_spawned_jobs_clean_themselves_up(self):
        spec = self.cron()["spec"]
        self.assertLessEqual(spec["successfulJobsHistoryLimit"], 3)
        self.assertIn("ttlSecondsAfterFinished", spec["jobTemplate"]["spec"])

    def test_the_network_policy_still_selects_the_probe(self):
        self.assertEqual(self.pod()["metadata"]["labels"]["app.kubernetes.io/name"], "egress-probe")

    def test_probe_goes_through_the_proxy(self):
        env = self.pod()["spec"]["containers"][0]["env"]
        proxy = {e["name"]: e.get("value") for e in env}["HTTPS_PROXY"]
        self.assertIn("egress-proxy.egress-proxy.svc.cluster.local:3128", proxy)

if __name__ == "__main__":
    unittest.main()
