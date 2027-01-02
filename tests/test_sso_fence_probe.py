"""Every enforced SSO-app fence is proven daily: a connection from ns dast must TIME OUT.

infra-lu9ae (2026-12-25): the apps of infra-ckjqo serve their admin UI with no login at the
Service, so service-dast never attacks them (EXCLUDED_APPS in dast/service-discover.yml).
Once an app gets its enforcing `enforce.<app>` Calico policy, the exclusion alone proves
nothing; the daily sso-fence-probe CronJob asserts the inverse: a TCP connect from ns dast
to the app's Service must time out. That catches a revert and a selector that drifts after
a chart bump (the policy then selects nothing and the connect succeeds).

What breaks the promise if it regresses:
  * only a TIMEOUT is a pass. A connect is a breach; refused, NXDOMAIN or any other error is
    inconclusive (no endpoints, Service renamed), and both fail the run;
  * a probe pod that cannot connect anywhere would pass every app, so a control target
    (rke2-ingress-nginx :443) must CONNECT, through the same any-pod egress rule, or the run fails as blind;
  * the probe's egress reaches any pod on any TCP port: only the app's own ingress policy may
    decide the outcome, so a pod relabelled by a chart bump cannot hide behind our egress;
  * the probed set is exactly the ckjqo apps whose enforce policy is in git: an app enforced
    without a probe fails CI, and so does a probe of an app that is still learn-only;
  * a probed app stays excluded from the active scan; the fence is proof, not permission.
"""

from __future__ import annotations

import socket
import types
import unittest
from pathlib import Path
from unittest import mock

import yaml

from tests.fleetlib import repo_root
from tests.test_service_dast_discovers_every_app import D

ROOT = Path(repo_root())
CONFIGMAP = ROOT / "dast" / "sso-fence-probe.yml"

# The infra-ckjqo apps: Service "<svc>.<ns>" -> the Calico selector its pods carry.
CKJQO_APPS = {
    "guacamole.jump": 'app == "guacamole"',
    "backlog-ui.backlog": 'app == "beads-app"',
    "esphome.esphome": 'app == "esphome"',
    "frigate.frigate": 'app == "frigate"',
    "autobrr.tv": 'app == "autobrr"',
    "appdaemon.appdaemon": 'app == "appdaemon"',
    "portal.portal": 'app == "portal"',
    "searxng.openwebui": 'app == "searxng"',
    "openwebui.openwebui": 'app == "openwebui"',
    "vmalert-mdapi.monitoring": 'app.kubernetes.io/name == "vmalert" && app.kubernetes.io/instance == "mdapi"',
    "pushgateway.monitoring": 'app.kubernetes.io/name == "prometheus-pushgateway"'
                              ' && app.kubernetes.io/instance == "pushgateway"',
    "policy-reporter-ui.kyverno": 'app.kubernetes.io/name == "policy-reporter-ui"'
                                  ' && app.kubernetes.io/instance == "policy-reporter"',
}


def _guard(*_a, **_k):
    raise AssertionError("sso-fence-probe.py reached the network in a test")


def load() -> types.ModuleType:
    doc = next(d for d in yaml.safe_load_all(CONFIGMAP.read_text()) if d and d["kind"] == "ConfigMap")
    mod = types.ModuleType("sso_fence_probe")
    exec(compile(doc["data"]["sso-fence-probe.py"], "sso-fence-probe.py", "exec"), mod.__dict__)
    mod.socket = types.SimpleNamespace(create_connection=_guard)
    return mod


P = load()


def docs(path: Path):
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def enforced_apps() -> set[str]:
    """The ckjqo apps whose pods an enforcing (last rule Deny) Calico ingress policy selects."""
    found = set()
    for path in ROOT.rglob("*.y*ml"):
        if ".git" in path.parts or "tests" in path.parts:
            continue
        text = path.read_text(errors="replace")
        if "name: enforce." not in text:
            continue
        try:
            items = [d for d in yaml.safe_load_all(text) if d]
        except yaml.YAMLError:
            continue
        for d in items:
            if not isinstance(d, dict) or d.get("apiVersion") != "crd.projectcalico.org/v1" \
                    or d.get("kind") != "NetworkPolicy" or not d["metadata"]["name"].startswith("enforce."):
                continue
            rules = d["spec"].get("ingress") or []
            if not rules or rules[-1] != {"action": "Deny"}:
                continue
            for app, selector in CKJQO_APPS.items():
                if app.split(".", 1)[1] == d["metadata"]["namespace"] and d["spec"]["selector"] == selector:
                    found.add(app)
    return found


def outcomes(table):
    """A fake create_connection: address -> 'connect' or an exception to raise."""
    def connect(address, timeout):
        result = table[f"{address[0]}:{address[1]}"]
        if result == "connect":
            return mock.MagicMock()
        raise result
    return connect


def addr(app):
    name, ns = app.split(".", 1)
    return f"{name}.{ns}.svc.cluster.local:{P.PROBES[app]}"


CONTROL = f"{P.CONTROL[0]}:{P.CONTROL[1]}"


def run_with(table):
    with mock.patch.object(P.socket, "create_connection", outcomes(table), create=True), \
            mock.patch("builtins.print") as out:
        code = P.run()
    return code, "\n".join(str(c.args[0]) for c in out.call_args_list)


def every_app(result):
    return {addr(app): result for app in P.PROBES}


class Verdict(unittest.TestCase):
    def test_every_app_timing_out_with_the_control_up_passes(self):
        code, log = run_with({**every_app(socket.timeout()), CONTROL: "connect"})
        self.assertEqual(code, 0, log)
        for app in P.PROBES:
            self.assertIn(f"fenced {app}", log)

    def test_a_connect_is_a_breach(self):
        app = sorted(P.PROBES)[0]
        code, log = run_with({**every_app(socket.timeout()), addr(app): "connect", CONTROL: "connect"})
        self.assertEqual(code, 1)
        self.assertIn(f"OPEN {app}", log)

    def test_refused_or_unresolvable_is_inconclusive_and_fails(self):
        app = sorted(P.PROBES)[0]
        for err in (ConnectionRefusedError(111, "refused"), socket.gaierror(-2, "Name does not resolve")):
            with self.subTest(err=err):
                code, log = run_with({**every_app(socket.timeout()), addr(app): err, CONTROL: "connect"})
                self.assertEqual(code, 1)
                self.assertIn(f"inconclusive {app}", log)

    def test_a_probe_that_reaches_nothing_is_blind_not_green(self):
        for err in (socket.timeout(), ConnectionRefusedError(111, "refused")):
            with self.subTest(err=err):
                code, log = run_with({**every_app(socket.timeout()), CONTROL: err})
                self.assertEqual(code, 1)
                self.assertIn("blind", log)

    def test_the_timeout_is_long_enough_to_mean_a_drop(self):
        self.assertGreaterEqual(P.TIMEOUT, 5)


class ProbedSet(unittest.TestCase):
    def test_exactly_the_enforced_ckjqo_apps_are_probed(self):
        self.assertEqual(set(P.PROBES), enforced_apps())

    def test_a_probed_app_is_still_never_scanned(self):
        for app in P.PROBES:
            self.assertIn(app, D.EXCLUDED_APPS, app)

    def test_probes_only_ckjqo_apps(self):
        self.assertLessEqual(set(P.PROBES), set(CKJQO_APPS))


class Manifests(unittest.TestCase):
    def setUp(self):
        self.items = {(d["kind"], d["metadata"]["name"]): d for d in docs(CONFIGMAP)}
        self.cj = self.items[("CronJob", "sso-fence-probe")]
        self.pod = self.cj["spec"]["jobTemplate"]["spec"]["template"]
        self.pol = self.items[("NetworkPolicy", "sso-fence-probe-egress")]

    def test_the_pod_holds_no_credential(self):
        spec = self.pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertNotIn("serviceAccountName", spec)

    def test_it_runs_the_script_isolated(self):
        (c,) = self.pod["spec"]["containers"]
        self.assertEqual(c["command"], ["python3", "-I", "/probe/sso-fence-probe.py"])

    def test_the_egress_policy_selects_the_probe_pod(self):
        self.assertEqual(self.pol["metadata"]["namespace"], "dast")
        self.assertEqual(self.pol["spec"]["podSelector"]["matchLabels"],
                         {"app.kubernetes.io/name": self.pod["metadata"]["labels"]["app.kubernetes.io/name"]})
        self.assertEqual(self.pol["spec"]["policyTypes"], ["Egress"])

    def test_egress_is_dns_plus_any_pod_tcp_and_never_off_cluster(self):
        rules = self.pol["spec"]["egress"]
        self.assertFalse([p for r in rules for p in r["to"] if "ipBlock" in p])
        self.assertIn({"to": [{"namespaceSelector": {}}], "ports": [{"protocol": "TCP"}]}, rules)


class Control(unittest.TestCase):
    """The control must be the edge that is actually serving. ingress-expose kept its
    Service after rke2-ingress-nginx went to 0 pods (c3f04f7a, 12-28), and every run
    since was blind."""

    def gateway(self):
        docs = yaml.safe_load_all((ROOT / "eg-edge" / "edge.yml").read_text())
        (gw,) = [d for d in docs if d and d.get("kind") == "Gateway" and d["metadata"]["name"] == "edge"]
        return gw

    def test_the_control_is_the_eg_edge_gateway_service(self):
        md = self.gateway()["metadata"]
        self.assertEqual(P.CONTROL[0], f"{md['name']}.{md['namespace']}.svc.cluster.local")

    def test_the_control_port_is_a_gateway_listener(self):
        ports = {lst["port"] for lst in self.gateway()["spec"]["listeners"]}
        self.assertIn(P.CONTROL[1], ports)


if __name__ == "__main__":
    unittest.main()
