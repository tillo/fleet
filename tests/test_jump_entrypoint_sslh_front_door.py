"""Step 6 of the jump entrypoint picks the sslh front door the installed sslh can run.

infra-az8.62: Debian's sslh 2.1.4 sends tls to ingress-expose with no PROXY header, so
nginx logs every public client of the .62 front door under the seat pod's IP. The
jump-bastion image now builds an sslh that can send PROXY v2, and step 6 points its tls
target at edge-pp-nginx (which REQUIRES the header) with `proxyprotocol: 2`.

The two halves land in separate repos, in either order, so step 6 must pick by what the
running sslh reports (`sslh -V` lists HAVE_PROXYPROTOCOL), never by assumption:
edge-pp-nginx refuses a connection without the header, and 2.1.4 exits on the setting.
These tests run step 6 for real under bash, with a stand-in `sslh` that records how it
was exec'd.
"""

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import fleetlib

CM = "jump/jump-entrypoint-cm.yml"
BASTION = "jump/bastion.yml"
START_MARK = "# 6. sslh front door"

# The stand-in prints its -V text (MODE file) and records every other invocation.
FAKE_SSLH = """#!/bin/bash
d="$(dirname "$0")"
if [ "$1" = "-V" ]; then cat "$d/version"; exit 0; fi
if [ "$1" = "-F" ] && grep -q 'proxyprotocol: true' "$2"; then
  cp "$2" "$d/pp_config"; echo started > "$d/pp_started"; exit 0
fi
printf '%s\\n' "$@" > "$d/argv"
if [ "$1" = "-F" ]; then cp "$2" "$d/config"; fi
"""

V214 = "sslh-fork v2.1.4\nENABLE_REGEX\nLIBCONFIG\nHAVE_LIBWRAP\nHAVE_LIBCAP\n"
V232 = "sslh-fork 2.3.2\nENABLE_REGEX\nLIBCONFIG\nHAVE_LANDLOCK\nHAVE_PROXYPROTOCOL\nHAVE_LIBCAP\n"


def entrypoint():
    return fleetlib.load_docs(CM)[0]["data"]["entrypoint.sh"]


def defaults_block(text):
    """The knob defaults at the top of the script, which step 6 reads."""
    return "\n".join(line for line in text.splitlines() if line.startswith(("TLS_BACKEND=", "SSLH_")))


def run_step6(version, env=None):
    """Run the defaults + step 6 with a stand-in sslh; return (argv, config, log)."""
    text = entrypoint()
    step6 = text[text.index(START_MARK):]
    with tempfile.TemporaryDirectory() as tmp:
        bindir = Path(tmp)
        (bindir / "sslh").write_text(FAKE_SSLH)
        (bindir / "sslh").chmod(0o755)
        (bindir / "version").write_text(version)
        script = "set -euo pipefail\nlog() { echo \"[jump-entrypoint] $*\"; }\n"
        script += defaults_block(text) + "\n" + step6
        run_env = {"PATH": f"{bindir}:/usr/bin:/bin", "SSLH_CONFIG": str(bindir / "sslh.cfg"),
                   "SSLH_PP_CONFIG": str(bindir / "sslh-pp.cfg"), **(env or {})}
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                           timeout=30, env=run_env, check=False)
        if r.returncode != 0:
            raise AssertionError(f"step 6 failed: {r.stderr}")
        argv = (bindir / "argv").read_text().splitlines()
        config = (bindir / "config").read_text() if (bindir / "config").exists() else None
        for _ in range(50):  # the PROXY listener starts in the background
            if (bindir / "pp_started").exists() or not config:
                break
            time.sleep(0.1)
        pp = (bindir / "pp_config").read_text() if (bindir / "pp_config").exists() else None
        return argv, config, r.stdout, pp


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class SslhFrontDoor(unittest.TestCase):
    def test_an_sslh_with_proxyprotocol_sends_tls_to_edge_pp_nginx_with_pp2(self):
        argv, config, log, _pp = run_step6(V232, {"SSLH_PORT": "4443"})
        self.assertEqual(argv[0], "-F")
        self.assertIn('listen: ( { host: "0.0.0.0"; port: "4443"; } );', config)
        self.assertIn('{ name: "ssh"; host: "127.0.0.1"; port: "22"; },', config)
        self.assertIn('{ name: "tls"; host: "edge-pp-nginx-controller.kube-system.svc.cluster.local";'
                      ' port: "443"; proxyprotocol: 2; }', config)
        self.assertIn("foreground: true;", config)
        self.assertIn("timeout: 2;", config)
        self.assertIn("tls->edge-pp-nginx-controller.kube-system.svc.cluster.local:443 PROXY v2", log)

    def test_the_pp_backend_can_be_overridden(self):
        _argv, config, _log, _pp = run_step6(V232, {"SSLH_PP_BACKEND": "pp.example:8443"})
        self.assertIn('{ name: "tls"; host: "pp.example"; port: "8443"; proxyprotocol: 2; }', config)

    def test_an_sslh_without_it_sends_plain_tls_to_the_envoy_edge(self):
        # infra-ux82x: ingress-expose (.191) is only the rollback path of the switched-off
        # rke2-ingress-nginx and answers nothing; the Envoy edge takes plain TLS.
        argv, config, _log, _pp = run_step6(V214, {"SSLH_PORT": "4443"})
        self.assertIsNone(config)
        self.assertEqual(argv, ["--foreground", "--listen", "0.0.0.0:4443", "--ssh", "127.0.0.1:22",
                                "--tls", "edge.eg-edge.svc.cluster.local:443",
                                "--timeout", "2", "--on-timeout", "ssh"])

    def test_the_deployment_leaves_the_tls_fallback_to_the_entrypoint(self):
        # One decision in one place: an env override on the pod outlived the target it named.
        (deploy,) = [d for d in fleetlib.load_docs("jump/bastion.yml") if d.get("kind") == "Deployment"]
        for c in deploy["spec"]["template"]["spec"]["containers"]:
            names = {e["name"] for e in c.get("env", [])}
            self.assertNotIn("TLS_BACKEND", names, c["name"])


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class ProxyListenerForTheRouter(unittest.TestCase):
    """bpi-r4's haproxy prepends PROXY v2 on WAN .52 (infra-az8.62, user decision
    2026-12-28), because kube-vip + ETP Cluster SNAT the client away before sslh.
    That needs a SECOND sslh: protocols are global per sslh, and a PROXY listener
    expects a header on every connection, so plain LAN clients of 4443 keep theirs."""

    def test_an_sslh_with_proxyprotocol_also_starts_a_proxy_only_listener(self):
        _argv, _config, log, pp = run_step6(V232, {"SSLH_PP_PORT": "4444"})
        self.assertIsNotNone(pp, log)
        self.assertIn('listen: ( { host: "0.0.0.0"; port: "4444"; proxyprotocol: true; } );', pp)
        # ssh: strip the header (sshd cannot read it), sslh logs the real client.
        self.assertIn('{ name: "ssh"; host: "127.0.0.1"; port: "22"; proxyprotocol: 0; },', pp)
        # tls: no proxyprotocol key = the router's header is passed through untouched.
        self.assertIn('{ name: "tls"; host: "edge-pp-nginx-controller.kube-system.svc.cluster.local";'
                      ' port: "443"; }', pp)
        self.assertIn("PROXY listener on 0.0.0.0:4444", log)

    def test_the_plain_front_door_is_still_pid1(self):
        argv, _config, _log, _pp = run_step6(V232)
        self.assertEqual(argv[0], "-F")

    def test_an_old_sslh_starts_no_proxy_listener(self):
        _argv, _config, _log, pp = run_step6(V214)
        self.assertIsNone(pp)

    def test_the_proxy_port_has_its_own_service_fenced_to_the_router(self):
        # A PROXY listener believes any header it is sent, so only bpi-r4 may reach it.
        # Own Service: loadBalancerSourceRanges is checked by kube-proxy on the LB IP
        # before the SNAT, which fences LAN and cluster alike; no NodePort, because a
        # NodePort on every node IP would bypass that check (infra-az8.63).
        docs = [d for d in fleetlib.load_docs(BASTION) if d and d.get("kind") == "Service"]
        pp = next(d for d in docs if d["metadata"]["name"] == "jump-pp")["spec"]
        self.assertEqual(pp["type"], "LoadBalancer")
        self.assertEqual(pp["loadBalancerIP"], "192.168.1.56")
        self.assertEqual(pp["loadBalancerSourceRanges"], ["192.168.1.254/32"])
        self.assertIs(pp["allocateLoadBalancerNodePorts"], False)
        self.assertEqual(pp["externalTrafficPolicy"], "Cluster")
        self.assertEqual(pp["selector"], {"app": "jump-bastion"})
        self.assertEqual([(p["port"], p["targetPort"], p["protocol"]) for p in pp["ports"]],
                         [(443, 4444, "TCP")])

    def test_svc_jump_itself_gains_no_proxy_port(self):
        jump = next(d for d in fleetlib.load_docs(BASTION)
                    if d and d.get("kind") == "Service" and d["metadata"]["name"] == "jump")
        self.assertNotIn(4444, [p["targetPort"] for p in jump["spec"]["ports"]])


class JumpServiceStaysReachable(unittest.TestCase):
    def test_svc_jump_uses_externaltrafficpolicy_cluster(self):
        # kube-vip announces .62 from its leader node only. Local made the front door
        # unreachable whenever the seat pod ran elsewhere (2026-12-27).
        svc = next(d for d in fleetlib.load_docs(BASTION)
                   if d and d.get("kind") == "Service" and d["metadata"]["name"] == "jump")
        self.assertEqual(svc["spec"]["externalTrafficPolicy"], "Cluster")


if __name__ == "__main__":
    unittest.main()
