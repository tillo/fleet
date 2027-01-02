"""docker-mailserver's liveness probe rides out a short node stall (infra-r9mzd.263).

On 2026-12-26 node qua stalled twice (16:28-16:38 and 23:08-23:51: its own
node-exporter unreachable, procs_blocked 24-30, NotReady 23:47-23:51). The chart's
liveness probe (exec, timeoutSeconds 5, periodSeconds 30, failureThreshold 3) timed
out in each stall, so kubelet killed the container (exit 137) 4 times in 18 h. A
DMS restart takes ~2 min, so every stall cost mail a restart on top of the stall.

Liveness must only restart a Dovecot/Postfix that is really dead (infra-1ts0d),
which a slow node is not. Readiness stays fast: it only takes the pod out of the
Service and kills nothing.
"""

from __future__ import annotations

import unittest

from tests.fleetlib import load_docs

PROBES = "mail/docker-mailserver/kustomize/deployment-probes.yaml"
MIN_EXEC_TIMEOUT_S = 15
MIN_FAILING_WINDOW_S = 180
CHART_PERIOD_S = 30


def probe(kind: str) -> dict:
    (deploy,) = load_docs(PROBES)
    (container,) = deploy["spec"]["template"]["spec"]["containers"]
    return container[kind]


class LivenessSurvivesANodeStall(unittest.TestCase):
    def test_exec_timeout_outlasts_a_stalled_fork(self):
        self.assertGreaterEqual(probe("livenessProbe").get("timeoutSeconds", 1), MIN_EXEC_TIMEOUT_S)

    def test_kill_needs_three_minutes_of_failures(self):
        live = probe("livenessProbe")
        window = live.get("periodSeconds", CHART_PERIOD_S) * live.get("failureThreshold", 3)
        self.assertGreaterEqual(window, MIN_FAILING_WINDOW_S)

    def test_readiness_still_reacts_fast(self):
        self.assertNotIn("failureThreshold", probe("readinessProbe"))
        self.assertNotIn("timeoutSeconds", probe("readinessProbe"))

    def test_liveness_still_checks_dovecot(self):
        self.assertIn("doveadm service status", probe("livenessProbe")["exec"]["command"][-1])


if __name__ == "__main__":
    unittest.main()
