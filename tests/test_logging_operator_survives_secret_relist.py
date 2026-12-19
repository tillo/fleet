"""The rancher-logging operator must have room to re-list every Secret in the cluster.

logging-operator 4.10 runs a cluster-wide Secret informer (ClusterRole rancher-logging:
list/watch secrets), and controller-runtime caches all of them. Measured 2026-12-04:
4,612 Secrets / 320 MiB, of which 3,781 / 316 MiB are Helm release secrets (infra-dghdy).
Steady-state RSS is ~410 MiB. Whenever the apiserver drops its watches (node or rke2
restart, upgrade) the operator re-LISTs every informer while the old cache is still live,
and RSS hit the 1Gi limit: max 1019 MiB, 46 restarts in 7 days (O2 "PodOOMKilledRepeated
on rancher-logging", infra-1mn75 / infra-r9mzd.114).

So: the limit leaves at least 2x the steady state plus a full re-list, GOMEMLIMIT makes
the Go GC collect hard before the kernel kills the container, and the request covers the
measured steady state so the scheduler does not overcommit it.
"""

import unittest

import yaml

import fleetlib

ADDON = "monitoring-logging/addon.yml"
MIB = {"Mi": 1, "Gi": 1024}

STEADY_STATE_MIB = 410   # measured RSS between disruptions, 2026-11-27..12-04
OBSERVED_PEAK_MIB = 1019  # truncated by the old 1Gi limit, so a lower bound


def operator_values() -> dict:
    addon = next(d for d in fleetlib.load_docs(ADDON)
                 if d.get("kind") == "Addon" and d["metadata"]["name"] == "rancher-logging")
    return yaml.safe_load(addon["spec"]["valuesContent"])


def mib(quantity: str) -> int:
    return int(quantity[:-2]) * MIB[quantity[-2:]]


class LoggingOperatorSurvivesSecretRelist(unittest.TestCase):
    def test_limit_exceeds_observed_peak_with_headroom(self):
        limit = mib(operator_values()["resources"]["limits"]["memory"])
        # old cache still live + a full re-list on top of it
        self.assertGreaterEqual(limit, STEADY_STATE_MIB + OBSERVED_PEAK_MIB)

    def test_request_covers_steady_state(self):
        request = mib(operator_values()["resources"]["requests"]["memory"])
        self.assertGreaterEqual(request, STEADY_STATE_MIB)

    def test_gomemlimit_below_limit(self):
        values = operator_values()
        env = {e["name"]: e["value"] for e in values.get("env", [])}
        self.assertIn("GOMEMLIMIT", env)
        soft = mib(env["GOMEMLIMIT"].replace("MiB", "Mi").replace("GiB", "Gi"))
        hard = mib(values["resources"]["limits"]["memory"])
        self.assertLess(soft, hard)
        self.assertGreaterEqual(soft, 0.75 * hard)
        self.assertLessEqual(soft, 0.9 * hard)


if __name__ == "__main__":
    unittest.main()
