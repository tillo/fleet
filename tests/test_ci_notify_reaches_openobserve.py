"""CI failure notifications reach OpenObserve through the openobserve-0 fence.

ci-templates notify.yml (.notify-failure) posts a CiPipelineFailed incident event
straight to http://openobserve.openobserve.svc.cluster.local:5080 from the runner pod
in gitlab-ci-jobs. The job only runs when a protected-ref pipeline fails, so the
learn window (2026-12-16 -> 12-26) never saw it, and enforce.openobserve dropped it:
mdapi/threadfin job 317078, 2027-01-01 00:11Z, "o2 incident shadow failed (curl exit 28)",
with 7 Log rows in netpol_flows from the runner pod to openobserve-0 (infra-k1h9o).

The allow is scoped to runner pods of projects under the mdapi root namespace (the
runner labels every job pod with project.runner.gitlab.com/root-namespace); the token is
a protected, environment-scoped group variable, so the network rule is not the only gate.
"""

import unittest

import fleetlib

RUNNER_NS = "gitlab-ci-jobs"
RUNNER_SELECTOR = 'project.runner.gitlab.com/root-namespace == "mdapi"'


def openobserve_fence():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if (isinstance(doc, dict) and doc.get("kind") == "NetworkPolicy"
                    and (doc.get("metadata") or {}).get("name") == "enforce.openobserve"):
                return doc
    raise AssertionError("enforce.openobserve not found")


def admits(rule, namespace, selector, port):
    src = rule.get("source") or {}
    ports = (rule.get("destination") or {}).get("ports") or []
    return (rule.get("action") == "Allow" and rule.get("protocol") == "TCP"
            and src.get("namespaceSelector") == f'kubernetes.io/metadata.name == "{namespace}"'
            and src.get("selector") == selector and port in ports)


class CiNotifyReachesOpenobserveTest(unittest.TestCase):
    def test_mdapi_runner_pods_may_post_incident_events(self):
        rules = openobserve_fence()["spec"]["ingress"]
        self.assertTrue(any(admits(r, RUNNER_NS, RUNNER_SELECTOR, 5080) for r in rules),
                        "no Allow for mdapi CI runner pods on :5080")

    def test_the_runner_allow_sits_before_log_and_deny(self):
        rules = openobserve_fence()["spec"]["ingress"]
        idx = next(i for i, r in enumerate(rules) if admits(r, RUNNER_NS, RUNNER_SELECTOR, 5080))
        self.assertLess(idx, rules.index({"action": "Log"}))

    def test_no_other_runner_pod_is_admitted(self):
        rules = openobserve_fence()["spec"]["ingress"]
        wide = [r for r in rules if (r.get("source") or {}).get("namespaceSelector")
                == f'kubernetes.io/metadata.name == "{RUNNER_NS}"'
                and (r.get("source") or {}).get("selector") != RUNNER_SELECTOR]
        self.assertEqual(wide, [])


if __name__ == "__main__":
    unittest.main()
