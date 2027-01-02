"""CI jobs in gitlab-ci-jobs reach the Windmill API in-cluster, before the internal Deny.

Since 2026-12-28 windmill.mdapi.ch resolves to the eg-edge VIP for LAN clients, and the
edge WAF (Coraza) 403s the portal deploy's JSON POST to /api/w/mdapi/variables/update/
(it parses the body as urlencoded; 'database(' scores as SQLi). mdapi/portal
deploy_catalogue.py therefore calls http://windmill-app.windmill.svc.cluster.local:8000,
and the job policy has to allow exactly that, ahead of its Log/Deny on the pod and
service CIDRs (Calico evaluates rules in order).
"""
import pathlib
import unittest

import yaml

POLICY = pathlib.Path(__file__).resolve().parents[1] / "netpol-gitlab-ci-jobs/ci-jobs-netpol-enforce.yml"


def egress():
    docs = [d for d in yaml.safe_load_all(POLICY.read_text()) if d]
    (pol,) = [d for d in docs if d["metadata"]["name"] == "enforce.gitlab-ci-jobs"]
    return pol["spec"]["egress"]


def is_windmill_allow(rule):
    dst = rule.get("destination") or {}
    return (rule.get("action") == "Allow" and rule.get("protocol") == "TCP"
            and dst.get("namespaceSelector") == 'kubernetes.io/metadata.name == "windmill"'
            and dst.get("selector") == 'app.kubernetes.io/name == "windmill-app"'
            and dst.get("ports") == [8000])


class CiJobsReachWindmill(unittest.TestCase):
    def test_windmill_app_8000_is_allowed_before_the_internal_deny(self):
        rules = egress()
        allow = [i for i, r in enumerate(rules) if is_windmill_allow(r)]
        deny = [i for i, r in enumerate(rules)
                if r.get("action") == "Deny" and "10.52.0.0/16" in ((r.get("destination") or {}).get("nets") or [])]
        self.assertEqual(len(allow), 1, "exactly one windmill-app:8000 Allow")
        self.assertTrue(deny and allow[0] < deny[0], "the Allow must precede the internal Deny")


if __name__ == "__main__":
    unittest.main()
