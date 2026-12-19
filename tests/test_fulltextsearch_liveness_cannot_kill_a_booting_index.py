"""The full-text-search Elasticsearch must not be killed while it is still recovering.

The incident this encodes (O2 FilesSearchUnavailable on nextcloud-aio-fulltextsearch,
infra-b8jj4, 12-09 09:11Z .. 12-10 13:38Z): 36 alert episodes in one day and 254 pods
created under one ReplicaSet. Each was a cold start on an RWO Elasticsearch volume, and
the container had no startupProbe — only exec `/healthcheck.sh` with initialDelaySeconds
60, periodSeconds 10, failureThreshold 5. That budget is 110 s.

During the storm ES needed longer than 110 s to answer. The pod's own log shows the
cluster-state write taking 12.2 s and `_cluster/health` returning 503 ("at least one
primary shard for the index [.security-7] is unavailable") 33 s after the JVM started;
kubelet then fired `Killing: Container nextcloud-aio-fulltextsearch failed liveness
probe, will be restarted` 385 times in 30 h. Every kill discarded a recovery in progress,
so the next boot started over, and the loop only ended when the pod finally landed on a
node where recovery fitted inside the budget (12-10 13:34 on qua).

The trigger for the storm was not the probe: nextcloud fulltextsearch was deliberately
demoted to PriorityClass mdapi-low on 12-09 09:10 (fleet !3630, infra-r9mzd.169), so
during the 12-09/12-10 memory squeeze it was preempted repeatedly on quo (`Preempted by
pod ...`, 254 pod creations). That is the design. What is NOT the design is that each of
those preemptions turned a 2-4 min recovery into a restart loop.

So: a startupProbe owns the boot, with a budget at least as long as a recovery measured
here, and liveness starts only once ES has answered.
"""

import unittest

import fleetlib

# Both tenants run the same chart and patch; the defect is the probe, not the tenant.
MANIFESTS = (
    "nextcloud/nextcloud/kustomize/nextcloud-aio-fulltextsearch-deployment.yaml",
    "envuassu/nextcloud/kustomize/nextcloud-aio-fulltextsearch-deployment.yaml",
)
NAME = "nextcloud-aio-fulltextsearch"
# Measured 12-09/12-10: pods that did become Ready needed 1-9 min from kube_pod_start_time
# (swq7x 9, fb98n 9, zwtd6 7, hv26w 5, q6mzh 46 with 8 restarts -- a loop, not a boot).
# 600 s covers the worst single boot with margin; a genuinely wedged ES is still restarted.
MIN_STARTUP_BUDGET_S = 600


def budget(probe: dict) -> int:
    return (probe.get("initialDelaySeconds", 0)
            + probe.get("periodSeconds", 10) * probe.get("failureThreshold", 3))


def containers() -> list[tuple[str, dict]]:
    found = []
    for rel in MANIFESTS:
        docs = [d for d in fleetlib.load_docs(rel)
                if isinstance(d, dict) and d.get("kind") == "Deployment"
                and d["metadata"]["name"] == NAME]
        assert len(docs) == 1, f"{rel}: expected one {NAME} Deployment, found {len(docs)}"
        cs = [c for c in docs[0]["spec"]["template"]["spec"]["containers"]
              if c["name"] == NAME]
        assert len(cs) == 1, f"{rel}: expected one {NAME} container, found {len(cs)}"
        found.append((rel, cs[0]))
    return found


class FulltextsearchProbes(unittest.TestCase):
    def test_a_startup_probe_owns_the_boot(self):
        for rel, c in containers():
            with self.subTest(manifest=rel):
                sp = c.get("startupProbe")
                self.assertIsNotNone(
                    sp, "no startupProbe: liveness kills ES while it recovers its shards")
                self.assertGreaterEqual(
                    budget(sp), MIN_STARTUP_BUDGET_S,
                    f"startup budget {budget(sp)} s < {MIN_STARTUP_BUDGET_S} s measured")

    def test_the_startup_probe_cannot_kill_a_recovering_index_quickly(self):
        # A non-zero initialDelay would subtract from the budget kubelet actually allows.
        for rel, c in containers():
            with self.subTest(manifest=rel):
                self.assertEqual(c["startupProbe"].get("initialDelaySeconds", 0), 0)


if __name__ == "__main__":
    unittest.main()
