"""Every gitlab-runner-builder runner labels its job pods cpu-throttle-exempt.

A build job saturates its cpu_limit by design (a parallel make), so CFS throttling there is
the limit working, not a fault. fullbuild and fullbuild-mr carried the exemption label from
the start; spot-fallback did not, and its job pods kept raising ContainerCpuThrottling on
container `build` (o2 row infra-sqocr, 6 days on 2026-12-07: 116 of the namespace's runner
pods over 3 days had no label).

The rule is about job PODS, so it binds every Kubernetes-executor runner (the chart's
default when `executor` is not set). The Hetzner `spot` runner (docker-autoscaler,
infra-22b4a.8) runs its jobs on autoscaled servers outside the cluster: no pod to label,
and it must not grow a [runners.kubernetes] table either.
"""

import re
import unittest

from tests.fleetlib import repo_root

LABEL = '"monitoring.mdapi.ch/cpu-throttle-exempt" = "true"'


def executor(text):
    m = re.search(r'^\s*executor\s*=\s*"([^"]+)"', text, re.M)
    return m.group(1) if m else "kubernetes"


class BuilderRunnersAreThrottleExempt(unittest.TestCase):
    def test_every_runner_labels_its_job_pods(self):
        runners = sorted(p.parent.name for p in (repo_root() / "gitlab-runner-builder").glob("*/values.yml"))
        self.assertGreaterEqual(len(runners), 3)
        for name in runners:
            with self.subTest(runner=name):
                text = (repo_root() / "gitlab-runner-builder" / name / "values.yml").read_text()
                if executor(text) != "kubernetes":
                    self.assertNotIn("[runners.kubernetes", text)
                    continue
                block = re.search(r"\[runners\.kubernetes\.pod_labels\]\n((?:[ \t]+\S.*\n)+)", text)
                self.assertTrue(block, "no [runners.kubernetes.pod_labels] table")
                self.assertIn(LABEL, block.group(1))


    def test_a_runner_without_an_executor_line_counts_as_kubernetes(self):
        self.assertEqual(executor("[[runners]]\n  [runners.kubernetes]\n"), "kubernetes")
        self.assertEqual(executor('[[runners]]\n  executor = "docker-autoscaler"\n'), "docker-autoscaler")


if __name__ == "__main__":
    unittest.main()
