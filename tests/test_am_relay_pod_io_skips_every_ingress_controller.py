"""PodIOError never fires on an ingress-nginx controller, whichever one.

A controller's error log echoes client request lines, so a crafted path such as
`GET /stale file handle` matches the pod-io pattern. 2026-06-03 a webhook payload
did exactly that on rke2-ingress-nginx, and the relay started skipping pods named
`rke2-ingress-nginx-controller-*`. infra-4kfcp turned the pod-io flow on for the
first time, and eg-poc now runs a second controller,
`eg-pp-nginx-ingress-nginx-controller-*`, which the old prefix missed.
"""
from __future__ import annotations

import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import relay_module

LINE = '2026/11/30 21:00:00 [error] 7#7: *1 open() failed, request: "GET /stale file handle HTTP/1.1"'


class PodIOSkipsIngressControllers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detect = staticmethod(relay_module().detect_pod_io)

    def fires(self, pod: str) -> bool:
        return self.detect({"message": LINE,
                            "kubernetes": {"namespace_name": "x", "pod_name": pod}}) is not None

    def test_the_production_controller_is_skipped(self):
        self.assertFalse(self.fires("rke2-ingress-nginx-controller-abcde"))

    def test_the_rehearsal_controller_is_skipped(self):
        self.assertFalse(self.fires("eg-pp-nginx-ingress-nginx-controller-7d9f8-xk2lp"))

    def test_an_ordinary_workload_still_pages(self):
        self.assertTrue(self.fires("redis-master-0"))


if __name__ == "__main__":
    unittest.main()
