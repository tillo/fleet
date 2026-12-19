"""RedisBGSAVEFailure fires only for a Redis/Valkey server pod's own log line.

The three phrases are ordinary English too. docs.mdapi.ch documents this very
alert and lists them verbatim, so any log line that echoes the docs page matches.
On 2026-12-18 the ingress-nginx ModSec error log carried such a body (2 MB of
ingested logs) and paged RedisBGSAVEFailure on rke2-ingress-nginx-controller-*
in kube-system; openobserve-0 paged twice the same week (12-16, 12-18) with the
same text in its own logs. Neither pod runs Redis, and no Redis or Valkey pod
logged a persistence error (infra-6x1nb).
"""
from __future__ import annotations

import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import relay_module

LINE = "1:M 18 Dec 2026 04:50:42.000 # Background saving error"
DOCS_ECHO = (
    '2026/12/18 04:50:42 [error] 1#1: *1 open() failed, request: '
    '"GET /docs/monitoring/ HTTP/1.1" body: "Error saving DB on disk"'
)


class RedisBGSAVEOnlyFromRedisPods(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detect = staticmethod(relay_module().detect_redis_bgsave)

    def fires(self, line: str, ns: str, pod: str, container: str = "") -> bool:
        k = {"namespace_name": ns, "pod_name": pod, "container_name": container}
        return self.detect({"message": line, "kubernetes": k}) is not None

    def test_a_redis_ha_pod_still_pages(self):
        self.assertTrue(self.fires(LINE, "oauth2-proxy", "oauth2-proxy-admin-redis-ha-server-0", "redis"))

    def test_nextcloud_aio_redis_still_pages(self):
        self.assertTrue(self.fires(LINE, "envuassu", "nextcloud-aio-redis-6b7f894d98-2ssh8"))

    def test_valkey_still_pages(self):
        self.assertTrue(self.fires(LINE, "bootstrap", "valkey-0"))
        self.assertTrue(self.fires(LINE, "paperless", "paperless-valkey-6b87964f56-q25wq"))

    def test_rekor_redis_still_pages(self):
        self.assertTrue(self.fires(LINE, "sigstore-log", "rekor-redis-6d995cb58b-qdwbw"))

    def test_an_ingress_controller_echoing_the_docs_page_does_not_page(self):
        self.assertFalse(self.fires(DOCS_ECHO, "kube-system", "rke2-ingress-nginx-controller-hs9qj"))
        self.assertFalse(self.fires(DOCS_ECHO, "kube-system", "eg-pp-nginx-ingress-nginx-controller-7d9f8-xk2lp"))

    def test_openobserve_logging_the_phrase_does_not_page(self):
        self.assertFalse(self.fires(LINE, "openobserve", "openobserve-0"))

    def test_missing_kubernetes_identity_does_not_page(self):
        self.assertFalse(self.detect({"message": LINE, "kubernetes": {}}) is not None)


if __name__ == "__main__":
    unittest.main()
