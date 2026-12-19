"""The pod-io pattern is one string, used as is by the flow grep and by the relay.

Two layers filter PodIOError: the pod-io-errors ClusterFlow grep (fluentd, Ruby
regex, case-sensitive) and POD_IO_RE in the am-relay (Python). The relay used to
add re.I on its own copy. Only that difference kept socket errors off the pager:
the Ceph object gateway logs "err (107) Transport endpoint is not connected" and
sslh logs "getpeername:107:Transport endpoint is not connected", 36 lines in the
8 days before 2026-12-05. The flow's lowercase alternative missed the capital T,
so the relay never saw them. The same lowercase spelling also kept a real ESTALE
("Stale file handle", as strerror writes it) from ever reaching the relay.

ENOTCONN on a dead FUSE mount names the mount path; on a socket it does not. The
pattern therefore requires a path next to the phrase. infra-r9mzd.115.
"""
from __future__ import annotations

import re
import unittest

from tests.test_am_relay_ingest_requires_the_fluentd_login import relay_module
from tests.test_pod_io_pattern_needs_an_error_not_a_mention import flow_pattern

SOCKET_ENOTCONN = [
    "debug 2026-12-04T22:52:28.243+0000 7f3b6097a640 -1 rgw watcher librados: "
    "RGWWatcher::handle_error cookie 94070172817024 err (107) Transport endpoint is not connected",
    "common.c:339:getpeername:107:Transport endpoint is not connected",
    "OSError: [Errno 107] Transport endpoint is not connected",
    "GET http://minio.local/bucket: Transport endpoint is not connected",
]
MOUNT_ERRORS = [
    "ls: cannot access '/mnt/media': Transport endpoint is not connected",
    "fuse: /data/s3fs: Transport endpoint is not connected",
    "OSError: [Errno 107] Transport endpoint is not connected: '/data'",
    "ls: cannot access '/srv/nfs/share': Stale file handle",
    "OSError: [Errno 116] Stale file handle: '/var/lib/app'",
]


class OnePatternForBothLayers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        relay = relay_module()
        cls.relay_re = relay.POD_IO_RE
        cls.detect = staticmethod(relay.detect_pod_io)
        cls.grep = flow_pattern()

    def pages(self, line: str) -> bool:
        """What the user sees: the flow forwards the line AND the relay alerts on it."""
        forwarded = self.grep.search(line) is not None
        alerted = self.detect({"message": line, "kubernetes": {
            "namespace_name": "x", "pod_name": "app-0"}}) is not None
        return forwarded and alerted

    def test_the_relay_uses_the_flow_pattern_unchanged(self):
        self.assertEqual(self.relay_re.pattern, self.grep.pattern)
        self.assertFalse(self.relay_re.flags & re.IGNORECASE,
                         "fluentd's grep is case-sensitive; the relay must be too")

    def test_a_socket_that_lost_its_peer_does_not_page(self):
        for line in SOCKET_ENOTCONN:
            self.assertIsNone(self.grep.search(line), line)
            self.assertIsNone(self.relay_re.search(line), line)

    def test_a_dead_or_stale_mount_pages(self):
        for line in MOUNT_ERRORS:
            self.assertTrue(self.pages(line), line)


if __name__ == "__main__":
    unittest.main()
