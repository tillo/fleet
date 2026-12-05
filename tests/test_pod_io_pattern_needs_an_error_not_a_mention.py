"""PodIOError pages on an I/O error a program reports, not on prose that mentions EIO.

The EIO alternative used to be `\\bEIO\\b.*(read|write)`. Without word boundaries
`read` matches inside "already", "thread" or "spread", so any line that says "EIO"
and then anything with "read" in it paged. 2026-12-04 (o2 infra-tjfli, hand bead
infra-r9mzd.115): three of the four PodIOError incidents were GitLab sidekiq logging
ProcessCommitWorker args, i.e. a fleet commit message that said "the final flush
failed with EIO on the Longhorn volume", once per job retry.

The one EIO format kept is the libuv/Node.js error string, `EIO: i/o error, read`.
Both layers are checked: the relay detector (Python, case-insensitive) and the
ClusterFlow grep in front of it (fluentd, case-sensitive).
"""
from __future__ import annotations

import re
import unittest

import yaml

from tests import fleetlib
from tests.test_am_relay_ingest_requires_the_fluentd_login import relay_module

FLOW = "monitoring-logging-flows/flow-pod-io.yml"

# The 2026-12-04 line, cut to the part that matched (sidekiq JSON, escaped newlines).
COMMIT_MESSAGE = ('{"severity":"INFO","class":"ProcessCommitWorker","retry":3,"args":["26","2",'
                  '"12-02:\\\\nSIGTERM arrived, but the final flush failed with EIO on the Longhorn '
                  'volume;\\\\nlast good flush 09:15:42, the 7 lost pushes 09:17:01-09:18:11. '
                  '11-20 and\\\\n11-27 died with no shutdown log at all, 4-7 min after the last '
                  'flush. The rule is already right."]}')
PROSE = [
    COMMIT_MESSAGE,
    "EIO was retried by the worker thread and succeeded",
    "docs: explain how EIO spreads to the reader",
]
REAL = [
    "Error: EIO: i/o error, read",
    "[Error: EIO: i/o error, write] { errno: -5, code: 'EIO', syscall: 'write' }",
]


def flow_pattern() -> re.Pattern:
    for doc in yaml.safe_load_all((fleetlib.repo_root() / FLOW).read_text()):
        for f in ((doc or {}).get("spec") or {}).get("filters") or []:
            for r in (f.get("grep") or {}).get("regexp") or []:
                return re.compile(r["pattern"])
    raise AssertionError(f"{FLOW}: no grep pattern")


class PodIOPatternNeedsAnError(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detect = staticmethod(relay_module().detect_pod_io)
        cls.grep = flow_pattern()

    def pages(self, line: str) -> bool:
        return self.detect({"message": line,
                            "kubernetes": {"namespace_name": "x", "pod_name": "app-0"}}) is not None

    def test_the_relay_ignores_a_mention_of_eio(self):
        for line in PROSE:
            self.assertFalse(self.pages(line), line)

    def test_the_flow_does_not_forward_a_mention_of_eio(self):
        for line in PROSE:
            self.assertIsNone(self.grep.search(line), line)

    def test_a_reported_eio_still_pages_through_both_layers(self):
        for line in REAL:
            self.assertTrue(self.pages(line), line)
            self.assertIsNotNone(self.grep.search(line), line)


if __name__ == "__main__":
    unittest.main()
