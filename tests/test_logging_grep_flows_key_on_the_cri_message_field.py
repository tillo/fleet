"""A ClusterFlow grep on the log text must key on the field the parser writes.

fluent-bit here tails /var/log/containers with the stock `cri` parser
(Regex ^(?<time>...) (?<stream>...) (?<logtag>...) (?<message>.*)$), so the line
text lives in `message`. A grep on `key: log` therefore matches NOTHING and the
flow emits zero records, silently.

Measured 2026-11-30 on rancher-logging-root-fluentd-0: router counts for the
grep flows were envoy-gateway-waf 20, postfix-loops 2186, pod-io-errors and
redis-bgsave-failures 295334, and every one of them had emit_records 0.

infra-4kfcp moved the three older flows (pod-io, postfix, redis-bgsave) onto
`message` too, after replaying each pattern against the live logs; the relay's
detectors already read `ev.get("log") or ev.get("message")`, so only the flow
key was wrong.
"""
import unittest

import yaml

from tests import fleetlib

VERIFIED_FLOWS = (
    "monitoring-logging-flows/flow-envoy-gateway-waf.yml",
    "monitoring-logging-flows/flow-pod-io.yml",
    "monitoring-logging-flows/flow-postfix.yml",
    "monitoring-logging-flows/flow-redis-bgsave.yml",
)


def grep_keys(rel: str) -> list[str]:
    keys = []
    for doc in yaml.safe_load_all((fleetlib.repo_root() / rel).read_text()):
        for f in ((doc or {}).get("spec") or {}).get("filters") or []:
            for r in (f.get("grep") or {}).get("regexp") or []:
                keys.append(r["key"])
    return keys


class GrepFlowsKeyOnMessage(unittest.TestCase):
    def test_verified_flows_grep_the_cri_message_field(self):
        for rel in VERIFIED_FLOWS:
            keys = grep_keys(rel)
            self.assertTrue(keys, f"{rel}: no grep filter found")
            self.assertEqual(set(keys), {"message"},
                             f"{rel}: the cri parser writes the line to `message`, not {keys}")


if __name__ == "__main__":
    unittest.main()
