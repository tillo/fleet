"""The ingress-nginx ClusterFlow must rejoin CRI partial lines before shipping.

containerd splits any stdout line longer than 16 KiB into records tagged
logtag `P` (partial) followed by one `F` (final). fluent-bit here tails with the
legacy `Parser cri`, which keeps each piece as its own record and never joins
them (switching it to `multiline.parser cri` would rename `message` to `log`
under every flow).

A ModSecurity audit record carries request and response bodies, so the big
ones cross 16 KiB. Measured 2026-12-26 (infra-mxo5d) in O2 `modsec`, 7 d:
25,960 audit rows arrived cut at byte 16384 (Cribl: `audit_truncated`,
"Unterminated string ... at position 16384") with NULL client_ip, hostname
and rule ids, and the rest of each record was lost as unparseable fragments.

fluent-plugin-concat with use_partial_cri_logtag joins the pieces on the
`logtag` field the cri parser writes, per stream, back into `message`.
"""
import unittest

import yaml

from tests import fleetlib

FLOW = "monitoring-logging-flows/flow-ingress-nginx.yml"


def flow_filters(rel: str) -> list[dict]:
    docs = [d for d in yaml.safe_load_all((fleetlib.repo_root() / rel).read_text()) if d]
    flows = [d for d in docs if d.get("kind") == "ClusterFlow"]
    assert len(flows) == 1, f"{rel}: expected one ClusterFlow, got {len(flows)}"
    return flows[0]["spec"].get("filters") or []


class IngressNginxFlowRejoinsPartialLines(unittest.TestCase):
    def test_first_filter_concats_cri_partials_into_message(self):
        filters = flow_filters(FLOW)
        self.assertTrue(filters, f"{FLOW}: no filters, >16 KiB audit records ship split")
        concat = filters[0].get("concat")
        self.assertIsNotNone(concat, f"{FLOW}: the concat filter must run first, got {filters[0]}")
        self.assertEqual(concat.get("key"), "message", "the cri parser writes the line to `message`")
        self.assertIs(concat.get("use_partial_cri_logtag"), True)
        self.assertEqual(concat.get("partial_cri_logtag_key"), "logtag")
        self.assertEqual(concat.get("partial_cri_stream_key"), "stream")
        self.assertEqual(concat.get("separator"), "",
                         "pieces are byte slices of one line; any separator corrupts the JSON")


if __name__ == "__main__":
    unittest.main()
