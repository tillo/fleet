"""waf_replay must send the transaction's real headers to loadcheck.

The 2026-11-30 audit-log replay could not reproduce the few transactions whose
rules read a request header (920330/920450), because the case format carried
only Host/UA/Accept. These tests pin the two properties that make the header
column usable: it carries the request's own headers, and it does not carry the
framing headers that would change the shape of a rebuilt request.
"""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent  # not resolve(): see test_edge_host_tool.py
sys.path.insert(0, str(ROOT / "tools"))
import waf_replay  # noqa: E402


def transaction(headers):
    return {
        "request": {"headers": headers, "uri": "/", "method": "GET"},
        "response": {"http_code": "200"},
        "messages": [],
    }


class CaseOfHeaders(unittest.TestCase):
    def test_real_headers_are_carried(self):
        case = waf_replay.case_of(transaction(
            {"Host": "a.example", "X-Edge-Test": "blockme", "Accept": "*/*"}))
        self.assertIsNotNone(case)
        host, uri, body, hcol, expect = case
        self.assertEqual((host, uri, body, expect), ("a.example", "/", "-", "allow"))
        self.assertEqual(json.loads(base64.b64decode(hcol)),
                         {"host": "a.example", "x-edge-test": "blockme", "accept": "*/*"})

    def test_framing_headers_are_dropped(self):
        case = waf_replay.case_of(transaction(
            {"Host": "a.example", "Content-Length": "5",
             "Transfer-Encoding": "chunked", "Connection": "keep-alive"}))
        hdrs = json.loads(base64.b64decode(case[3]))
        self.assertEqual(hdrs, {"host": "a.example"})

    def test_a_header_carrying_a_tab_is_dropped(self):
        case = waf_replay.case_of(transaction(
            {"Host": "a.example", "X-Tabbed": "a\tb"}))
        hdrs = json.loads(base64.b64decode(case[3]))
        self.assertEqual(hdrs, {"host": "a.example"})

    def test_no_host_is_not_replayable(self):
        case = waf_replay.case_of(transaction({}))
        self.assertIsNone(case)  # no Host: not replayable at all

    def test_unreplayable_method_is_skipped(self):
        t = transaction({"Host": "a.example"})
        t["request"]["method"] = "PUT"
        self.assertIsNone(waf_replay.case_of(t))


def verdict_tx(code, rule_ids=(), disruptive=False):
    return {
        "response": {"http_code": code},
        "messages": [{"details": {"ruleId": r, "disruptive": disruptive}}
                     for r in rule_ids],
    }


class NginxBlocked(unittest.TestCase):
    """The oracle must report what nginx DID, not what CRS scored.

    Measured 2026-12-13: all 95 replay mismatches were hosts outside the 1914
    enforcing allowlist, so nginx ran them DetectionOnly. CRS logged 949110
    (anomaly threshold exceeded) yet nothing was denied, and the client got the
    app's own 404. Counting a bare 949110 as a block made every one of them a
    false disagreement.
    """

    def test_detection_only_score_is_not_a_block(self):
        self.assertFalse(waf_replay.nginx_blocked(
            verdict_tx("404", ("930130", "949110"))))

    def test_enforced_score_with_a_403_is_a_block(self):
        self.assertTrue(waf_replay.nginx_blocked(
            verdict_tx("403", ("930130", "949110"))))

    def test_disruptive_message_is_a_block(self):
        self.assertTrue(waf_replay.nginx_blocked(
            verdict_tx("404", ("1899",), disruptive=True)))

    def test_plain_success_is_not_a_block(self):
        self.assertFalse(waf_replay.nginx_blocked(verdict_tx("200")))

    def test_bare_403_without_messages_is_a_block(self):
        ## Unchanged behaviour: kept conservative, as the original comment says.
        self.assertTrue(waf_replay.nginx_blocked(verdict_tx("403")))


if __name__ == "__main__":
    unittest.main()
