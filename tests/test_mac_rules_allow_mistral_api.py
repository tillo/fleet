"""mbp-mda's dsh `mistral-direct` door needs node to reach api.mistral.ai on 443.

Measured 2026-12-20: /usr/bin/curl reached https://api.mistral.ai, dsh's private node22 timed
out (UND_ERR_CONNECT_TIMEOUT) while the same node reached api.deepseek.com, which an old
interactive prompt had allowed. Little Snitch decides per binary, so the rule is keyed on
the destination and port, never on a process path (the node22 path names the user and
changes with every runtime bump).
"""

import json
import pathlib
import unittest

import yaml

CM = pathlib.Path(__file__).resolve().parent.parent / "mac-rules" / "lsrules-cm.yml"


def rules() -> list:
    doc = yaml.safe_load(CM.read_text())
    return json.loads(doc["data"]["household.lsrules"])["rules"]


class MacRulesAllowMistralApi(unittest.TestCase):
    def test_outgoing_443_to_api_mistral_ai_is_allowed_for_any_process(self):
        wanted = [r for r in rules()
                  if r.get("action") == "allow" and r.get("direction") == "outgoing"
                  and "api.mistral.ai" in (r.get("remote-hosts") or r.get("remote-domains") or "")]
        self.assertEqual(len(wanted), 1)
        rule = wanted[0]
        self.assertEqual((rule.get("process"), rule.get("protocol"), rule.get("ports")),
                         ("any", "tcp", "443"))


if __name__ == "__main__":
    unittest.main()
