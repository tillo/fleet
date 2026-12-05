"""An Akeyless gateway outage pages once, as itself, not as ~400 symptom alerts.

infra-r9mzd.102 (2026-12-01): on 2026-11-30 the gateway VM ciphertrust/cm hung 7 h.
Every ExternalSecret then went not-Ready (~300 ExternalSecretNotReady warnings) and
every bundle holding one went not-Ready (~100 FleetBundlesNotReadySustained warnings,
o2 row infra-dg51s), while no alert named the cause. AkeylessGatewayUnreachable
(fleet !3120) now names it; this inhibit makes it the ONLY page while it fires.

The test evaluates the inhibit rules exactly as Alertmanager does (all source matchers
match the firing source, all target matchers match the target, `equal` labels agree)
against label sets taken from the live alerts of that outage. It must NOT mute the
alerts that diagnose or cure the outage itself.
"""

from __future__ import annotations

import re
import unittest

from tests.fleetlib import load_docs

AM_CONFIG = "monitoring-vmalertmanager-config/mdapi-team-vmac.yml"

SOURCE = {"alertname": "AkeylessGatewayUnreachable", "namespace": "ciphertrust",
          "service": "akeyless-gateway", "severity": "critical", "team": "mdapi"}

## label sets as they fired on 2026-11-30 / 12-01
ESO_SYMPTOM = {"alertname": "ExternalSecretNotReady", "namespace": "agentgateway",
               "name": "agentgateway-llm-keys", "service": "external-secrets",
               "severity": "warning", "team": "mdapi"}
BUNDLE_SYMPTOM = {"alertname": "FleetBundlesNotReadySustained", "cluster": "mdapi",
                  "bundle": "mdapi-prod-esphome", "namespace": "cattle-fleet-system",
                  "service": "fleet", "severity": "warning", "team": "mdapi"}
CAUSE_VM = {"alertname": "VmStuckNotStarting", "namespace": "ciphertrust", "name": "cm",
            "service": "kubevirt", "severity": "critical", "team": "mdapi"}
UNRELATED = {"alertname": "SyntheticProbeFailing", "namespace": "mail",
             "instance": "https://mail.mdapi.ch", "severity": "critical", "team": "mdapi"}

MATCHER = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"(.*)"\s*$')


def matches(matcher: str, labels: dict) -> bool:
    name, op, value = MATCHER.match(matcher).groups()
    have = labels.get(name, "")
    if op == "=":
        return have == value
    if op == "!=":
        return have != value
    hit = re.fullmatch(value, have) is not None
    return hit if op == "=~" else not hit


def inhibit_rules() -> list[dict]:
    (cfg,) = [d for d in load_docs(AM_CONFIG) if d.get("kind") == "VMAlertmanagerConfig"]
    return cfg["spec"].get("inhibit_rules") or []


def inhibited(target: dict, firing: list[dict]) -> bool:
    for rule in inhibit_rules():
        for source in firing:
            if source is target:
                continue
            if (all(matches(m, source) for m in rule.get("source_matchers", []))
                    and all(matches(m, target) for m in rule.get("target_matchers", []))
                    and all(source.get(l, "") == target.get(l, "") for l in rule.get("equal", []))):
                return True
    return False


class AkeylessOutageMutesItsSymptoms(unittest.TestCase):
    def test_eso_and_bundle_symptoms_are_muted_while_the_gateway_is_down(self):
        firing = [SOURCE, ESO_SYMPTOM, BUNDLE_SYMPTOM]
        self.assertTrue(inhibited(ESO_SYMPTOM, firing))
        self.assertTrue(inhibited(BUNDLE_SYMPTOM, firing))

    def test_symptoms_page_normally_when_the_gateway_is_up(self):
        firing = [ESO_SYMPTOM, BUNDLE_SYMPTOM]
        self.assertFalse(inhibited(ESO_SYMPTOM, firing))
        self.assertFalse(inhibited(BUNDLE_SYMPTOM, firing))

    def test_the_outage_and_its_cause_still_page(self):
        firing = [SOURCE, CAUSE_VM, UNRELATED, ESO_SYMPTOM]
        self.assertFalse(inhibited(SOURCE, firing))
        self.assertFalse(inhibited(CAUSE_VM, firing))
        self.assertFalse(inhibited(UNRELATED, firing))


if __name__ == "__main__":
    unittest.main()
