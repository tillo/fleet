"""Every critical page reaches the ntfy relay, and nothing else does (2026-12-15).

WHY (o2 infra-otjd2). From 2026-12-10 the shared Pushover pool was empty. The
only alert routed to ntfy was PushoverQuotaExhausted itself, so the phone kept
hearing "Pushover is empty" and none of the criticals that Pushover was
refusing with a 429. A fallback that carries only the news of its own necessity
is not a fallback.

So the critical receiver carries the relay webhook beside Pushover, and the relay
decides (publish while a Pushover-health alert fires in vmalert). Pinned here:
  * the receiver of the critical route posts to the relay, without resolved
    messages (the Pushover leg sends none either);
  * no non-critical receiver reaches the relay, so warnings never buzz;
  * no route still sends the Pushover-health alerts straight to ntfy (the old
    bypass): the user's rule is to page only when the failover itself fails;
  * every name in the relay's PUSHOVER_DOWN gate is a real alert in
    104b-pager-health.yml, so a rename cannot silently close the gate forever.
"""
from __future__ import annotations

import unittest

from tests.fleetlib import load_docs
from tests.test_ntfy_relay_renders_pager_health import relay_module

VMAC = "monitoring-vmalertmanager-config/mdapi-team-vmac.yml"
RULES = "monitoring-rules/104b-pager-health.yml"
RELAY = "http://ntfy-relay.ntfy.svc.cluster.local:8080/webhook"


def spec():
    return next(d for d in load_docs(VMAC) if d)["spec"]


def receivers():
    return {r["name"]: r for r in spec()["receivers"]}


def relay_hooks(receiver):
    return [w for w in receiver.get("webhook_configs") or [] if w["url"] == RELAY]


class CriticalsFailOverToNtfy(unittest.TestCase):
    def test_the_critical_route_posts_to_the_relay_beside_pushover(self):
        route = next(r for r in spec()["route"]["routes"]
                     if 'severity="critical"' in r.get("matchers", []))
        receiver = receivers()[route["receiver"]]
        self.assertTrue(receiver.get("pushover_configs"), "Pushover stays primary")
        hooks = relay_hooks(receiver)
        self.assertEqual(len(hooks), 1, "exactly one relay webhook on the critical receiver")
        self.assertIs(hooks[0]["send_resolved"], False)

    def test_only_the_critical_receiver_reaches_the_relay(self):
        route = next(r for r in spec()["route"]["routes"]
                     if 'severity="critical"' in r.get("matchers", []))
        others = [name for name, r in receivers().items()
                  if relay_hooks(r) and name != route["receiver"]]
        self.assertEqual(others, [])

    def test_no_route_sends_pager_health_alerts_around_the_failover(self):
        for route in spec()["route"]["routes"]:
            for matcher in route.get("matchers", []):
                self.assertNotIn("Pushover", matcher, route)

    def test_the_relay_gate_names_real_alerts(self):
        alerts = {r["alert"] for d in load_docs(RULES) if d
                  for g in d["spec"]["groups"] for r in g["rules"] if "alert" in r}
        self.assertLessEqual(set(relay_module().PUSHOVER_DOWN), alerts)


if __name__ == "__main__":
    unittest.main()
