"""Every hosted independent property is network-isolated in both directions.

The web-hosting namespaces (docs namespaces.md, "Web Hosting (independent
properties)") run sites for parties other than MDAPI. Until 2026-12-03 none had a
NetworkPolicy: any pod could reach them and they could reach any pod or LAN host. The
tenant-onboard skill's model (six k8s policies: default deny, same namespace, ingress
controller + LAN in, DNS out, internet-but-not-RFC1918 out, backup mover to Garage) was
never applied to them (user: "fix the tenant isolation", infra-simfh).

A namespace is isolated by a Calico policy selecting all() in it, in one of two states:
- learn.<ns>-isolation: same-namespace and DNS allowed unlogged, then Log + Allow in
  both directions. Blocks nothing; feeds /netpol-learn-analyse.
- enforce: the skill's model, hand-written from the learn window (a k8s NetworkPolicy
  named default-deny-all with an empty podSelector and both policyTypes).
mdapiorg runs no pods (an Ingress redirect only), so it has nothing to isolate.
"""

import unittest

import fleetlib

HOSTED = {"spider3", "coiffuredreams", "dellambrogio", "ivodellambrogio", "envuassu"}


def docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict):
                yield rel, doc


def isolation(ns):
    """('learn', policy) or ('enforce', policy) or None for one namespace."""
    for _, d in docs():
        meta = d.get("metadata") or {}
        if meta.get("namespace") != ns:
            continue
        if (d.get("kind") == "NetworkPolicy" and str(d.get("apiVersion", "")).startswith("networking.k8s.io/")
                and meta.get("name") == "default-deny-all"
                and (d.get("spec") or {}).get("podSelector") in ({}, None)
                and set((d.get("spec") or {}).get("policyTypes") or []) == {"Ingress", "Egress"}):
            return "enforce", d
        if (str(d.get("apiVersion", "")).startswith("crd.projectcalico.org/")
                and meta.get("name") == f"learn.{ns}-isolation"):
            return "learn", d
    return None


def never_blocks(p):
    spec = p.get("spec") or {}
    return (spec.get("selector") == "all()" and set(spec.get("types") or []) == {"Ingress", "Egress"}
            and (spec.get("ingress") or [])[-2:] == [{"action": "Log"}, {"action": "Allow"}]
            and (spec.get("egress") or [])[-2:] == [{"action": "Log"}, {"action": "Allow"}])


class HostedPropertiesAreIsolatedTest(unittest.TestCase):
    def test_every_hosted_property_has_an_isolation_policy(self):
        missing = sorted(ns for ns in HOSTED if isolation(ns) is None)
        self.assertEqual(missing, [], "hosted namespaces with no learn or enforce isolation")

    def test_a_learning_namespace_is_whole_and_never_blocked(self):
        bad = sorted(ns for ns in HOSTED for state in [isolation(ns)]
                     if state and state[0] == "learn" and not never_blocks(state[1]))
        self.assertEqual(bad, [], "a learn isolation policy must select all() both ways and end Log + Allow")


if __name__ == "__main__":
    unittest.main()
