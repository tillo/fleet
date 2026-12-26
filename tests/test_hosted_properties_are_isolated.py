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

ENFORCED namespaces went through /netpol-learn-analyse (window 2026-12-03 -> 12-15,
~/hosted-properties-netpol-analysis-20261215.md). Enforcing has two traps the k8s
policies alone do not show:
- Calico evaluates its own policies (order 500/600) BEFORE the k8s ones (order 1000),
  so a leftover learn policy ending in Allow re-opens the namespace silently.
- k8s NetworkPolicy cannot log; a trailing Calico policy (order > 1000) must Log then
  Deny in both directions, or a block leaves no netpol_flows row to answer it.
"""

import ipaddress
import unittest

import fleetlib

HOSTED = {"spider3", "coiffuredreams", "dellambrogio", "ivodellambrogio", "envuassu"}
ENFORCED = {"spider3", "coiffuredreams", "dellambrogio", "ivodellambrogio", "envuassu"}
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]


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


def in_ns(ns, kind_prefix):
    for rel, d in docs():
        if (d.get("metadata") or {}).get("namespace") == ns and str(d.get("apiVersion", "")).startswith(kind_prefix):
            if d.get("kind") == "NetworkPolicy":
                yield rel, d


def reopens(p):
    """Directions in which a Calico policy ends in an unconditional Allow."""
    spec = p.get("spec") or {}
    return [d for d in ("ingress", "egress") if (spec.get(d) or [])[-1:] == [{"action": "Allow"}]]


def logs_then_denies(p):
    spec = p.get("spec") or {}
    tail = [{"action": "Log"}, {"action": "Deny"}]
    return (spec.get("selector") == "all()" and set(spec.get("types") or []) == {"Ingress", "Egress"}
            and (spec.get("order") or 0) > 1000
            and spec.get("ingress") == tail and spec.get("egress") == tail)


def ip_blocks(p, direction):
    """(ipBlock, ports) for every peer ipBlock of a k8s policy in one direction."""
    key = "from" if direction == "ingress" else "to"
    for rule in (p.get("spec") or {}).get(direction) or []:
        for peer in rule.get(key) or []:
            if "ipBlock" in peer:
                yield peer["ipBlock"], rule.get("ports")


def leaks_private(block):
    """Private ranges an ipBlock admits that its `except` does not remove."""
    net = ipaddress.ip_network(block["cidr"])
    excepted = [ipaddress.ip_network(e) for e in block.get("except") or []]
    return [str(p) for p in PRIVATE if p.overlaps(net) and not any(p.subnet_of(e) for e in excepted)
            and not net.subnet_of(p)]


class HostedPropertiesAreIsolatedTest(unittest.TestCase):
    def test_every_hosted_property_has_an_isolation_policy(self):
        missing = sorted(ns for ns in HOSTED if isolation(ns) is None)
        self.assertEqual(missing, [], "hosted namespaces with no learn or enforce isolation")

    def test_a_learning_namespace_is_whole_and_never_blocked(self):
        bad = sorted(ns for ns in HOSTED for state in [isolation(ns)]
                     if state and state[0] == "learn" and not never_blocks(state[1]))
        self.assertEqual(bad, [], "a learn isolation policy must select all() both ways and end Log + Allow")

    def test_enforced_namespaces_are_enforced(self):
        bad = sorted(ns for ns in ENFORCED if (isolation(ns) or ("none",))[0] != "enforce")
        self.assertEqual(bad, [], "ENFORCED namespaces still learning or unprotected")

    def test_no_calico_policy_reopens_an_enforced_namespace(self):
        bad = sorted(f"{rel}: {p['metadata']['name']}: {d}" for ns in ENFORCED
                     for rel, p in in_ns(ns, "crd.projectcalico.org/") for d in reopens(p))
        self.assertEqual(bad, [], "Calico runs before the k8s policies: a trailing Allow undoes the deny")

    def test_an_enforced_namespace_logs_what_it_denies(self):
        bad = sorted(ns for ns in ENFORCED
                     if not any(logs_then_denies(p) for _, p in in_ns(ns, "crd.projectcalico.org/")))
        self.assertEqual(bad, [], "no Calico all() policy after the k8s ones ending Log + Deny both ways")

    def test_internet_egress_never_reaches_private_ranges(self):
        bad = sorted(f"{rel}: {p['metadata']['name']}: {leak}" for ns in ENFORCED
                     for rel, p in in_ns(ns, "networking.k8s.io/")
                     for block, _ in ip_blocks(p, "egress") for leak in leaks_private(block))
        self.assertEqual(bad, [], "egress ipBlock admits a private range (LAN, pods, link-local)")

    def test_ingress_from_an_address_range_is_port_scoped(self):
        bad = sorted(f"{rel}: {p['metadata']['name']}: {block['cidr']}" for ns in ENFORCED
                     for rel, p in in_ns(ns, "networking.k8s.io/")
                     for block, ports in ip_blocks(p, "ingress") if not ports)
        self.assertEqual(bad, [], "ingress ipBlock without ports opens every port to that range")


class HelpersTest(unittest.TestCase):
    def test_leaks_private_sees_a_missing_except(self):
        self.assertEqual(leaks_private({"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "172.16.0.0/12"]}),
                         ["192.168.0.0/16", "169.254.0.0/16"])

    def test_leaks_private_accepts_the_full_carve_out(self):
        self.assertEqual(leaks_private({"cidr": "0.0.0.0/0", "except": [str(p) for p in PRIVATE]}), [])

    def test_leaks_private_ignores_a_rule_aimed_inside_one_private_range(self):
        # a /24 inside 192.168/16 is a deliberate, named LAN rule, not an internet rule leaking
        self.assertEqual(leaks_private({"cidr": "192.168.1.0/24"}), [])

    def test_reopens_and_logs_then_denies(self):
        learn = {"spec": {"ingress": [{"action": "Log"}, {"action": "Allow"}], "egress": [{"action": "Deny"}]}}
        self.assertEqual(reopens(learn), ["ingress"])
        tail = {"spec": {"selector": "all()", "types": ["Ingress", "Egress"], "order": 2000,
                         "ingress": [{"action": "Log"}, {"action": "Deny"}],
                         "egress": [{"action": "Log"}, {"action": "Deny"}]}}
        self.assertTrue(logs_then_denies(tail))
        self.assertFalse(logs_then_denies({"spec": dict(tail["spec"], order=900)}))


if __name__ == "__main__":
    unittest.main()
