"""The o2-sre-agent shadow must answer from the local model only, and O2 must not reach it.

2026-12-09 (swaptests test 1): a second o2-sre-agent replays harvested RCA cases against
the fail-closed local door, so the local model can be graded against the production
verdicts. Two failures would turn that test into an incident:

* Locality. The model name alone proves nothing: `auto`/`infra` once 400'd on its local
  hop and every call fell through to Anthropic while still looking local
  (o2-sre-agent.yml, "VERIFY THIS AT THE WIRE"). In git the shadow must name a
  `local-closed-*` group that has no fallback row and is not an alias, and it must read
  its own key (`openobserve-ai-shadow`, scoped in litellm to that group alone). The
  production key `openobserve-ai` also reaches DeepSeek and Claude.
* Reachability. O2 finds its agent through the Service `o2-sre-agent` (O2_AGENT_URL).
  If the shadow pod carried `app: o2-sre-agent`, that Service would load-balance
  production RCAs onto the local model with no error anywhere. So the shadow has its own
  labels, no Service or scrape object selects it, it declares no container port, and a
  NetworkPolicy denies all ingress to it (exec, kubelet probes and loopback are not
  policed, and the replay only uses those).
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import load_docs, store_ref, tracked_yaml

SHADOW_FILE = "openobserve/o2-sre-agent-shadow.yml"
SHADOW = "o2-sre-agent-shadow"
SHADOW_SECRET = "openobserve-ai-shadow"
NAMESPACE = "openobserve"
LITELLM_CM = "litellm/litellm-cm.yml"
SELECTING_KINDS = {"Service", "PodMonitor", "VMPodScrape", "ServiceMonitor", "VMServiceScrape"}


def shadow_docs() -> list[dict]:
    return load_docs(SHADOW_FILE)


def find(docs: list[dict], kind: str, name: str) -> dict | None:
    return next((d for d in docs if d.get("kind") == kind
                 and d.get("metadata", {}).get("name") == name), None)


def agent_container(deployment: dict) -> dict:
    return next(c for c in deployment["spec"]["template"]["spec"]["containers"]
                if c["name"] == "agent")


def env_of(container: dict) -> dict[str, dict]:
    return {e["name"]: e for e in container.get("env", [])}


def litellm_config() -> dict:
    cm = next(d for d in load_docs(LITELLM_CM) if d.get("kind") == "ConfigMap")
    return yaml.safe_load(cm["data"]["config.yaml"])


def fallback_sources(cfg: dict) -> set[str]:
    rows = (cfg.get("litellm_settings") or {}).get("fallbacks") or []
    rows += (cfg.get("router_settings") or {}).get("fallbacks") or []
    return {name for row in rows for name in row}


def alias_names(cfg: dict) -> set[str]:
    return set(((cfg.get("router_settings") or {}).get("model_group_alias") or {}))


def selector_of(doc: dict) -> dict | None:
    """The label map a Service/scrape object selects pods with, or None."""
    spec = doc.get("spec") or {}
    sel = spec.get("selector")
    if doc.get("kind") == "Service":
        return sel if isinstance(sel, dict) else None
    if isinstance(sel, dict):
        return sel.get("matchLabels")
    return None


def selects(selector: dict | None, labels: dict) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def selecting_objects(labels: dict) -> list[str]:
    """Every tracked Service / scrape object in the namespace that would select `labels`."""
    hits = []
    for rel in tracked_yaml():
        for d in load_docs(rel):
            if d.get("kind") not in SELECTING_KINDS:
                continue
            if (d.get("metadata") or {}).get("namespace", NAMESPACE) != NAMESPACE:
                continue
            if selects(selector_of(d), labels):
                hits.append(f"{rel}: {d['kind']}/{d['metadata']['name']}")
    return hits


def denies_all_ingress(policy: dict, labels: dict) -> bool:
    spec = policy.get("spec") or {}
    return (selects((spec.get("podSelector") or {}).get("matchLabels"), labels)
            and "Ingress" in (spec.get("policyTypes") or [])
            and not spec.get("ingress"))


class ShadowStaysLocal(unittest.TestCase):
    def setUp(self):
        self.docs = shadow_docs()
        self.dep = find(self.docs, "Deployment", SHADOW)
        self.assertIsNotNone(self.dep, f"no Deployment {SHADOW} in {SHADOW_FILE}")
        self.env = env_of(agent_container(self.dep))

    def test_model_is_a_fail_closed_local_group(self):
        model = self.env["O2_AI_MODEL"]["value"]
        cfg = litellm_config()
        self.assertTrue(fallback_sources(cfg), "parsed no fallback rows: the check would be empty")
        self.assertTrue(model.startswith("local-closed-"), model)
        self.assertNotIn(model, fallback_sources(cfg), f"{model} has a fallback row: not fail-closed")
        self.assertNotIn(model, alias_names(cfg), f"{model} is an alias: resolve it first")

    def test_key_is_the_shadow_key_from_akeyless(self):
        ref = self.env["O2_AI_API_KEY"]["valueFrom"]["secretKeyRef"]
        self.assertEqual(ref["name"], SHADOW_SECRET)
        es = find(self.docs, "ExternalSecret", SHADOW_SECRET)
        self.assertIsNotNone(es, f"no ExternalSecret {SHADOW_SECRET}")
        self.assertEqual(es["spec"]["secretStoreRef"], store_ref(NAMESPACE))
        self.assertEqual([d["secretKey"] for d in es["spec"]["data"]], [ref["key"]])
        self.assertTrue(all(d["remoteRef"]["key"].startswith("/mdapi/openobserve/")
                            for d in es["spec"]["data"]))


class ShadowIsUnreachableFromO2(unittest.TestCase):
    def setUp(self):
        self.docs = shadow_docs()
        self.dep = find(self.docs, "Deployment", SHADOW)
        self.assertIsNotNone(self.dep, f"no Deployment {SHADOW} in {SHADOW_FILE}")
        self.labels = self.dep["spec"]["template"]["metadata"]["labels"]

    def test_production_service_does_not_select_the_shadow(self):
        prod = find(load_docs("openobserve/o2-sre-agent.yml"), "Service", "o2-sre-agent")
        self.assertIsNotNone(prod, "production Service not found: the check would be empty")
        self.assertFalse(selects(prod["spec"]["selector"], self.labels))

    def test_no_service_or_scrape_selects_the_shadow(self):
        self.assertEqual(selecting_objects(self.labels), [])

    def test_declares_no_port_and_no_scrape_annotation(self):
        self.assertNotIn("ports", agent_container(self.dep))
        annotations = self.dep["spec"]["template"]["metadata"].get("annotations") or {}
        self.assertFalse([k for k in annotations if "prometheus" in k or "scrape" in k])

    def test_a_network_policy_denies_all_ingress(self):
        policies = [d for d in self.docs if d.get("kind") == "NetworkPolicy"]
        self.assertTrue(any(denies_all_ingress(p, self.labels) for p in policies))

    def test_o2_still_points_at_production(self):
        cm = next(d for d in load_docs("openobserve/o2-cm.yml") if d.get("kind") == "ConfigMap"
                  and "O2_AGENT_URL" in (d.get("data") or {}))
        self.assertNotIn(SHADOW, cm["data"]["O2_AGENT_URL"])


class Helpers(unittest.TestCase):
    def test_selects(self):
        self.assertTrue(selects({"app": "a"}, {"app": "a", "x": "y"}))
        self.assertFalse(selects({"app": "a"}, {"app": "b"}))
        self.assertFalse(selects({}, {"app": "a"}))
        self.assertFalse(selects(None, {"app": "a"}))

    def test_denies_all_ingress(self):
        base = {"podSelector": {"matchLabels": {"app": "s"}}, "policyTypes": ["Ingress"]}
        self.assertTrue(denies_all_ingress({"spec": base}, {"app": "s"}))
        self.assertFalse(denies_all_ingress({"spec": {**base, "ingress": [{}]}}, {"app": "s"}))
        self.assertFalse(denies_all_ingress({"spec": {**base, "policyTypes": ["Egress"]}}, {"app": "s"}))
        self.assertFalse(denies_all_ingress({"spec": base}, {"app": "other"}))

    def test_selector_of(self):
        self.assertEqual(selector_of({"kind": "Service", "spec": {"selector": {"a": "b"}}}), {"a": "b"})
        self.assertEqual(selector_of({"kind": "PodMonitor",
                                      "spec": {"selector": {"matchLabels": {"a": "b"}}}}), {"a": "b"})
        self.assertIsNone(selector_of({"kind": "Service", "spec": {}}))

    def test_fallback_sources_and_aliases(self):
        cfg = {"litellm_settings": {"fallbacks": [{"a": ["b"]}]},
               "router_settings": {"model_group_alias": {"x": "y"}}}
        self.assertEqual(fallback_sources(cfg), {"a"})
        self.assertEqual(alias_names(cfg), {"x"})


if __name__ == "__main__":
    unittest.main()
