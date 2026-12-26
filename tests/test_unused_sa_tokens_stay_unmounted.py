"""Pods that never call the Kubernetes API do not mount a ServiceAccount token
(infra-p6q07.15, the leftovers of infra-p6q07.6).

A mounted token is what an attacker inside the pod gets for free. These three
pods call no Kubernetes API:

- windmill/windmill-extra runs the LSP, the DAP debugger and a node gateway
  only, as the `default` SA, which has no binding.
- openobserve/o2-sre-agent is a Python agent with no kubernetes client, and its
  opencode sandbox denies the kubernetes paths. In the 12-04 trial it was
  OOM-killed without the token, but at 2Gi it was OOM-killed 4x in 7 days with
  the token too, until infra-r9mzd.161 raised it to 3Gi. The token played no part.
- agentgateway/agentgateway: "The proxy needs no Kubernetes API permissions"
  (chart values). The SA JWKS reaches it inline, through
  agentgateway-sa-routes, which keeps its own token for that fetch.

Two of the charts have no value for automountServiceAccountToken, so the
setting goes on in a kustomize post-render patch, and Fleet applies that patch
only when fleet.yaml points `kustomize.dir` at it.
"""

import os
import unittest

import yaml

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load_all(path):
    with open(os.path.join(ROOT, path)) as f:
        return [d for d in yaml.safe_load_all(f) if d]


def load(path):
    return load_all(path)[0]


def fleet_file(bundle):
    for name in ("fleet.yaml", "fleet.yml"):
        if os.path.exists(os.path.join(ROOT, bundle, name)):
            return os.path.join(bundle, name)
    raise AssertionError("no fleet.yaml in " + bundle)


def post_render_docs(bundle):
    """Every document the bundle's kustomize post-render patches in."""
    kdir = load(fleet_file(bundle)).get("kustomize", {}).get("dir")
    if not kdir:
        return []
    kust = load(os.path.join(bundle, kdir, "kustomization.yaml"))
    docs = []
    for patch in kust.get("patchesStrategicMerge", []):
        docs += load_all(os.path.join(bundle, kdir, patch))
    return docs


def automount(doc):
    return doc["spec"]["template"]["spec"].get("automountServiceAccountToken")


def deployment(docs, name):
    return [d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == name]


class UnusedTokensStayUnmounted(unittest.TestCase):
    def assert_patched_off(self, bundle, name):
        patches = deployment(post_render_docs(bundle), name)
        self.assertTrue(patches, "%s: no post-render patch for Deployment %s" % (bundle, name))
        for p in patches:
            self.assertIs(automount(p), False)

    def test_windmill_extra(self):
        self.assert_patched_off("windmill", "windmill-extra")

    def test_agentgateway(self):
        self.assert_patched_off("agentgateway-standalone", "agentgateway")

    def test_o2_sre_agent(self):
        docs = deployment(load_all("openobserve/o2-sre-agent.yml"), "o2-sre-agent")
        self.assertEqual(len(docs), 1)
        self.assertIs(automount(docs[0]), False)


if __name__ == "__main__":
    unittest.main()
