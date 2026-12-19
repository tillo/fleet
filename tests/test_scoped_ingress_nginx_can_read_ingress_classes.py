"""A namespace-scoped ingress-nginx must still be able to read IngressClasses.

With `rbac.scope: true` the ingress-nginx chart renders no ClusterRole. IngressClass
is cluster-scoped, so a namespaced Role cannot grant it: the controller logs
"No permissions to list and get Ingress Classes ... IngressClass feature will be
disabled" and then ignores EVERY Ingress ("ingress does not contain a valid
IngressClass") while serving its fake certificate and 404 (eg-pp-nginx, 2026-12-01).

The fix is a ClusterRole that reads ingressclasses and nothing that leaks data
(no Secrets), bound to the controller's ServiceAccount.
"""
import functools
import pathlib
import unittest

import fleetlib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
READ = {"get", "list", "watch"}


@functools.lru_cache(maxsize=1)
def _docs() -> tuple[dict, ...]:
    """Every document in a bundle manifest, read once per process.

    Both tests below need the scan, and fleetlib.load_docs parses each file once for
    the whole suite; walking the tree per test cost 50 s of it (2026-12-11).
    """
    out = []
    for path in sorted(ROOT.glob("*/*.y*ml")):
        out.extend(fleetlib.load_docs(path.relative_to(ROOT).as_posix()))
    return tuple(out)


@functools.lru_cache(maxsize=1)
def scoped_controllers() -> tuple[tuple[str, str], ...]:
    """(namespace, service account) of every bundle running a scoped ingress-nginx."""
    found = []
    for path in ROOT.glob("*/fleet.y*ml"):
        bundle = yaml.safe_load(path.read_text()) or {}
        helm = bundle.get("helm") or {}
        values = helm.get("values") or {}
        if helm.get("chart") != "ingress-nginx" or not (values.get("rbac") or {}).get("scope"):
            continue
        name = f"{helm['releaseName']}-ingress-nginx"
        found.append((bundle["defaultNamespace"], name))
    return tuple(found)


def cluster_roles_bound_to(namespace, account, docs):
    names = {
        d["roleRef"]["name"]
        for d in docs
        if d.get("kind") == "ClusterRoleBinding"
        and any(
            s.get("kind") == "ServiceAccount" and s.get("name") == account and s.get("namespace") == namespace
            for s in d.get("subjects") or []
        )
    }
    return [d for d in docs if d.get("kind") == "ClusterRole" and d["metadata"]["name"] in names]


def grants(role, resource):
    return set().union(
        *[set(r.get("verbs") or []) for r in role.get("rules") or [] if resource in (r.get("resources") or [])]
    )


class ScopedIngressNginx(unittest.TestCase):
    def test_there_is_a_scoped_controller_to_check(self):
        self.assertIn(("eg-poc", "eg-pp-nginx-ingress-nginx"), list(scoped_controllers()))

    def test_each_scoped_controller_can_read_ingress_classes(self):
        docs = list(_docs())
        for namespace, account in scoped_controllers():
            roles = cluster_roles_bound_to(namespace, account, docs)
            verbs = set().union(*[grants(r, "ingressclasses") for r in roles]) if roles else set()
            self.assertTrue(READ <= verbs, f"{namespace}/{account} cannot read ingressclasses: {verbs or 'no ClusterRole'}")

    def test_that_cluster_role_reads_no_secrets(self):
        docs = list(_docs())
        for namespace, account in scoped_controllers():
            for role in cluster_roles_bound_to(namespace, account, docs):
                self.assertFalse(grants(role, "secrets"), f"{role['metadata']['name']} grants Secrets cluster-wide")


if __name__ == "__main__":
    unittest.main()
