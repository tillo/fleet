"""Every database is fenced: an ingress policy selects each CNPG cluster's instances.

User baseline, 2026-12-03: protecting every database is the default, not a project.
Until 2026-12-03 only windmill-pg had a fence; the 16 other CNPG clusters accepted
5432 from any pod on the cluster, while several of them carry a superuser login.

A cluster is fenced by a Calico NetworkPolicy in its namespace whose selector is
exactly `cnpg.io/cluster == "<name>"`, in one of two states:
- `learn.<name>`: Log, then Allow. It blocks NOTHING and records the callers for
  /netpol-learn-analyse (Calico's Log does not terminate; a policy that selects an
  endpoint default-denies every direction in `types` unless something allows it).
- `enforce.<name>`: the hand-written allow-list, ending in Log + Deny.
Learn is a waypoint: the allow-list is authored by hand from the learn window.
Since 2026-12-16 (infra-92dar) every database is enforced; STILL_LEARNING names any that is
deliberately back in learn mode, and must stay empty otherwise.

Databases that are NOT CNPG clusters cannot be found from git reliably (Helm charts,
kustomize), so DATABASES lists them, measured live 2026-12-03 (every pod whose image is
a database or cache, minus CNPG): each must be selected by a learn./enforce. policy with
exactly that selector. Add a row when a new one appears; it is the inventory.
"""

import unittest

import fleetlib


DATABASES = {
    ("backlog", 'app == "dolt"'),
    ("bootstrap", 'app == "valkey"'),
    ("coiffuredreams", 'app == "mariadb"'),
    ("mail", 'app == "roundcube-mariadb"'),
    ("paperless", 'app == "paperless-valkey"'),
    ("paperless-kustodyan", 'app == "paperless-kustodyan-valkey"'),
    ("spider3", 'app == "mariadb"'),
    ("stream", 'app == "stream-mongodb"'),
    ("horizon", 'app == "horizon-mongodb-rs"'),
    ("envuassu", 'io.kompose.service == "nextcloud-aio-database"'),
    ("envuassu", 'io.kompose.service == "nextcloud-aio-redis"'),
    ("nextcloud", 'io.kompose.service == "nextcloud-aio-database"'),
    ("nextcloud", 'io.kompose.service == "nextcloud-aio-redis"'),
    ("oauth2-proxy", 'app == "redis-ha" && release == "oauth2-proxy-admin"'),
    ("oauth2-proxy", 'app == "redis-ha" && release == "oauth2-proxy-bussola"'),
    ("oauth2-proxy", 'app == "redis-ha" && release == "oauth2-proxy-portal"'),
    ("oauth2-proxy", 'app == "redis-ha" && release == "oauth2-proxy-tv"'),
    ("defectdojo", None),  # defectdojo-valkey: k8s NetworkPolicy defectdojo-valkey-same-namespace
    # The two data stores infra-92dar left out; learned 2026-12-16 -> 12-26, enforced (infra-k1h9o).
    ("monitoring", 'app.kubernetes.io/name == "vmsingle" && app.kubernetes.io/instance == "mdapi"'),
    ("openobserve", 'app == "openobserve"'),
}


STILL_LEARNING = set()  # (namespace, policy name); add a row only with a bead that ends it


def docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict):
                yield rel, doc


def cnpg_clusters():
    for _, doc in docs():
        if (doc.get("kind") == "Cluster"
                and str(doc.get("apiVersion", "")).startswith("postgresql.cnpg.io/")):
            meta = doc.get("metadata") or {}
            yield meta.get("namespace"), meta.get("name")


def calico_policies():
    for rel, doc in docs():
        if (doc.get("kind") == "NetworkPolicy"
                and str(doc.get("apiVersion", "")).startswith("crd.projectcalico.org/")):
            yield rel, doc


def fences():
    """{(namespace, cluster): (rel, policy)} for each policy selecting one cluster."""
    out = {}
    for rel, p in calico_policies():
        sel = ((p.get("spec") or {}).get("selector") or "").replace(" ", "")
        prefix = 'cnpg.io/cluster=="'
        if sel.startswith(prefix) and sel.endswith('"'):
            out[(p["metadata"].get("namespace"), sel[len(prefix):-1])] = (rel, p)
    return out


def learn_problems(p):
    spec = p.get("spec") or {}
    found = []
    if spec.get("types") != ["Ingress"]:
        found.append(f"types {spec.get('types')} (a database fence is Ingress only)")
    rules = spec.get("ingress") or []
    if not rules or rules[-1] != {"action": "Allow"}:
        found.append("does not end in an unconditional Allow, so it can block")
    if {"action": "Log"} not in rules:
        found.append("has no unconditional Log, so it learns nothing")
    return found


def selector_fences():
    """{(namespace, selector): policy} for every learn./enforce. Calico policy."""
    return {(p["metadata"].get("namespace"), ((p.get("spec") or {}).get("selector") or "").strip()): p
            for _, p in calico_policies()
            if p["metadata"]["name"].startswith(("learn.", "enforce."))}


class EveryDatabaseHasAnIngressFenceTest(unittest.TestCase):
    def test_every_other_database_is_selected_by_a_learn_or_enforce_policy(self):
        have = selector_fences()
        missing = sorted(f"{ns}: {sel}" for ns, sel in DATABASES if sel and (ns, sel) not in have)
        self.assertEqual(missing, [])

    def test_other_database_fences_never_block_while_learning(self):
        have = selector_fences()
        bad = [f"{ns}: {p['metadata']['name']}: {problem}" for ns, sel in DATABASES if sel
               for p in [have.get((ns, sel))] if p and p["metadata"]["name"].startswith("learn.")
               for problem in learn_problems(p)]
        self.assertEqual(bad, [])

    def test_other_database_enforce_fences_end_in_log_then_deny(self):
        have = selector_fences()
        bad = [f"{ns}: {p['metadata']['name']}" for ns, sel in DATABASES if sel
               for p in [have.get((ns, sel))] if p and p["metadata"]["name"].startswith("enforce.")
               and ((p.get("spec") or {}).get("ingress") or [])[-2:] != [{"action": "Log"}, {"action": "Deny"}]]
        self.assertEqual(bad, [])

    def test_every_cnpg_cluster_is_selected_by_a_learn_or_enforce_policy(self):
        clusters = set(cnpg_clusters())
        have = fences()
        missing = sorted(f"{ns}/{name}" for ns, name in clusters if (ns, name) not in have)
        self.assertGreater(len(clusters), 10, "found no CNPG clusters -- the reader is broken")
        self.assertEqual(missing, [], "CNPG clusters with no Calico ingress policy selecting "
                         "cnpg.io/cluster == \"<name>\"")

    def test_fences_are_named_for_their_state_and_cluster(self):
        bad = [f"{rel}: {p['metadata']['name']}" for (ns, name), (rel, p) in fences().items()
               if p["metadata"]["name"] not in (f"learn.{name}", f"enforce.{name}")]
        self.assertEqual(bad, [])

    def test_a_learn_fence_never_blocks(self):
        bad = [f"{rel}: {p['metadata']['name']}: {problem}"
               for (ns, name), (rel, p) in fences().items()
               if p["metadata"]["name"].startswith("learn.")
               for problem in learn_problems(p)]
        self.assertEqual(bad, [])

    def test_no_database_is_still_learning(self):
        learning = sorted(f"{p['metadata'].get('namespace')}: {p['metadata']['name']}"
                          for _, p in calico_policies()
                          if p["metadata"]["name"].startswith("learn.")
                          and (p["metadata"].get("namespace"),
                               ((p.get("spec") or {}).get("selector") or "").strip())
                          in DATABASES | {(ns, f'cnpg.io/cluster == "{n}"') for ns, n in cnpg_clusters()}
                          and (p["metadata"].get("namespace"), p["metadata"]["name"]) not in STILL_LEARNING)
        self.assertEqual(learning, [])

    def test_a_cnpg_enforce_fence_keeps_replication_and_the_operator(self):
        """Failover needs the other instances on 5432+8000 and the operator on 8000."""
        bad = []
        for (ns, name), (rel, p) in fences().items():
            if not p["metadata"]["name"].startswith("enforce."):
                continue
            allows = [r for r in (p.get("spec") or {}).get("ingress") or [] if r.get("action") == "Allow"]
            def opens(src_key, src_val, port):
                return any(((r.get("source") or {}).get(src_key) or "").replace(" ", "") == src_val
                           and port in ((r.get("destination") or {}).get("ports") or [])
                           for r in allows)
            if not (opens("selector", f'cnpg.io/cluster=="{name}"', 5432)
                    and opens("selector", f'cnpg.io/cluster=="{name}"', 8000)):
                bad.append(f"{rel}: the other instances of {name} cannot replicate")
            if not opens("namespaceSelector", 'kubernetes.io/metadata.name=="cnpg-system"', 8000):
                bad.append(f"{rel}: the CNPG operator cannot reach the instance manager")
        self.assertEqual(bad, [])

    def test_an_enforce_fence_ends_in_log_then_deny(self):
        bad = [f"{rel}: {p['metadata']['name']}"
               for (ns, name), (rel, p) in fences().items()
               if p["metadata"]["name"].startswith("enforce.")
               and ((p.get("spec") or {}).get("ingress") or [])[-2:]
               != [{"action": "Log"}, {"action": "Deny"}]]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
