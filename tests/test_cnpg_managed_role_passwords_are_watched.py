"""A CNPG managed login reads its password from a Secret CNPG watches, named after the role.

CNPG applies `spec.managed.roles[].passwordSecret` only when the Secret is
`kubernetes.io/basic-auth`, its `username` is the role's name, and it carries the
`cnpg.io/reload` label. Without the label, a role reconciled before ESO created the
Secret stays "pending-reconciliation" forever, and a rotated password is never applied
(gitlab-pg / ha-recorder-pg, 2026-09-24). The password itself comes from Akeyless
through an ExternalSecret, never from git.
"""

import unittest

import fleetlib

RELOAD = "cnpg.io/reload"


def docs():
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if isinstance(doc, dict):
                yield rel, doc


def managed_logins():
    for rel, doc in docs():
        if (doc.get("kind") == "Cluster"
                and str(doc.get("apiVersion", "")).startswith("postgresql.cnpg.io/")):
            ns = (doc.get("metadata") or {}).get("namespace")
            for role in (((doc.get("spec") or {}).get("managed") or {}).get("roles") or []):
                secret = (role.get("passwordSecret") or {}).get("name")
                if secret:
                    yield rel, ns, role["name"], secret


def external_secrets():
    out = {}
    for _, doc in docs():
        if doc.get("kind") == "ExternalSecret":
            meta = doc.get("metadata") or {}
            target = ((doc.get("spec") or {}).get("target") or {})
            out[(meta.get("namespace"), target.get("name") or meta.get("name"))] = target
    return out


def problems(ns, role, target):
    if target is None:
        return ["no ExternalSecret produces it"]
    template = target.get("template") or {}
    labels = ((template.get("metadata") or {}).get("labels") or {})
    found = []
    if template.get("type") != "kubernetes.io/basic-auth":
        found.append("template.type is not kubernetes.io/basic-auth")
    if (template.get("data") or {}).get("username") != role:
        found.append(f"template username is not {role!r}")
    if str(labels.get(RELOAD)) != "true":
        found.append(f"template label {RELOAD} is not 'true'")
    return found


class CnpgManagedRolePasswordsAreWatchedTest(unittest.TestCase):
    def test_every_managed_login_password_is_a_watched_basic_auth_external_secret(self):
        es = external_secrets()
        logins = list(managed_logins())
        bad = [f"{rel}: {ns}/{secret} for role {role}: {p}"
               for rel, ns, role, secret in logins
               for p in problems(ns, role, es.get((ns, secret)))]
        self.assertGreater(len(logins), 3, "found no managed logins -- the reader is broken")
        self.assertEqual(bad, [])

    def test_defectdojo_has_its_read_only_bridge_login(self):
        roles = {(ns, role) for _, ns, role, _ in managed_logins()}
        self.assertIn(("defectdojo", "dd_bridge"), roles)
        self.assertIn(("defectdojo", "dd_metrics"), roles)


if __name__ == "__main__":
    unittest.main()
