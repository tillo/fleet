"""tools/ci/edge_grant_order.py: an edge SSO route never merges before its grant (infra-qwet.17)."""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import edge_grant_order as ego  # noqa: E402

POLICY = textwrap.dedent("""\
    apiVersion: gateway.envoyproxy.io/v1alpha1
    kind: SecurityPolicy
    metadata:
      name: portal
    spec:
      extAuth:
        http:
          backendRefs:
          - name: oauth2-proxy-portal
            namespace: oauth2-proxy
            port: 80
    """)
GRANT = textwrap.dedent("""\
    apiVersion: gateway.networking.k8s.io/v1beta1
    kind: ReferenceGrant
    metadata:
      name: edge-{ns}
      namespace: oauth2-proxy
    spec:
      from:
      - group: gateway.envoyproxy.io
        kind: SecurityPolicy
        namespace: {ns}
      to:
      - group: ''
        kind: Service
        name: oauth2-proxy-{inst}
    """)


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=True).stdout


class Docs(unittest.TestCase):
    def test_a_policy_calls_its_cross_namespace_auth_backend(self):
        docs = list(ego.yaml.safe_load_all(POLICY))
        self.assertEqual(ego.called(docs, "portal"), {("portal", "oauth2-proxy", "oauth2-proxy-portal")})

    def test_grpc_backends_count_and_same_namespace_needs_no_grant(self):
        doc = {"kind": "SecurityPolicy", "metadata": {"name": "x"}, "spec": {"extAuth": {
            "grpc": {"backendRefs": [{"name": "authz", "namespace": "authz"}]},
            "http": {"backendRefs": [{"name": "local"}, {"name": "same", "namespace": "app"}]}}}}
        self.assertEqual(ego.called([doc], "app"), {("app", "authz", "authz")})

    def test_a_forced_namespace_wins_over_metadata(self):
        doc = {"kind": "SecurityPolicy", "metadata": {"name": "x", "namespace": "other"},
               "spec": {"extAuth": {"http": {"backendRefs": [{"name": "s", "namespace": "o"}]}}}}
        self.assertEqual(ego.called([doc], "app"), {("other", "o", "s")})
        self.assertEqual(ego.called([doc], "app", forced=True), {("app", "o", "s")})

    def test_a_grant_permits_each_service_for_security_policies_only(self):
        grant = ego.yaml.safe_load(GRANT.format(ns="portal", inst="portal"))
        self.assertEqual(ego.granted([grant], "ignored"), {("portal", "oauth2-proxy", "oauth2-proxy-portal")})
        grant["spec"]["from"][0]["kind"] = "HTTPRoute"
        self.assertEqual(ego.granted([grant], "x"), set())

    def test_a_grant_without_namespace_lands_in_the_bundle_namespace(self):
        grant = ego.yaml.safe_load(GRANT.format(ns="portal", inst="admin"))
        del grant["metadata"]["namespace"]
        self.assertEqual(ego.granted([grant], "oauth2-proxy"), {("portal", "oauth2-proxy", "oauth2-proxy-admin")})

    def test_non_mappings_and_other_kinds_are_ignored(self):
        self.assertEqual(ego.called([None, "x", {"kind": "HTTPRoute"}], "a"), set())
        self.assertEqual(ego.granted([None, {"kind": "Service"}], "a"), set())


class Repo(unittest.TestCase):
    """A throwaway repo: base commit = main, worktree = the MR."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.tmp.name, "init", "-q")
        git(self.tmp.name, "config", "user.email", "t@t")
        git(self.tmp.name, "config", "user.name", "t")
        self.write("oauth2-proxy/edge-grants/fleet.yml", "defaultNamespace: oauth2-proxy\n")
        self.write("oauth2-proxy/edge-grants/grants.yml", GRANT.format(ns="backlog", inst="admin"))
        self.write("portal/fleet.yaml", "defaultNamespace: portal\n")
        self.write("qa/portal/fleet.yaml", "namespace: portal\n")
        self.write("qa/portal/edge.yml", POLICY)  # off-prod trees never count
        self.commit()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self):
        git(self.tmp.name, "add", "-A")
        git(self.tmp.name, "commit", "-qm", "c")
        return git(self.tmp.name, "rev-parse", "HEAD").strip()

    def test_route_and_grant_in_one_mr_is_refused(self):
        base = git(self.tmp.name, "rev-parse", "HEAD").strip()
        self.write("portal/edge.yml", POLICY)
        self.write("oauth2-proxy/edge-grants/grants.yml",
                   GRANT.format(ns="backlog", inst="admin") + "---\n" + GRANT.format(ns="portal", inst="portal"))
        self.assertEqual(ego.missing(self.root, base), [("portal", "oauth2-proxy", "oauth2-proxy-portal")])
        self.assertEqual(ego.main(["--root", str(self.root), "--base", base]), 1)

    def test_route_after_its_grant_landed_passes(self):
        self.write("oauth2-proxy/edge-grants/grants.yml",
                   GRANT.format(ns="backlog", inst="admin") + "---\n" + GRANT.format(ns="portal", inst="portal"))
        base = self.commit()
        self.write("portal/edge.yml", POLICY)
        self.assertEqual(ego.missing(self.root, base), [])
        self.assertEqual(ego.main(["--root", str(self.root), "--base", base]), 0)

    def test_a_grant_in_the_route_bundle_itself_counts(self):
        """Option (b): a defaultNamespace bundle may ship its own grant next to the route."""
        self.write("portal/grant.yml", GRANT.format(ns="portal", inst="portal"))
        base = self.commit()
        self.write("portal/edge.yml", POLICY)
        self.assertEqual(ego.missing(self.root, base), [])

    def test_a_forced_bundle_namespace_and_a_bundleless_file(self):
        """2026-12-20: `namespace:` moves a SecurityPolicy whatever its metadata says."""
        self.write("nameserver/fleet.yaml", "namespace: nameserver\n")
        self.write("nameserver/edge.yml", POLICY.replace("name: portal\n", "name: ns\n  namespace: elsewhere\n", 1))
        self.write("loose.yml", POLICY)
        base = git(self.tmp.name, "rev-parse", "HEAD").strip()
        self.assertEqual(ego.missing(self.root, base), [("default", "oauth2-proxy", "oauth2-proxy-portal"),
                                                        ("nameserver", "oauth2-proxy", "oauth2-proxy-portal")])

    def test_unapplied_lists_merged_grants_not_yet_live(self):
        self.write("oauth2-proxy/edge-grants/grants.yml",
                   GRANT.format(ns="backlog", inst="admin") + "---\n" + GRANT.format(ns="portal", inst="portal"))
        rev = self.commit()
        live = {"items": [ego.yaml.safe_load(GRANT.format(ns="backlog", inst="admin"))]}
        self.assertEqual(ego.unapplied(self.root, rev, live), [("portal", "oauth2-proxy", "oauth2-proxy-portal")])
        live["items"].append(ego.yaml.safe_load(GRANT.format(ns="portal", inst="portal")))
        self.assertEqual(ego.unapplied(self.root, rev, live), [])

    def test_main_unapplied_reads_live_grants_from_stdin(self):
        import io
        import json
        import unittest.mock
        rev = git(self.tmp.name, "rev-parse", "HEAD").strip()
        stdin = io.StringIO(json.dumps({"items": []}))
        with unittest.mock.patch("sys.stdin", stdin):
            self.assertEqual(ego.main(["--root", str(self.root), "--unapplied", rev]), 1)
        stdin = io.StringIO(json.dumps({"items": [ego.yaml.safe_load(GRANT.format(ns="backlog", inst="admin"))]}))
        with unittest.mock.patch("sys.stdin", stdin):
            self.assertEqual(ego.main(["--root", str(self.root), "--unapplied", rev]), 0)


if __name__ == "__main__":
    unittest.main()
