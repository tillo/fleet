#!/usr/bin/env python3
"""A pinned image digest must resolve to a linux/amd64 image before it can merge (infra-r9mzd.23).

WHY THIS FILE EXISTS (2026-11-04)
fleet 80788d98 (Renovate "Update caddy Docker tag to v2.11.8", automerged 19:09Z) pinned
library/caddy:2.11.8-alpine@sha256:eb37f586...; Docker Hub served that digest as an OCI
index with ZERO manifests (a half-published official-image push, still empty on 11-05).
containerd: "no match for platform in manifest: not found", and k8s-mcp had 0 ready
replicas 20:01-23:20Z until a later digest refresh replaced it. Every gate was green: the
manifest is valid YAML, the ref is well-formed, and nothing asked the registry. A soak would
not have helped either: a broken index stays broken under its digest forever.

tools/ci/image-platforms.py now resolves every `image: ...@sha256:` line ADDED by the
commit range against its registry and fails unless it is (or indexes) a linux/amd64 image.
These tests pin its decisions offline; the registry calls run in fleet-validate.

2026-12-05: two holes let the same dead digest through a second time (infra-r9mzd.118).
The pin was a Helm `tag:` beside an unchanged `repository:`, which the `image:` regex never
saw, and it lived on zot.mdapi.ch, which was skipped as "in-house". zot is a pull-through
mirror of docker.io/ghcr.io/lscr.io/quay.io (zot/zot-s3-config-es.yml), so a zot ref under
a sync prefix is checked at its UPSTREAM, anonymously, exactly like a public one.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent
_spec = importlib.util.spec_from_file_location("image_platforms", ROOT / "tools" / "ci" / "image-platforms.py")
ip = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ip)

BAD = "eb37f58646a901dc7727cf448cae36daaefaba79de33b5058dab79aa4c04aefb"
GOOD = "e70b164da81ef698b3ad19af799ea6086ce6d9e48ed4079eb9fe26f6fbf14ee5"

# The incident diff, verbatim (git show 80788d98).
INCIDENT_DIFF = f"""\
diff --git a/k8s-mcp/k8s-mcp-deploy.yml b/k8s-mcp/k8s-mcp-deploy.yml
--- a/k8s-mcp/k8s-mcp-deploy.yml
+++ b/k8s-mcp/k8s-mcp-deploy.yml
@@ -93 +93 @@ spec:
-        image: library/caddy:2.11.7-alpine@sha256:{GOOD}
+        image: library/caddy:2.11.8-alpine@sha256:{BAD}
"""

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def index(*platforms):
    return {"mediaType": OCI_INDEX, "manifests": [
        {"digest": f"sha256:{n:064x}", "platform": {"os": o, "architecture": a}}
        for n, (o, a) in enumerate(platforms)]}


def single(config_digest="sha256:" + "c" * 64):
    return {"mediaType": OCI_MANIFEST, "config": {"digest": config_digest}}


class AddedRefs(unittest.TestCase):
    def test_the_incident_diff_yields_only_the_new_digest(self):
        self.assertEqual(ip.added_refs(INCIDENT_DIFF), [f"library/caddy:2.11.8-alpine@sha256:{BAD}"])

    def test_quotes_list_items_and_duplicates(self):
        diff = (f'+  - image: "ghcr.io/a/b:1@sha256:{GOOD}"\n'
                f"+    image: 'ghcr.io/a/b:1@sha256:{GOOD}'\n"
                f"+image: alpine:3@sha256:{BAD}\n")
        self.assertEqual(ip.added_refs(diff), [f"alpine:3@sha256:{BAD}", f"ghcr.io/a/b:1@sha256:{GOOD}"])

    def test_ignores_file_headers_removals_and_non_image_keys(self):
        diff = (f"+++ b/image: x@sha256:{BAD}\n-        image: x@sha256:{BAD}\n"
                f"+    tag: v1@sha256:{BAD}\n+  # image: x@sha256:{BAD}\n"
                f"+    image: ${{CI_DEPENDENCY_PROXY_GROUP_IMAGE_PREFIX}}/x:1@sha256:{BAD}\n")
        self.assertEqual(ip.added_refs(diff), [])


class SplitRef(unittest.TestCase):
    def test_docker_hub_short_names(self):
        self.assertEqual(ip.split_ref(f"library/caddy:2.11.8-alpine@sha256:{BAD}"),
                         ("registry-1.docker.io", "library/caddy", f"sha256:{BAD}"))
        self.assertEqual(ip.split_ref(f"alpine:3@sha256:{BAD}"),
                         ("registry-1.docker.io", "library/alpine", f"sha256:{BAD}"))
        self.assertEqual(ip.split_ref(f"docker.io/rclone/rclone@sha256:{BAD}"),
                         ("registry-1.docker.io", "rclone/rclone", f"sha256:{BAD}"))

    def test_other_registries_keep_host_and_drop_the_tag(self):
        self.assertEqual(ip.split_ref(f"ghcr.io/formbricks/formbricks:6.1.3@sha256:{BAD}"),
                         ("ghcr.io", "formbricks/formbricks", f"sha256:{BAD}"))
        self.assertEqual(ip.split_ref(f"localhost:5000/x@sha256:{BAD}"),
                         ("localhost:5000", "x", f"sha256:{BAD}"))


class Verdict(unittest.TestCase):
    def test_the_incident_index_with_zero_manifests_is_refused(self):
        self.assertIn("no linux/amd64", ip.verdict({"mediaType": OCI_INDEX, "manifests": []}, None))

    def test_an_index_with_linux_amd64_passes_and_attestations_do_not_count(self):
        self.assertIsNone(ip.verdict(index(("linux", "arm64"), ("linux", "amd64")), None))
        self.assertIn("linux/arm64, unknown/unknown",
                      ip.verdict(index(("linux", "arm64"), ("unknown", "unknown")), None))

    def test_a_single_manifest_is_judged_by_its_config(self):
        self.assertIsNone(ip.verdict(single(), {"os": "linux", "architecture": "amd64"}))
        self.assertIn("linux/arm64", ip.verdict(single(), {"os": "linux", "architecture": "arm64"}))

    def test_an_index_without_a_media_type_is_still_an_index(self):
        # mediaType is OPTIONAL in an OCI index; its manifests list is what makes it one.
        self.assertIsNone(ip.verdict({"manifests": index(("linux", "amd64"))["manifests"]}, None))

    def test_docker_v2_list_media_type_counts_as_an_index(self):
        lst = index(("linux", "amd64"))
        lst["mediaType"] = "application/vnd.docker.distribution.manifest.list.v2+json"
        self.assertIsNone(ip.verdict(lst, None))


class Bearer(unittest.TestCase):
    def test_parses_the_challenge(self):
        self.assertEqual(
            ip.parse_bearer('Bearer realm="https://ghcr.io/token",service="ghcr.io",'
                            'scope="repository:a/b:pull"'),
            ("https://ghcr.io/token", {"service": "ghcr.io", "scope": "repository:a/b:pull"}))

    def test_basic_or_missing_challenge_is_none(self):
        self.assertIsNone(ip.parse_bearer('Basic realm="Authorization Required"'))
        self.assertIsNone(ip.parse_bearer(""))


class Check(unittest.TestCase):
    """The orchestration, with the registry replaced by a dict."""

    def run_check(self, refs, manifests, configs=None, upstreams=None):
        def fetch_manifest(reg, repo, digest):
            got = manifests[(reg, repo, digest)]
            if isinstance(got, Exception):
                raise got
            return got

        def fetch_config(reg, repo, digest):
            return (configs or {})[digest]

        return ip.check(refs, fetch_manifest, fetch_config, upstreams)

    def test_the_incident_fails_and_its_fix_passes(self):
        reg, repo = "registry-1.docker.io", "library/caddy"
        manifests = {(reg, repo, f"sha256:{BAD}"): {"mediaType": OCI_INDEX, "manifests": []},
                     (reg, repo, f"sha256:{GOOD}"): index(("linux", "amd64"))}
        bad = self.run_check([f"library/caddy:2.11.8-alpine@sha256:{BAD}"], manifests)
        self.assertEqual(len(bad.failures), 1)
        self.assertIn("caddy", bad.failures[0])
        good = self.run_check([f"library/caddy:2.11.7-alpine@sha256:{GOOD}"], manifests)
        self.assertEqual((good.failures, good.passed), ([], 1))

    def test_in_house_registries_are_skipped_not_failed(self):
        out = self.run_check([f"registry.mdapi.ch/mdapi/x@sha256:{BAD}",
                              f"zot.mdapi.ch/mdapi/y:latest@sha256:{BAD}"], {}, upstreams={})
        self.assertEqual((out.failures, out.passed, len(out.skipped)), ([], 0, 2))

    def test_a_zot_pull_through_ref_is_judged_at_its_upstream(self):
        digest = f"sha256:{BAD}"
        upstreams = {"registry-1.docker.io": ["library/redis"]}
        manifests = {("registry-1.docker.io", "library/redis", digest):
                     {"mediaType": OCI_INDEX, "manifests": []}}
        out = self.run_check([f"zot.mdapi.ch/library/redis:8.12.1-alpine@{digest}"],
                             manifests, upstreams=upstreams)
        self.assertEqual(len(out.failures), 1)
        self.assertIn("no linux/amd64", out.failures[0])

    def test_without_a_sync_map_every_zot_ref_fails_closed(self):
        out = self.run_check([f"zot.mdapi.ch/library/redis@sha256:{BAD}"], {})
        self.assertEqual(len(out.failures), 1)
        self.assertIn("pull-through map", out.failures[0])

    def test_an_unreachable_public_registry_fails_closed(self):
        ref = f"ghcr.io/a/b@sha256:{BAD}"
        out = self.run_check([ref], {("ghcr.io", "a/b", f"sha256:{BAD}"): OSError("timed out")})
        self.assertEqual(len(out.failures), 1)
        self.assertIn("timed out", out.failures[0])

    def test_a_single_manifest_without_a_config_fails_unverified(self):
        out = self.run_check([f"ghcr.io/a/b@sha256:{GOOD}"],
                             {("ghcr.io", "a/b", f"sha256:{GOOD}"): {"mediaType": OCI_MANIFEST}})
        self.assertEqual(len(out.failures), 1)
        self.assertIn("could not be verified", out.failures[0])

    def test_a_single_manifest_fetches_its_config(self):
        cfg = "sha256:" + "c" * 64
        out = self.run_check([f"ghcr.io/a/b@sha256:{GOOD}"],
                             {("ghcr.io", "a/b", f"sha256:{GOOD}"): single(cfg)},
                             {cfg: {"os": "linux", "architecture": "amd64"}})
        self.assertEqual((out.failures, out.passed), ([], 1))


class ReportAndBase(unittest.TestCase):
    def test_report_fails_the_job_only_on_failures(self):
        r = ip.Result()
        r.passed, r.skipped = 2, ["zot.mdapi.ch/x@sha256:1: in-house"]
        lines, rc = ip.report(r, n_refs=3, base="0123456789abcdef")
        self.assertEqual(rc, 0)
        self.assertEqual(lines[0], "skip  zot.mdapi.ch/x@sha256:1: in-house")
        self.assertEqual(lines[-1], "image-platforms: 3 added digest(s) since 0123456789ab: "
                                    "2 ok, 1 skipped, 0 failed")
        r.failures = ["library/caddy@sha256:eb37: no linux/amd64 in its index (has: nothing)"]
        lines, rc = ip.report(r, n_refs=3, base="0123456789abcdef")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  library/caddy@sha256:eb37", lines[1])

    def test_has_commit_asks_the_clone_itself(self):
        head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertTrue(ip.has_commit(head))
        self.assertFalse(ip.has_commit("2ed2bff4816c276846ccad6fe092d67a8086c368"))

    def test_a_missing_commit_leaves_nothing_in_the_job_log(self):
        # git's "fatal: Not a valid object name" would read as a failure in CI.
        code = ("import importlib.util,sys;"
                "s=importlib.util.spec_from_file_location('ip','tools/ci/image-platforms.py');"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                "sys.exit(0 if not m.has_commit('2ed2bff4816c276846ccad6fe092d67a8086c368') else 1)")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))

    def test_a_force_pushed_branch_falls_back_when_the_before_commit_is_gone(self):
        # Renovate force-pushes its rebased branch: CI_COMMIT_BEFORE_SHA is the OLD
        # tip, absent from the shallow clone, and `git diff <it> HEAD` exited 128,
        # failing fleet-validate on every rebase (renovate/image-digests, 2026-11-09).
        gone = lambda sha: False
        self.assertEqual(ip.diff_base({"CI_COMMIT_BEFORE_SHA": "bbb"}, gone), "HEAD~1")
        self.assertEqual(ip.diff_base({"CI_MERGE_REQUEST_DIFF_BASE_SHA": "aaa"}, gone), "HEAD~1")
        here = lambda sha: True
        self.assertEqual(ip.diff_base({"CI_COMMIT_BEFORE_SHA": "bbb"}, here), "bbb")

    def test_diff_base_prefers_the_mr_base_then_the_pushed_before(self):
        self.assertEqual(ip.diff_base({"CI_MERGE_REQUEST_DIFF_BASE_SHA": "aaa",
                                       "CI_COMMIT_BEFORE_SHA": "bbb"}, lambda sha: True), "aaa")
        self.assertEqual(ip.diff_base({"CI_COMMIT_BEFORE_SHA": "bbb"}, lambda sha: True), "bbb")
        # A new branch's first push reports forty zeros: nothing to diff against.
        self.assertEqual(ip.diff_base({"CI_COMMIT_BEFORE_SHA": "0" * 40}, lambda sha: True), "HEAD~1")
        self.assertEqual(ip.diff_base({}, lambda sha: True), "HEAD~1")


TAG_INCIDENT_DIFF = f"""\
diff --git a/oauth2-proxy/admin/values.yml b/oauth2-proxy/admin/values.yml
--- a/oauth2-proxy/admin/values.yml
+++ b/oauth2-proxy/admin/values.yml
@@ -50 +50 @@
-    tag: 8.12.1-alpine@sha256:{GOOD}
+    tag: 8.12.1-alpine@sha256:{BAD}
"""

VALUES_WITH_TAG = f"""\
redis-ha:
  image:
    repository: zot.mdapi.ch/library/redis
    tag: 8.12.1-alpine@sha256:{BAD}
  init:
    image:
      repository: alpine
      tag: "3"
"""


if __name__ == "__main__":
    unittest.main()


class HelmTagPins(unittest.TestCase):
    """A Helm `tag:` beside its `repository:` is a pin too (infra-r9mzd.118)."""

    def test_repository_and_tag_become_one_ref(self):
        self.assertEqual(ip.yaml_tag_refs(VALUES_WITH_TAG),
                         [f"zot.mdapi.ch/library/redis:8.12.1-alpine@sha256:{BAD}"])

    def test_a_chart_registry_sibling_names_the_registry(self):
        # horizon/values.yml: image.registry + image.repository + image.tag.
        text = f"""\
image:
  registry: zot.mdapi.ch
  repository: mdapi/horizon-ciphertrust
  tag: "2.10.2-b5@sha256:{BAD}"
"""
        self.assertEqual(ip.yaml_tag_refs(text),
                         [f"zot.mdapi.ch/mdapi/horizon-ciphertrust:2.10.2-b5@sha256:{BAD}"])

    def test_a_tag_without_a_repository_or_a_digest_is_ignored(self):
        self.assertEqual(ip.yaml_tag_refs("a:\n  tag: 1.2.3@sha256:" + "a" * 64 + "\n"), [])
        self.assertEqual(ip.yaml_tag_refs("a:\n  repository: x\n  tag: latest\n"), [])

    def test_only_tags_the_diff_adds_are_resolved(self):
        # The file also carries an unchanged pin: it is not this MR's business.
        other = "sha256:" + "d" * 64
        text = VALUES_WITH_TAG + f"b:\n  repository: zot.mdapi.ch/library/nginx\n  tag: 1@{other}\n"
        self.assertEqual(ip.added_tag_refs(TAG_INCIDENT_DIFF, lambda path: text),
                         [f"zot.mdapi.ch/library/redis:8.12.1-alpine@sha256:{BAD}"])

    def test_a_deleted_file_is_not_an_error(self):
        def gone(path):
            raise FileNotFoundError(path)
        self.assertEqual(ip.added_tag_refs(TAG_INCIDENT_DIFF, gone), [])


class ZotUpstreams(unittest.TestCase):
    """zot serves a synced repo at the UPSTREAM's path (no destination rewriting)."""

    def setUp(self):
        self.ups = ip.sync_upstreams((ROOT / "zot/zot-s3-config-es.yml").read_text())

    def test_the_real_config_maps_each_mirrored_registry(self):
        self.assertEqual(ip.upstream_repo("library/redis", self.ups),
                         ("registry-1.docker.io", "library/redis"))
        self.assertEqual(ip.upstream_repo("kyverno/kyverno", self.ups),
                         ("ghcr.io", "kyverno/kyverno"))
        self.assertEqual(ip.upstream_repo("linuxserver/sonarr", self.ups),
                         ("lscr.io", "linuxserver/sonarr"))
        self.assertEqual(ip.upstream_repo("oauth2-proxy/oauth2-proxy", self.ups),
                         ("quay.io", "oauth2-proxy/oauth2-proxy"))

    def test_an_image_zot_publishes_itself_has_no_upstream(self):
        self.assertIsNone(ip.upstream_repo("mdapi/backstage", self.ups))

    def test_prefixes_match_whole_path_components_and_globs(self):
        ups = {"registry-1.docker.io": ["library/python"], "ghcr.io": ["kyverno/**"]}
        self.assertEqual(ip.upstream_repo("library/python", ups),
                         ("registry-1.docker.io", "library/python"))
        self.assertIsNone(ip.upstream_repo("library/python-extra", ups))
        self.assertEqual(ip.upstream_repo("kyverno/kyverno", ups), ("ghcr.io", "kyverno/kyverno"))
        self.assertIsNone(ip.upstream_repo("kyvernox/kyverno", ups))
