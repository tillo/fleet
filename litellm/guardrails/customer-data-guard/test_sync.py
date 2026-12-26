"""Tests for sync.py — stdlib only: python3 -m unittest discover -s . -t .

The live guardrail row carries the only copy of the Akeyless credential. Git holds
the same code with those four constants as placeholders. These tests pin the two
directions (live -> git for drift, git -> live for deploy) and the ways a deploy
must refuse rather than push something half-filled.
"""

import json
import unittest

import sync

LIVE = '''# header
akeyless_gw = "https://gw.example/v2"
akeyless_access_id = "p-abc123"
akeyless_access_key = "s3cr3t+/="
denylist_path = "/x/CUSTOMER_DENYLIST"
min_term_len = 3
'''

GIT = '''# header
akeyless_gw = "__FROM_LIVE_ROW__"
akeyless_access_id = "__FROM_LIVE_ROW__"
akeyless_access_key = "__FROM_LIVE_ROW__"
denylist_path = "__FROM_LIVE_ROW__"
min_term_len = 3
'''


class ExtractConstants(unittest.TestCase):
    def test_reads_all_four(self):
        c = sync.extract_constants(LIVE)
        self.assertEqual(c["akeyless_access_key"], 's3cr3t+/=')
        self.assertEqual(set(c), set(sync.CONSTANTS))

    def test_a_missing_constant_is_refused(self):
        with self.assertRaises(ValueError):
            sync.extract_constants(LIVE.replace('denylist_path = "/x/CUSTOMER_DENYLIST"\n', ""))

    def test_a_duplicated_constant_is_refused(self):
        with self.assertRaises(ValueError):
            sync.extract_constants(LIVE + 'akeyless_gw = "https://other/v2"\n')


class Sanitize(unittest.TestCase):
    def test_live_sanitises_to_the_git_form(self):
        self.assertEqual(sync.sanitize(LIVE), GIT)

    def test_no_credential_survives(self):
        out = sync.sanitize(LIVE)
        for secret in ("p-abc123", "s3cr3t", "gw.example", "CUSTOMER_DENYLIST"):
            self.assertNotIn(secret, out)


class Render(unittest.TestCase):
    def test_git_plus_live_constants_rebuilds_the_live_code(self):
        self.assertEqual(sync.render(GIT, sync.extract_constants(LIVE)), LIVE)

    def test_round_trip_is_identity(self):
        self.assertEqual(sync.render(sync.sanitize(LIVE), sync.extract_constants(LIVE)), LIVE)

    def test_a_template_without_a_placeholder_is_refused(self):
        # someone hard-coded a value in git: never deploy that over the live secret
        bad = GIT.replace('akeyless_access_key = "__FROM_LIVE_ROW__"', 'akeyless_access_key = "oops"')
        with self.assertRaises(ValueError):
            sync.render(bad, sync.extract_constants(LIVE))

    def test_a_stray_placeholder_elsewhere_is_refused(self):
        bad = GIT + 'extra = "__FROM_LIVE_ROW__"\n'
        with self.assertRaises(ValueError):
            sync.render(bad, sync.extract_constants(LIVE))

    def test_a_value_with_a_quote_is_refused_not_mangled(self):
        consts = dict(sync.extract_constants(LIVE), akeyless_access_key='a"b')
        with self.assertRaises(ValueError):
            sync.render(GIT, consts)


class Drift(unittest.TestCase):
    def test_identical_has_no_drift(self):
        self.assertEqual(sync.drift(GIT, LIVE), [])

    def test_a_code_change_is_drift_and_shows_no_secret(self):
        lines = sync.drift(GIT, LIVE.replace("min_term_len = 3", "min_term_len = 4"))
        self.assertTrue(lines)
        self.assertTrue(any("min_term_len = 4" in l for l in lines), lines)
        self.assertFalse(any("s3cr3t" in l for l in lines), lines)


class Pods(unittest.TestCase):
    def test_only_proxy_replicas_are_targets(self):
        names = ["litellm-85466d8764-nqwpf", "litellm-85466d8764-z2vzf",
                 "litellm-pg-1", "litellm-pg-2", "claude-shim-6d6ddd7b66-s7vpk"]
        self.assertEqual(sync.proxy_pods(names),
                         ["litellm-85466d8764-nqwpf", "litellm-85466d8764-z2vzf"])


class FakeCluster:
    """kubectl stand-in: a DB row plus per-pod in-memory registrations."""

    def __init__(self, live_code, pods=("litellm-aaaaaaaaaa-one11", "litellm-aaaaaaaaaa-two22")):
        self.row = {"guardrail_id": sync.GUARDRAIL_ID, "guardrail_name": "customer-data-guard",
                    "litellm_params": {"guardrail": "custom_code", "custom_code": live_code,
                                       "default_on": False}}
        self.pods = list(pods)
        self.patched = []
        self.preflight_ok = True
        self.lying_pod = None      # a replica whose PATCH reply does not carry the new code

    def __call__(self, args, stdin=None):
        if args[:3] == ["get", "pods", "-o"]:
            return 0, "\n".join(self.pods + ["litellm-pg-1"]), ""
        if args[0] == "exec":
            pod = args[args.index("exec") + 1]
            req = json.loads(stdin)
            if req["method"] == "GET":
                return 0, json.dumps(self.row), ""
            if req["path"] == "/guardrails/test_custom_code":
                ok = self.preflight_ok
                return 0, json.dumps({"success": ok, "result": {"action": "allow"},
                                      "error": None if ok else "boom",
                                      "error_type": None if ok else "CompileError"}), ""
            if req["method"] == "PATCH":
                self.patched.append(pod)
                if pod == self.lying_pod:
                    return 0, json.dumps({"litellm_params": {"custom_code": "stale"}}), ""
                self.row["litellm_params"] = req["body"]["litellm_params"]
                return 0, json.dumps(self.row), ""
        raise AssertionError(args)


class Main(unittest.TestCase):
    def setUp(self):
        self.out = []

    def run_main(self, argv, cluster, template=GIT):
        return sync.main(argv, kubectl=cluster, template=template, out=self.out.append)

    def test_diff_clean_exits_0(self):
        self.assertEqual(self.run_main(["diff"], FakeCluster(LIVE)), 0)

    def test_diff_drift_exits_1(self):
        self.assertEqual(self.run_main(["diff"], FakeCluster(LIVE.replace("= 3", "= 9"))), 1)

    def test_deploy_patches_every_replica_and_keeps_the_secret(self):
        c = FakeCluster(LIVE.replace("= 3", "= 9"))
        self.assertEqual(self.run_main(["deploy"], c), 0)
        self.assertEqual(c.patched, c.pods)
        self.assertEqual(c.row["litellm_params"]["custom_code"], LIVE)
        # every other litellm_param is carried over, not dropped
        self.assertEqual(c.row["litellm_params"]["default_on"], False)
        self.assertFalse(any("s3cr3t" in l for l in self.out), self.out)

    def test_deploy_stops_before_any_patch_when_preflight_fails(self):
        c = FakeCluster(LIVE.replace("= 3", "= 9"))
        c.preflight_ok = False
        self.assertEqual(self.run_main(["deploy"], c), 1)
        self.assertEqual(c.patched, [])
        self.assertTrue(any("CompileError" in l for l in self.out), self.out)

    def test_a_replica_that_does_not_store_the_code_stops_the_rollout(self):
        c = FakeCluster(LIVE.replace("= 3", "= 9"))
        c.lying_pod = c.pods[0]
        self.assertEqual(self.run_main(["deploy"], c), 1)
        self.assertEqual(c.patched, [c.pods[0]], "must stop at the first replica that failed")

    def test_a_single_replica_deployment_works(self):
        c = FakeCluster(LIVE.replace("= 3", "= 9"), pods=("litellm-aaaaaaaaaa-solo1",))
        self.assertEqual(self.run_main(["deploy"], c), 0)
        self.assertEqual(c.patched, ["litellm-aaaaaaaaaa-solo1"])
        self.assertEqual(self.run_main(["diff"], c), 0)

    def test_unknown_flags_are_a_usage_error_not_silently_ignored(self):
        for argv in (["deploy", "--forse"], ["deploy", "--force", "x"], ["diff", "--force"]):
            self.assertEqual(self.run_main(argv, FakeCluster(LIVE)), 2, argv)

    def test_deploy_with_nothing_to_change_patches_nothing(self):
        c = FakeCluster(LIVE)
        self.assertEqual(self.run_main(["deploy"], c), 0)
        self.assertEqual(c.patched, [])

    def test_deploy_force_repatches_every_replica_without_a_change(self):
        # after a pod roll on an old litellm a replica may need re-registering
        c = FakeCluster(LIVE)
        self.assertEqual(self.run_main(["deploy", "--force"], c), 0)
        self.assertEqual(c.patched, c.pods)

    def test_unknown_command_is_usage_error(self):
        self.assertEqual(self.run_main(["frobnicate"], FakeCluster(LIVE)), 2)


class KubectlBoundary(unittest.TestCase):
    """The real kubectl wrapper, against a fake binary on PATH."""

    def setUp(self):
        import os
        import shutil
        import tempfile
        self.os, self.shutil = os, shutil
        self.tmp = tempfile.mkdtemp()
        self.path = os.environ["PATH"]
        os.environ["PATH"] = f"{self.tmp}:{self.path}"
        p = os.path.join(self.tmp, "kubectl")
        with open(p, "w") as f:
            f.write('#!/bin/sh\necho "args:$*"; cat; echo err >&2; exit 3\n')
        os.chmod(p, 0o755)

    def tearDown(self):
        self.os.environ["PATH"] = self.path
        self.shutil.rmtree(self.tmp)

    def test_targets_the_context_and_namespace_and_passes_stdin(self):
        rc, out, err = sync._kubectl(["get", "pods"], stdin="payload")
        self.assertEqual(rc, 3)
        self.assertIn(f"--context {sync.CONTEXT} -n litellm get pods", out)
        self.assertIn("payload", out)
        self.assertEqual(err, "err\n")


if __name__ == "__main__":
    unittest.main()
