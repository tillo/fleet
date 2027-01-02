"""Tests for the maxHistory cap lint.py enforces (infra-dghdy).

WHY. Every Helm revision of every bundle is a Secret, and every controller with
a cluster-wide Secret informer caches all of them. On 2026-12-15 there were
4331 release Secrets (282 MiB). The rancher-logging operator OOM-looped at 1Gi
on that cache (infra-r9mzd.114). This gate keeps new bundles from bringing the
old default of 25 back. A missing maxHistory is worse: Helm treats 0 as
unlimited.

Exemptions live in tools/ci/max_history_exempt.yaml, never as a comment in the
bundle. Fleet copies fleet.yaml content into some Bundles (vpa, cert-manager),
so a comment edit redeploys them and re-runs the very hooks the exemption is
there to avoid.

Run: python3 -m unittest discover -s tests -p 'test_max_history.py' -v
"""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).absolute().parents[1] / "tools" / "ci"))

import max_history  # noqa: E402


class MaxHistoryCap(unittest.TestCase):
    def test_five_passes(self):
        self.assertIsNone(max_history.problem("helm:\n  maxHistory: 5\n"))

    def test_below_five_passes(self):
        self.assertIsNone(max_history.problem("helm:\n  maxHistory: 3\n"))

    def test_twenty_five_is_rejected(self):
        msg = max_history.problem("helm:\n  maxHistory: 25\n")
        self.assertIn("25", msg)
        self.assertIn("max_history_exempt.yaml", msg)

    def test_six_is_rejected(self):
        self.assertIsNotNone(max_history.problem("helm:\n  maxHistory: 6\n"))

    def test_missing_is_rejected_as_unlimited(self):
        msg = max_history.problem("helm:\n  releaseName: x\n")
        self.assertIn("unlimited", msg)

    def test_exempt_bundle_passes_at_twenty_five(self):
        self.assertIsNone(max_history.problem("helm:\n  maxHistory: 25\n", exempt=True))

    def test_exempt_bundle_still_needs_a_value(self):
        self.assertIsNotNone(max_history.problem("helm:\n  releaseName: x\n", exempt=True))

    def test_bundle_without_helm_section_is_not_checked(self):
        self.assertIsNone(max_history.problem("defaultNamespace: x\n"))

    def test_target_customization_cannot_raise_the_cap(self):
        text = ("helm:\n  maxHistory: 5\n"
                "targetCustomizations:\n- name: prod\n  helm:\n    maxHistory: 25\n")
        self.assertIn("targetCustomizations", max_history.problem(text))


class ExemptionList(unittest.TestCase):
    def test_entries_are_read_with_reasons(self):
        got = max_history.load_exemptions("gitlab/fleet.yaml: hooks re-run\n")
        self.assertEqual(got, {"gitlab/fleet.yaml": "hooks re-run"})

    def test_entry_without_reason_is_rejected(self):
        with self.assertRaises(ValueError):
            max_history.load_exemptions("gitlab/fleet.yaml: ''\n")

    def test_empty_list_is_empty(self):
        self.assertEqual(max_history.load_exemptions(""), {})

    def test_entry_for_a_missing_bundle_is_stale(self):
        stale = max_history.stale({"gone/fleet.yaml": "x", "kept/fleet.yaml": "y"},
                                  {"kept/fleet.yaml"})
        self.assertEqual(stale, ["gone/fleet.yaml"])


if __name__ == "__main__":
    unittest.main()
