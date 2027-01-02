"""Every pre-pull DaemonSet in jump/seat-prepull names the zot-pull Secret.

infra-r9mzd.270 (o2 infra-33onb), 2026-12-28: recovery-image-prepull held only public
images until envuassu Keycloak switched to zot.mdapi.ch/mdapi/keycloak-webhook-providers
(340a01cc). The sync bot added that ref (fleet !4568) to a DaemonSet with no
imagePullSecrets, so the new pod sat in ImagePullBackOff ("no basic auth credentials").
maxUnavailable 0 kept the old pods, and RecoveryImageNotPrepulled kept firing.

The recovery and zot-critical-live sets are rewritten from the live cluster, so what they
hold today says nothing about tomorrow. Each DaemonSet carries the Secret whatever it holds.
"""

from __future__ import annotations

import pathlib
import unittest

import yaml

PREPULL = pathlib.Path(__file__).resolve().parent.parent / "jump" / "seat-prepull"


def daemonsets() -> dict[str, dict]:
    out = {}
    for path in sorted(PREPULL.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind") == "DaemonSet":
                out[doc["metadata"]["name"]] = doc
    return out


class PrepullPullSecret(unittest.TestCase):
    def test_the_four_prepull_daemonsets_are_found(self):
        self.assertEqual(
            {"recovery-image-prepull", "seat-image-prepull",
             "zot-critical-image-prepull", "zot-critical-live-prepull"},
            set(daemonsets()))

    def test_every_prepull_daemonset_names_zot_pull(self):
        missing = [name for name, ds in daemonsets().items()
                   if {"name": "zot-pull"} not in
                   (ds["spec"]["template"]["spec"].get("imagePullSecrets") or [])]
        self.assertEqual([], missing)


if __name__ == "__main__":
    unittest.main()
