"""No volume may be mounted INSIDE the agent's ~/.config/opencode.

o2-sre-agent v1.3.0 (Renovate, fleet a06089f3, 2026-12-26) prunes every entry of
/home/appuser/.config/opencode it did not generate before it starts opencode, and
refuses to start when one cannot be removed. A mount point cannot be removed: the
pod-lifetime emptyDir on .../opencode/node_modules made every start fail with
`GuardInstallFailed: ... [Errno 16] Device or resource busy: .../node_modules`, so the
pod crash-looped from 12-26 to 12-29 (625 restarts). The cold-start caches that still
help live OUTSIDE that directory (~/.cache/opencode, ~/.npm).
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

PRUNED = "/home/appuser/.config/opencode"


def agent_mount_paths() -> list[str]:
    docs = yaml.safe_load_all((repo_root() / "openobserve" / "o2-sre-agent.yml").read_text())
    dep = next(d for d in docs if d and d.get("kind") == "Deployment"
               and d["metadata"]["name"] == "o2-sre-agent")
    agent = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "agent")
    return [m["mountPath"].rstrip("/") for m in agent.get("volumeMounts", [])]


class O2SreAgentPrunedConfigDir(unittest.TestCase):
    def test_nothing_is_mounted_inside_the_pruned_dir(self):
        inside = [p for p in agent_mount_paths() if p.startswith(PRUNED + "/")]
        self.assertEqual(inside, [], "the agent prunes this directory at start and cannot remove a mount point")

    def test_the_caches_outside_it_stay(self):
        paths = agent_mount_paths()
        self.assertIn("/home/appuser/.cache/opencode", paths)
        self.assertIn("/home/appuser/.npm", paths)


if __name__ == "__main__":
    unittest.main()
