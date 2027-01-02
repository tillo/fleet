#!/usr/bin/env python3
"""Only the CURRENT main may publish to the public mirror.

WHY (measured 2026-12-10): `resource_group: public-mirror` serialises the pushes, but
a resource group is served in the order jobs become READY, not commit order. Pipeline
73307 (created first) reached the queue LAST, after two newer pipelines — its older
orphan snapshot would have overwritten theirs. `.mirror/current-main-check.sh` asks
GitLab where main is and refuses (exit 3) when this pipeline did not build that commit.

Unknowns publish on purpose: no URL/SHA, or an ls-remote that cannot answer, leaves no
evidence of staleness, and refusing there would stop the mirror on a network blip.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

import fleetlib

CHECK = fleetlib.repo_root() / ".mirror" / "current-main-check.sh"


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True, check=True)


def make_origin(tmp: str) -> str:
    origin = os.path.join(tmp, "origin.git")
    git("init", "--bare", "-q", "-b", "main", origin)
    work = os.path.join(tmp, "work")
    git("init", "-q", "-b", "main", work)
    git("config", "user.email", "t@example.invalid", cwd=work)
    git("config", "user.name", "t", cwd=work)
    with open(os.path.join(work, "README"), "w") as f:
        f.write("origin\n")
    git("add", "README", cwd=work)
    git("commit", "-q", "-m", "one", cwd=work)
    git("push", "-q", origin, "main", cwd=work)
    return origin


def run(origin: str | None, sha: str | None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items()
           if k not in ("CI_REPOSITORY_URL", "CI_COMMIT_SHA")}
    if origin is not None:
        env["CI_REPOSITORY_URL"] = origin
    if sha is not None:
        env["CI_COMMIT_SHA"] = sha
    return subprocess.run(["bash", str(CHECK)], env=env, text=True, capture_output=True)


class CurrentMainCheck(unittest.TestCase):
    def test_refuses_when_main_moved_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(make_origin(tmp), "0" * 40)
            self.assertEqual(r.returncode, 3, r.stderr[-300:])
            self.assertIn("this pipeline built", r.stderr)

    def test_allows_when_this_pipeline_built_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin = make_origin(tmp)
            head = git("ls-remote", origin, "refs/heads/main").stdout.split()[0]
            self.assertEqual(run(origin, head).returncode, 0)

    def test_unknowns_publish(self):
        self.assertEqual(run(None, None).returncode, 0)
        self.assertEqual(run(None, "0" * 40).returncode, 0)


if __name__ == "__main__":
    unittest.main()
