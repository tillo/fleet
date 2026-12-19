"""Tests for the namespace-retirement gate (infra-r9mzd.40).

Run from tools/ci:  python3 -m unittest test_namespace_retirement -v
"""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import namespace_retirement as nr  # noqa: E402


FLEET_YML = """defaultNamespace: keel
namespaceLabels:
  cd.mdapi.ch: fleet
helm:
  chart: keel
"""

WORKLOAD = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: gitlab-agent
spec: {}
"""

NAMESPACE_OBJ = """apiVersion: v1
kind: Namespace
metadata:
  name: scrypted
"""

NAMESPACE_REFERENCED_ELSEWHERE = """apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
  namespace: shared-ns
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: job
  namespace: shared-ns
"""

DOCS = """# Kubernetes Namespaces

**Collaboration** — `paperless`, `joplin`, `tv-v3`.

The `keel` updater was retired.
"""

DOCS_WITHOUT = """# Kubernetes Namespaces

**Collaboration** — `paperless`, `joplin`.
"""


class ExtractionTests(unittest.TestCase):
    def test_fleet_default_namespace(self):
        self.assertEqual(nr.namespaces_of(FLEET_YML), {"keel"})

    def test_workload_metadata_namespace(self):
        self.assertEqual(nr.namespaces_of(WORKLOAD), {"gitlab-agent"})

    def test_namespace_object(self):
        self.assertEqual(nr.namespaces_of(NAMESPACE_OBJ), {"scrypted"})

    def test_repeated_namespace_is_deduped(self):
        self.assertEqual(nr.namespaces_of(NAMESPACE_REFERENCED_ELSEWHERE), {"shared-ns"})

    def test_broken_yaml_yields_nothing_rather_than_raising(self):
        self.assertEqual(nr.namespaces_of("defaultNamespace: [unclosed\n"), set())


class GateTests(unittest.TestCase):
    def test_flags_a_retired_namespace_the_docs_still_list(self):
        self.assertEqual(nr.still_documented({"keel"}, DOCS), ["keel"])

    def test_passes_when_the_docs_no_longer_list_it(self):
        self.assertEqual(nr.still_documented({"keel"}, DOCS_WITHOUT), [])

    def test_matches_a_codepan_name(self):
        self.assertEqual(nr.still_documented({"joplin"}, DOCS), ["joplin"])

    def test_does_not_match_a_prefix_of_another_namespace(self):
        self.assertEqual(nr.still_documented({"tv"}, DOCS), [])

    def test_does_not_match_a_suffix_of_another_namespace(self):
        self.assertEqual(nr.still_documented({"v3"}, DOCS), [])

    def test_result_is_sorted(self):
        self.assertEqual(nr.still_documented({"joplin", "keel", "paperless"}, DOCS),
                         ["joplin", "keel", "paperless"])


def _git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],
        check=True, capture_output=True, text=True,
    )


class RepoTests(unittest.TestCase):
    """The gate against a real repository, because its job is a git diff."""

    def setUp(self):
        self._cwd = os.getcwd()
        self.repo = pathlib.Path(tempfile.mkdtemp())
        _git(self.repo, "init", "-q")
        (self.repo / "old").mkdir()
        (self.repo / "old" / "fleet.yml").write_text(FLEET_YML)
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "add the bundle")
        self.base = subprocess.run(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        os.chdir(self.repo)

    def tearDown(self):
        os.chdir(self._cwd)

    def test_deleted_bundle_retires_its_namespace(self):
        _git(self.repo, "rm", "-q", "-r", "old")
        _git(self.repo, "commit", "-qm", "retire it")
        self.assertEqual(nr.namespaces_deleted_in(self.base), {"keel"})

    def test_namespace_still_declared_elsewhere_is_not_retired(self):
        (self.repo / "keeper").mkdir()
        (self.repo / "keeper" / "fleet.yml").write_text(FLEET_YML)
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "another bundle uses it")
        base = subprocess.run(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        _git(self.repo, "rm", "-q", "-r", "old")
        _git(self.repo, "commit", "-qm", "retire one of them")
        self.assertEqual(nr.namespaces_deleted_in(base), set())

    def test_no_deletion_retires_nothing(self):
        (self.repo / "new").mkdir()
        (self.repo / "new" / "fleet.yml").write_text("defaultNamespace: added\n")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "add, delete nothing")
        self.assertEqual(nr.namespaces_deleted_in(self.base), set())

    def test_main_fails_when_the_page_still_lists_it(self):
        _git(self.repo, "rm", "-q", "-r", "old")
        _git(self.repo, "commit", "-qm", "retire it")
        page = self.repo / "page.html"
        page.write_text(DOCS)
        self.assertEqual(nr.main(["--base", self.base, "--docs", str(page)]), 1)

    def test_main_passes_when_the_page_is_clean(self):
        _git(self.repo, "rm", "-q", "-r", "old")
        _git(self.repo, "commit", "-qm", "retire it")
        page = self.repo / "page.html"
        page.write_text(DOCS_WITHOUT)
        self.assertEqual(nr.main(["--base", self.base, "--docs", str(page)]), 0)

    def test_main_is_inconclusive_when_the_page_cannot_be_read(self):
        _git(self.repo, "rm", "-q", "-r", "old")
        _git(self.repo, "commit", "-qm", "retire it")
        self.assertEqual(
            nr.main(["--base", self.base, "--docs", "http://127.0.0.1:1/namespaces/"]), 2
        )


if __name__ == "__main__":
    unittest.main()
