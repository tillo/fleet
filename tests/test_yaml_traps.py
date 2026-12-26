"""Tests for the two bundle traps lint.py rejects (infra-r9mzd.183).

WHY. The envuassu webroot cutover (2026-12-12) lost 25 minutes to two mistakes
that no gate could see:

  * a kustomize patch declared a SECOND `volumes:` key. PyYAML and kustomize
    both accept it silently, the later key wins, and the earlier entry (the
    `-data-ceph` claim override) disappeared from every rendered pod. All three
    Deployments sat Pending on a claim that does not exist.
  * a PVC in a Helm-managed bundle declared
    `app.kubernetes.io/managed-by: Fleet`. Fleet stamps that label itself on
    chart objects, the objectset diff never matched, the bundle parked on
    `Modified` and held every later object in it -- including the Deployment
    repoint. Everything looked green while nothing was deploying.

Neither shape is unusual, and both were written by an agent that had read the
rule. A checklist line depends on the next session remembering; these do not.

Run: python3 -m unittest discover -s tests -p 'test_yaml_traps.py' -v
"""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).absolute().parents[1] / "tools" / "ci"))

import yaml_traps  # noqa: E402


class DuplicateKeysTest(unittest.TestCase):
    def test_clean_file_has_none(self):
        self.assertEqual(yaml_traps.duplicate_keys("a: 1\nb:\n  c: 2\n"), [])

    def test_top_level_duplicate_is_reported_with_its_line(self):
        self.assertEqual(yaml_traps.duplicate_keys("a: 1\nb: 2\na: 3\n"), [(3, "a")])

    def test_duplicate_inside_a_list_item_is_reported(self):
        text = (
            "spec:\n"
            "  containers:\n"
            "  - name: web\n"
            "    image: a\n"
            "    image: b\n"
        )
        self.assertEqual(yaml_traps.duplicate_keys(text), [(5, "image")])

    def test_the_real_shape_two_volumes_keys(self):
        text = (
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      volumes:\n"
            "      - name: data\n"
            "        persistentVolumeClaim:\n"
            "          claimName: nextcloud-aio-nextcloud-data-ceph\n"
            "      volumes:\n"
            "      - name: webroot\n"
            "        persistentVolumeClaim:\n"
            "          claimName: nextcloud-aio-nextcloud-rwo\n"
        )
        self.assertEqual(yaml_traps.duplicate_keys(text), [(8, "volumes")])

    def test_flow_mapping_duplicate_is_reported(self):
        self.assertEqual(yaml_traps.duplicate_keys("{a: 1, a: 2}\n"), [(1, "a")])

    def test_merge_key_is_not_a_duplicate(self):
        text = "base: &b\n  x: 1\nuse:\n  <<: *b\n  y: 2\n"
        self.assertEqual(yaml_traps.duplicate_keys(text), [])

    def test_explicit_key_may_override_a_merged_one(self):
        text = "base: &b\n  x: 1\nuse:\n  <<: *b\n  x: 2\n"
        self.assertEqual(yaml_traps.duplicate_keys(text), [])

    def test_second_document_is_checked(self):
        text = "a: 1\n---\nb: 1\nb: 2\n"
        self.assertEqual(yaml_traps.duplicate_keys(text), [(4, "b")])

    def test_quoted_and_bare_spellings_of_one_key_collide(self):
        self.assertEqual(yaml_traps.duplicate_keys('a: 1\n"a": 2\n'), [(2, "a")])

    def test_unparseable_text_is_left_to_the_parse_warning(self):
        # load_docs() already warns on this; the trap check must not double-report.
        self.assertEqual(yaml_traps.duplicate_keys("a: [unclosed\n"), [])


class ManagedByTest(unittest.TestCase):
    def test_label_in_a_plain_object_is_reported(self):
        doc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": "nextcloud-aio-nextcloud-rwo",
                "labels": {"app.kubernetes.io/managed-by": "Fleet"},
            },
        }
        self.assertEqual(
            yaml_traps.managed_by_labels([doc]),
            [("PersistentVolumeClaim", "nextcloud-aio-nextcloud-rwo",
              "app.kubernetes.io/managed-by=Fleet")],
        )

    def test_annotation_is_not_a_label(self):
        doc = {
            "kind": "ConfigMap",
            "metadata": {
                "name": "c",
                "annotations": {"app.kubernetes.io/managed-by": "Helm"},
            },
        }
        self.assertEqual(yaml_traps.managed_by_labels([doc]), [])

    def test_document_without_metadata_is_ignored(self):
        self.assertEqual(yaml_traps.managed_by_labels([{"kind": "Namespace"}]), [])

    def test_scalar_documents_are_ignored(self):
        self.assertEqual(yaml_traps.managed_by_labels(["just a string", None]), [])

    def test_other_labels_pass(self):
        doc = {
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "p", "labels": {"mdapi.ch/purpose": "x"}},
        }
        self.assertEqual(yaml_traps.managed_by_labels([doc]), [])


class HelmKustomizeDirsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _bundle(self, rel, spec):
        d = self.root / rel
        d.mkdir(parents=True, exist_ok=True)
        (d / "fleet.yaml").write_text(spec)
        return d

    def test_only_helm_bundles_with_a_kustomize_dir_are_returned(self):
        self._bundle(
            "helm-kust",
            "helm:\n  chart: c\nkustomize:\n  dir: kustomize\n",
        )
        self._bundle("kust-only", "kustomize:\n  dir: kustomize\n")
        self._bundle("helm-no-kust", "helm:\n  chart: c\n")
        (self.root / "helm-kust" / "kustomize").mkdir()

        self.assertEqual(
            yaml_traps.helm_kustomize_dirs(self.root),
            [(self.root / "helm-kust" / "kustomize").resolve()],
        )

    def test_excluded_bundles_are_skipped(self):
        self._bundle(
            "vendored",
            "helm:\n  chart: c\nkustomize:\n  dir: kustomize\n",
        )
        (self.root / "vendored" / "kustomize").mkdir()
        self.assertEqual(
            yaml_traps.helm_kustomize_dirs(
                self.root, exclude=lambda rel: rel.startswith("vendored/")
            ),
            [],
        )

    def test_unparseable_marker_is_skipped(self):
        self._bundle("broken", "helm: [\n")
        self.assertEqual(yaml_traps.helm_kustomize_dirs(self.root), [])

    def test_dir_must_stay_inside_the_bundle(self):
        self._bundle(
            "escape",
            "helm:\n  chart: c\nkustomize:\n  dir: ../outside\n",
        )
        self.assertEqual(yaml_traps.helm_kustomize_dirs(self.root), [])


if __name__ == "__main__":
    unittest.main()
