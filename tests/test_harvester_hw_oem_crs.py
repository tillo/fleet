"""The hardware-specific /oem files as CloudInit CRs (infra-yxno).

Each CR carries one node's hand-placed /oem file byte for byte, under a new filename, behind
a gate label no node carries at merge time. So merging changes nothing on disk, and at each
node's window the label switches that node over (README, "Hardware- or node-specific").

The sha256 prefixes are the hand copies as measured over SSH on 2026-12-29. A CR whose
contents drift from them is no longer the file the node has been booting with.
"""
import glob
import hashlib
import os
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUNDLE = os.path.join(ROOT, "harvester-node-config")
GATE = ("mdapi.ch/oem-hw", "managed")

MEASURED = {
    "qua": {
        "94_io_scheduler": "118650ce", "95_fio_udev": "906e2228", "95b_lh_fio2_mount": "ba85209a",
        "96_fio_resize": "6966a9d2", "96_iomemory": "17f9cbd3", "96b_iomemory_vsl3": "b81cd7d8",
        "97_fio_etcd": "f1fc8fb2", "98_rook_ceph": "4eb9520e",
    },
    "qui": {
        "94_io_scheduler": "118650ce", "95_fio_udev": "c7b0db1d", "95b_lh_fio2_mount": "635eca68",
        "96_fio_resize": "6966a9d2", "96_iomemory": "421431ec", "97_fio_etcd": "c4e43b98",
        "98_rook_ceph": "4db89ba6",
    },
    "quo": {
        "94_io_scheduler": "118650ce", "95_fio_udev": "c7b0db1d", "95b_lh_fio2_mount": "0f1673f7",
        "95c_fio_discard": "13b3a819", "96_fio_resize": "6966a9d2", "96_iomemory": "421431ec",
        "97_fio_etcd": "083ba531", "98_rook_ceph": "4db89ba6",
    },
    "quarto": {
        "94_io_scheduler": "0ee15457", "95_fio_udev": "c7b0db1d", "95b_lh_fio_mount": "98b06bd5",
        "95c_lh_fio2_mount": "bc3ab530", "96_iomemory": "421431ec", "98_rook_ceph": "073bb2b4",
    },
}


def hw_crs():
    """{node: {stem: cr}} from every hw-oem-<node>.yml in the bundle."""
    out = {}
    for path in sorted(glob.glob(os.path.join(BUNDLE, "hw-oem-*.yml"))):
        node = os.path.basename(path)[len("hw-oem-"):-len(".yml")]
        with open(path) as fh:
            docs = [d for d in yaml.safe_load_all(fh) if d]
        out[node] = {d["spec"]["filename"][:-len(f"_mdapi_{node}.yaml")]: d for d in docs}
    return out


class HwOemCrs(unittest.TestCase):
    def test_every_measured_file_has_exactly_one_cr_per_node(self):
        got = {n: sorted(crs) for n, crs in hw_crs().items()}
        self.assertEqual(got, {n: sorted(files) for n, files in MEASURED.items()})

    def test_contents_are_the_measured_hand_copy_byte_for_byte(self):
        for node, crs in hw_crs().items():
            for stem, cr in crs.items():
                sha = hashlib.sha256(cr["spec"]["contents"].encode()).hexdigest()[:8]
                self.assertEqual(sha, MEASURED[node][stem], f"{node} {stem}")

    def test_selector_is_the_node_plus_the_gate_label_only(self):
        for node, crs in hw_crs().items():
            for stem, cr in crs.items():
                self.assertEqual(cr["spec"]["matchSelector"],
                                 {"kubernetes.io/hostname": node, GATE[0]: GATE[1]}, f"{node} {stem}")

    def test_new_filename_never_collides_with_a_hand_copy_and_keeps_its_boot_order(self):
        # A CR that names an existing hand copy's filename DELETES it on every node it does not
        # match (fleet.yaml): the _mdapi suffix keeps the merge inert. The stem prefix keeps
        # the boot order elemental derives from the filename.
        for node, crs in hw_crs().items():
            for stem, cr in crs.items():
                self.assertEqual(cr["spec"]["filename"], f"{stem}_mdapi_{node}.yaml")
                self.assertNotIn(cr["spec"]["filename"], {f"{s}.yaml" for s in MEASURED[node]})

    def test_filenames_are_unique_across_every_cloudinit_in_the_bundle(self):
        # The node-manager webhook denies a second CloudInit with a filename already in use,
        # whatever the selectors (fleet !4696: quarto and qui/quo both wanting
        # 96_iomemory_mdapi.yaml left the bundle ErrApplied).
        names = []
        for path in sorted(glob.glob(os.path.join(BUNDLE, "*.y*ml"))):
            with open(path) as fh:
                names += [d["spec"]["filename"] for d in yaml.safe_load_all(fh)
                          if isinstance(d, dict) and d.get("kind") == "CloudInit"]
        self.assertEqual(len(names), len(set(names)), sorted(n for n in names if names.count(n) > 1))

    def test_cr_names_are_unique_and_never_paused_false(self):
        names = [cr["metadata"]["name"] for crs in hw_crs().values() for cr in crs.values()]
        self.assertEqual(len(names), len(set(names)))
        for crs in hw_crs().values():
            for cr in crs.values():
                self.assertNotIn("paused", cr["spec"])


if __name__ == "__main__":
    unittest.main()
