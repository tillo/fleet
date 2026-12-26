"""zot's integrity scrub runs in ONE pod, never in the serving replicas (infra-r9mzd.252).

WHY (2026-12-24): zot runs a full scrub on every pod start (~27 GiB read back from the
Ceph RGW). Both serving replicas share one S3 bucket, so the second scrub only repeats the
first. On 2026-12-23 the pair pulled up to 560 MB/s from RGW and the Ceph daemons serving it
stalled Ceph traffic between qui and qua for ~30 s (CephMonDownQuorumAtRisk). One worker per replica
(fleet !4405) still left ~170 MB/s for the pair. The owner chose to scrub in one place.

Shape: the serving Deployment `zot` keeps its 2 replicas with scrub OFF. A separate
`zot-scrubber` Deployment (1 pod, Recreate, not selected by the Service, PDB or scrape)
derives its config from the SAME config.json with derive.py from a ConfigMap. The script
turns scrub on and GC, retention and sync off, so the scrubber never deletes or fetches.
There is one config to edit and one derivation, and this test runs that derivation.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import fleetlib

TEMPLATE_RE = re.compile(r"\{\{.*?\}\}", re.S)


def serving_config() -> dict:
    docs = fleetlib.load_docs("zot/zot-s3-config-es.yml")
    es = [d for d in docs if d.get("kind") == "ExternalSecret" and d["metadata"]["name"] == "zot-s3-config"]
    return json.loads(TEMPLATE_RE.sub("x", es[0]["spec"]["target"]["template"]["data"]["config.json"]))


def scrubber_docs() -> dict[tuple[str, str], dict]:
    return {(d["kind"], d["metadata"]["name"]): d for d in fleetlib.load_docs("zot/zot-scrubber.yml")}


def derive(cfg: dict) -> dict:
    script = scrubber_docs()[("ConfigMap", "zot-scrubber-derive")]["data"]["derive.py"]
    with tempfile.TemporaryDirectory() as tmp:
        src, dst, code = Path(tmp, "in.json"), Path(tmp, "out.json"), Path(tmp, "derive.py")
        src.write_text(json.dumps(cfg))
        code.write_text(script)
        subprocess.run([sys.executable, "-I", str(code), str(src), str(dst)], check=True)
        return json.loads(dst.read_text())


def without_deletion(storage: dict) -> dict:
    return {k: v for k, v in storage.items() if k not in ("gc", "retention")}


def serving_deploy() -> dict:
    return [d for d in fleetlib.load_docs("zot/zot-deploy.yml") if d.get("kind") == "Deployment"][0]


def zot_container(deploy: dict) -> dict:
    return [c for c in deploy["spec"]["template"]["spec"]["containers"] if c["name"] == "zot"][0]


def selectors() -> list[dict]:
    out = []
    for rel in ("zot/zot-svc.yml", "zot/zot-pdb.yml", "zot/zot-scrape.yml"):
        for d in fleetlib.load_docs(rel):
            sel = d.get("spec", {}).get("selector")
            if sel:
                out.append(sel.get("matchLabels", sel))
    return out


class ServingReplicasDoNotScrub(unittest.TestCase):
    def test_serving_config_has_scrub_off(self):
        self.assertIs(serving_config()["extensions"]["scrub"]["enable"], False)


class ScrubberConfig(unittest.TestCase):
    def setUp(self):
        self.base = serving_config()
        self.cfg = derive(self.base)

    def test_scrub_is_on_with_the_serving_interval(self):
        self.assertIs(self.cfg["extensions"]["scrub"]["enable"], True)
        self.assertEqual(self.cfg["extensions"]["scrub"]["interval"], self.base["extensions"]["scrub"]["interval"])

    def test_scrubber_never_deletes_or_fetches(self):
        self.assertIs(self.cfg["storage"]["gc"], False)
        self.assertNotIn("retention", self.cfg["storage"])
        self.assertIs(self.cfg["extensions"]["sync"]["enable"], False)

    def test_storage_is_otherwise_the_serving_store(self):
        self.assertEqual(without_deletion(self.cfg["storage"]), without_deletion(self.base["storage"]))

    def test_one_worker(self):
        self.assertEqual(self.cfg["scheduler"]["numWorkers"], 1)


class ScrubberDeployment(unittest.TestCase):
    def setUp(self):
        self.deploy = scrubber_docs()[("Deployment", "zot-scrubber")]
        self.spec = self.deploy["spec"]

    def test_exactly_one_scrubber_even_during_a_rollout(self):
        self.assertEqual(self.spec["replicas"], 1)
        self.assertEqual(self.spec["strategy"]["type"], "Recreate")

    def test_nothing_that_serves_or_counts_zot_selects_it(self):
        labels = self.spec["template"]["metadata"]["labels"]
        for sel in selectors():
            self.assertFalse(all(labels.get(k) == v for k, v in sel.items()), f"{sel} selects the scrubber")

    def test_same_zot_image_as_the_serving_replicas(self):
        self.assertEqual(zot_container(self.deploy)["image"], zot_container(serving_deploy())["image"])

    def test_zot_serves_the_derived_config(self):
        pod = self.spec["template"]["spec"]
        init = pod["initContainers"][0]
        self.assertIn("/derive/derive.py", init["command"] + init.get("args", []))
        args = zot_container(self.deploy)["args"]
        self.assertEqual(args[0], "serve")
        self.assertNotEqual(args[1], "/etc/zot/config.json", "must not serve the scrub-off config")
        mounts = {m["mountPath"] for m in zot_container(self.deploy)["volumeMounts"]}
        self.assertIn(str(Path(args[1]).parent), mounts)

    def test_scrub_read_is_capped_at_50_mb_per_second(self):
        annotations = self.spec["template"]["metadata"].get("annotations", {})
        for key in ("kubernetes.io/ingress-bandwidth", "kubernetes.io/egress-bandwidth"):
            self.assertIn(key, annotations)
            self.assertLessEqual(bits_per_second(annotations[key]), MAX_SCRUB_BITS)


# The canal chain's bandwidth plugin shapes the pod veth to these annotations. 50 MB/s is
# the load the RGW and OSDs absorb next to client traffic (the node bonds are 2x10G); the
# uncapped scrubber peaked at ~145 MB/s, capped at ~54 MB/s.
MAX_SCRUB_BITS = 400 * 10**6
SI = {"": 1, "k": 10**3, "M": 10**6, "G": 10**9}


def bits_per_second(quantity: str) -> int:
    m = re.fullmatch(r"(\d+)([kMG]?)", quantity)
    if not m:
        raise ValueError(f"not a bandwidth quantity: {quantity!r}")
    return int(m.group(1)) * SI[m.group(2)]


if __name__ == "__main__":
    unittest.main()
