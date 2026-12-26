"""The CI job that LOADS eg-edge/waf.yml must load it in the engine the edge runs
(infra-qwet.19).

tools/coraza_wasm_loadcheck pins the Coraza and coraza-wasilibs versions the
mdapi/coraza-wasm module is built with, and the waf-edge-coraza-load job pins
the CRS release. If the edge's wasm image moves to another CRS and the job does
not, CI would grade the policy against a rule set the edge does not run.
"""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent
JOB = "waf-edge-coraza-load"


def job() -> dict:
    return yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())[JOB]


def edge_wasm_tag() -> str:
    for d in yaml.safe_load_all((ROOT / "eg-edge/waf.yml").read_text()):
        if d and d.get("metadata", {}).get("name") == "waf":
            url = d["spec"]["wasm"][0]["code"]["image"]["url"]
            return re.search(r"coraza-wasm:([^@]+)@", url).group(1)
    raise AssertionError("eg-edge/waf.yml has no policy 'waf'")


def go_requires() -> dict:
    text = (ROOT / "tools/coraza_wasm_loadcheck/go.mod").read_text()
    return dict(re.findall(r"^\s+(\S+) (v\S+)", text, re.M))


class Pins(unittest.TestCase):
    def test_crs_release_is_the_one_in_the_edge_wasm_tag(self):
        crs = job()["variables"]["CRS_VERSION"]
        self.assertTrue(edge_wasm_tag().startswith(f"{crs}-mdapi."),
                        f"job CRS {crs} vs edge wasm tag {edge_wasm_tag()}")

    def test_crs_tarball_is_hash_checked(self):
        v = job()["variables"]
        self.assertRegex(v["CRS_SHA256"], r"^[0-9a-f]{64}$")
        self.assertIn('sha256sum -c', "\n".join(job()["script"]))

    def test_loader_runs_the_wasm_engine_versions(self):
        """mdapi/coraza-wasm Dockerfile CORAZA_VERSION / WASILIBS_VERSION: TinyGo
        cannot build Coraza >= 3.6, so these stay until that README says otherwise."""
        req = go_requires()
        self.assertEqual(req.get("github.com/corazawaf/coraza/v3"), "v3.3.3")
        self.assertEqual(req.get("github.com/corazawaf/coraza-wasilibs"), "v0.2.0")
        self.assertIn("coraza.rule.multiphase_evaluation", job()["variables"]["GOFLAGS"])

    def test_the_job_loads_the_live_policy_and_fails_instead_of_skipping(self):
        script = " ".join(job()["script"])
        self.assertIn("eg-edge/waf.yml tests/waf-edge-cases.tsv", script)
        self.assertIn("vendor/nextcloud-rule-exclusions/nextcloud-rule-exclusions-before.conf", script)
        self.assertNotIn("allow_failure", job())

    def test_the_job_runs_when_anything_it_loads_changes(self):
        changes = [c for r in job()["rules"] for c in r.get("changes", [])]
        for p in ("eg-edge/waf.yml", "tools/waf_*.py", "tests/waf-edge-cases.tsv",
                  "tools/coraza_wasm_loadcheck/**/*", "vendor/nextcloud-rule-exclusions/**/*"):
            self.assertIn(p, changes)


if __name__ == "__main__":
    unittest.main()
