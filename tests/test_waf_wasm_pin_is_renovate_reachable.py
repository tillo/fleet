"""The WAF wasm pin must be something Renovate can actually move.

infra-qwet.8. The coraza-wasm image lives in an EnvoyExtensionPolicy `url:` field.
The kubernetes manager reads `image:` keys only, so without a custom manager the
pin is invisible: no MR, no dashboard row, no lookup failure, nothing. That is the
failure tests/test_every_pinned_image_is_renovate_reachable.py documents four
times over; the WAF is the one image a frozen pin hurts most, because a CRS fix
never arrives.

The extraction is replayed the way Renovate's regex manager does it (whole-file
haystack, global match, a *Template key wins over a capture group, and a
dependency without name + value + datasource is silently dropped), so a regex
that quietly stops matching fails here instead of going green.
"""
import json
import re
import unittest

from tests import fleetlib

JS_NAMED_GROUP = re.compile(r"\(\?<([A-Za-z][A-Za-z0-9]*)>")


def to_regex(raw: str) -> re.Pattern:
    body = raw[1:raw.rindex("/")] if raw.startswith("/") else re.escape(raw)
    return re.compile(body)


def wasm_files() -> list[str]:
    root = fleetlib.repo_root()
    return sorted(rel for rel in fleetlib.tracked_files()
                  if rel.endswith((".yml", ".yaml")) and not rel.startswith("tests/")
                  and "coraza-wasm" in (root / rel).read_text(errors="replace")
                  and "url:" in (root / rel).read_text(errors="replace"))


def config() -> dict:
    return json.loads((fleetlib.repo_root() / "renovate.json").read_text())


def managers_for(rel: str) -> list[dict]:
    return [cm for cm in config().get("customManagers", [])
            if any(to_regex(p).search(rel) for p in cm.get("managerFilePatterns", []))]


def extracted(manager: dict, content: str) -> list[dict]:
    deps = []
    for match_string in manager.get("matchStrings", []):
        rx = re.compile(JS_NAMED_GROUP.sub(r"(?P<\1>", match_string))
        for m in rx.finditer(content):
            dep = {k: v for k, v in m.groupdict().items() if v is not None}
            for key in ("depName", "packageName", "datasource", "currentValue"):
                template = manager.get(f"{key}Template")
                if template is not None:
                    dep[key] = template
            if (dep.get("depName") or dep.get("packageName")) and \
                    (dep.get("currentValue") or dep.get("currentDigest")) and dep.get("datasource"):
                deps.append(dep)
    return deps


class WasmPinIsRenovateReachable(unittest.TestCase):
    def test_the_repo_has_a_wasm_pin(self):
        self.assertTrue(wasm_files(), "no coraza-wasm url found: the checks below prove nothing")

    def test_every_wasm_pin_is_extracted_with_tag_and_digest(self):
        root = fleetlib.repo_root()
        for rel in wasm_files():
            content = (root / rel).read_text()
            deps = [d for cm in managers_for(rel) for d in extracted(cm, content)
                    if "coraza-wasm" in d.get("depName", "")]
            self.assertTrue(deps, f"{rel}: no customManager extracts the coraza-wasm pin")
            for dep in deps:
                self.assertRegex(dep["currentValue"], r"^\d+\.\d+\.\d+-mdapi\.\d+$", rel)
                self.assertRegex(dep["currentDigest"], r"^sha256:[0-9a-f]{64}$", rel)
                self.assertEqual(dep["datasource"], "docker", rel)

    def test_the_lookup_goes_to_the_registry_renovate_holds_a_login_for(self):
        # Renovate runs in CI, outside the cluster: zot.internal.mdapi.ch does not
        # resolve there, and hostRules carry credentials for zot.mdapi.ch only. The
        # tag lives in the same zot either way, so the lookup must use the public
        # name while the manifest keeps the internal one.
        hosts = {r.get("matchHost") for r in config().get("hostRules", [])}
        self.assertIn("zot.mdapi.ch", hosts)
        for rel in wasm_files():
            for cm in managers_for(rel):
                if "coraza-wasm" in json.dumps(cm):
                    self.assertEqual(cm.get("packageNameTemplate"), "zot.mdapi.ch/mdapi/coraza-wasm")

    def test_an_in_house_wasm_rebuild_is_opted_in(self):
        enabled = [r for r in config()["packageRules"]
                   if r.get("enabled") is True and "zot.mdapi.ch/mdapi/coraza-wasm"
                   in (r.get("matchPackageNames") or []) + (r.get("matchDepNames") or [])]
        self.assertTrue(enabled, "coraza-wasm is not opted in by any enabled packageRule")

    def test_the_wasm_follows_the_estate_automerge_policy(self):
        # Owner decision (fleet !2189, tests/test_minor_automerge_is_the_default.py):
        # minors automerge unless a MECHANICAL reason holds them, and caution about
        # what a CRS bump blocks is not one. Majors still wait for a person, which
        # that test checks for every package. Here: nothing may pin the wasm MR-only.
        held = [r.get("description", "")[:80] for r in config()["packageRules"]
                if r.get("automerge") is False
                and "zot.mdapi.ch/mdapi/coraza-wasm" in (r.get("matchPackageNames") or [])]
        self.assertEqual(held, [])

if __name__ == "__main__":
    unittest.main()
