"""The Coraza port must carry every behavioural line of the nginx WAF config.

The hybrid decision (bead infra-qwet.4): hosts that carry exceptions keep a
byte-level 1:1 port; everything else starts from CRS defaults. A silent drop of
one rule during translation is exactly the failure this file exists to stop —
so it checks, in order of severity:

* behaviour: Coraza LOADS the ported directives and reaches the same verdict
  the nginx edge reaches on a corpus (tests/run-waf-parity.sh, loadcheck);
* completeness: every rule id of the source appears in the ported output;
* honesty: only known nginx-only directives are dropped;
* portability: nothing in the output would fail Coraza's RE2 regex engine.
"""
import importlib.util
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent  # not resolve(): see test_edge_host_tool.py
sys.path.insert(0, str(ROOT / "tools"))
import waf_port  # noqa: E402


def load_ported():
    keep, drop = waf_port.ported(waf_port.source_conf())
    return keep, drop


class SourceParsing(unittest.TestCase):
    def test_continuations_are_joined_and_comments_dropped(self):
        text = "SecRule A \"id:1\"\n# comment\nSecRule B \\\n  \"id:2\"\n"
        self.assertEqual(waf_port.logical_directives(text),
                         ['SecRule A "id:1"', 'SecRule B "id:2"'])

    def test_the_estate_config_parses_into_rules(self):
        keep, _ = load_ported()
        ids = waf_port.rule_ids(keep)
        self.assertGreater(len(ids), 30, "far fewer rules than the estate config carries")


class Completeness(unittest.TestCase):
    def test_every_source_rule_id_is_ported(self):
        src = waf_port.logical_directives(waf_port.source_conf())
        keep, _ = load_ported()
        missing = set(waf_port.rule_ids(src)) - set(waf_port.rule_ids(keep))
        self.assertFalse(missing, f"rule ids lost in the port: {sorted(missing)}")

    def test_only_known_nginx_only_directives_are_dropped(self):
        _, drop = load_ported()
        unexpected = [d for d in drop if not d.startswith(waf_port.DROPPED_PREFIXES)]
        self.assertFalse(unexpected, f"unexpected drops: {unexpected}")

    def test_engine_state_rules_survive_verbatim(self):
        keep, _ = load_ported()
        joined = "\n".join(keep)
        for rid in ("1899", "1900", "1901", "1910", "1911", "1912", "1913", "1914"):
            self.assertIn(f"id:{rid},", joined, f"engine-state rule {rid} missing")

    def test_rule_ids_are_unique(self):
        keep, _ = load_ported()
        ids = waf_port.rule_ids(keep)
        self.assertEqual(len(ids), len(set(ids)))


class Portability(unittest.TestCase):
    LOOKAROUND = re.compile(r"\(\?[=!<]")

    def test_no_regex_coraza_cannot_compile(self):
        keep, _ = load_ported()
        offenders = [d[:120] for d in keep if self.LOOKAROUND.search(d)]
        self.assertFalse(offenders, f"RE2 rejects lookarounds: {offenders}")


class Behaviour(unittest.TestCase):
    """Coraza must load the port AND agree with nginx on the parity corpus."""

    def test_coraza_loads_and_matches_the_corpus(self):
        if not (ROOT / "eg-poc/waf-global.conf").exists():
            self.skipTest("run tools/waf_port.py first")
        cp = subprocess.run(
            [str(ROOT / "tests/run-waf-parity.sh")],
            cwd=ROOT, capture_output=True, text=True, timeout=900)
        if cp.returncode == 77:
            self.skipTest("harness prerequisites absent: " + cp.stdout.strip())
        self.assertEqual(cp.returncode, 0, cp.stdout[-4000:] + cp.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()


class LiveTestCopy(unittest.TestCase):
    """eg-poc/waf-global-test.yml must be what tools/waf_policy.py renders."""

    def test_the_test_copy_is_generated_and_substituted(self):
        import yaml
        docs = [d for d in yaml.safe_load_all(
            (ROOT / "eg-poc/waf-global-test.yml").read_text()) if d]
        kinds = [d["kind"] for d in docs]
        self.assertEqual(kinds, ["HTTPRoute", "EnvoyExtensionPolicy"])
        directives = docs[1]["spec"]["wasm"][0]["config"]["directives_map"]["default"]
        self.assertEqual(len(directives), len(waf_port.wasm_directives(load_ported()[0])))
        joined = "\n".join(directives)
        self.assertIn("cloud\\.eg\\.mdapi\\.ch", joined)
        self.assertNotIn("cloud\\.mdapi\\.ch", joined.replace("cloud\\.eg\\.mdapi\\.ch", ""))

    def test_the_live_copy_loads_the_crs_in_the_engine_order(self):
        """Without the CRS the ported rules only toggle engine state and remove
        rule ids from a rule set that is not there — the policy is Accepted and
        blocks NOTHING (measured 2026-11-30: LFI and the canary both 200)."""
        import yaml
        live = [d for d in yaml.safe_load_all(
            (ROOT / "eg-poc/waf-global-test.yml").read_text()) if d][1]
        ds = live["spec"]["wasm"][0]["config"]["directives_map"]["default"]
        self.assertIn("SecRequestBodyAccess On", ds)
        incs = [d for d in ds if d.startswith("Include")]
        self.assertEqual(incs, list(waf_port.CRS_INCLUDES))
        ## ported phase-1 state/ctl rules must precede the CRS they act on
        self.assertLess(max(i for i, d in enumerate(ds) if "id:1899," in d),
                        ds.index(waf_port.CRS_INCLUDES[0]))

    def test_plugin_globs_point_where_the_image_puts_plugins(self):
        """mdapi/coraza-wasm copies every CRS plugin (and the vendored Nextcloud
        exclusions) into crs/plugins/, i.e. @owasp_crs/plugins/. A glob on
        @owasp_crs/*-before.conf matches nothing, and Coraza loads it without a
        word: the Nextcloud plugin was absent on eg-edge until 2026-12-24
        (measured with tools/coraza_wasm_loadcheck, infra-qwet.19)."""
        for kind in ("config", "before", "after"):
            self.assertIn(f"Include @owasp_crs/plugins/*-{kind}.conf", waf_port.CRS_INCLUDES)
        self.assertEqual(
            [i for i in waf_port.CRS_INCLUDES if "-before." in i or "-after." in i or "-config." in i],
            [i for i in waf_port.CRS_INCLUDES if "@owasp_crs/plugins/" in i])

    def test_nextcloud_webdav_bodies_stream_past_the_waf(self):
        """Coraza in Envoy holds a WHOLE request body in the edge pod's memory
        while body access is on; Nextcloud desktop clients PUT 100 MB chunks
        in parallel on /remote.php/dav/ (30-day max 100,001,131 B, measured
        2026-12-24), against a 3 GiB pod limit. CRS is already off on that
        path (1924), so 1924 also turns body access off: coraza-proxy-wasm
        then returns Continue on the first chunk and the body streams
        (wasmplugin/plugin.go OnHttpRequestBody, IsRequestBodyAccessible)."""
        keep, _ = load_ported()
        at = next(i for i, d in enumerate(keep) if "id:1924," in d)
        rule = keep[at + 1]  # the chained URI rule carries the actions
        self.assertIn('"@beginsWith /remote.php/dav/"', rule)
        self.assertIn("ctl:requestBodyAccess=Off", rule)
        self.assertIn("ctl:ruleRemoveByTag=OWASP_CRS", rule)

    def test_coraza_loads_the_exact_live_rule_list(self):
        """Load the policy's own directive list (wasm aliases mapped to a local
        CRS tree) and check the test host end to end: the exception allows, the
        same attack outside it blocks, clean traffic passes."""
        import os, tempfile, yaml
        crs, lc = os.environ.get("CRS_DIR"), os.environ.get("LOADCHECK")
        if not (crs and lc):
            self.skipTest("CRS_DIR / LOADCHECK not set")
        live = [d for d in yaml.safe_load_all(
            (ROOT / "eg-poc/waf-global-test.yml").read_text()) if d][1]
        ds = live["spec"]["wasm"][0]["config"]["directives_map"]["default"]
        alias = (("@crs-setup-conf", f"{crs}/crs-setup.conf"),
                 ("@owasp_crs/plugins/", f"{crs}/plugins/"),
                 ("@owasp_crs/", f"{crs}/rules/"))
        out = []
        for d in ds:
            for a, real in alias:
                if d.startswith("Include") and a in d:
                    d = d.replace(a, real)
                    break
            out.append(d)
        host = "cloud.eg.mdapi.ch"
        cases = (f"{host}\t/remote.php/dav/?file=../../../../etc/passwd\t-\tallow\n"
                 f"{host}\t/?file=../../../../etc/passwd\t-\tblock\n"
                 f"{host}\t/?mdapi_waf_canary=$(cat/etc/passwd)\t-\tblock\n"
                 f"{host}\t/?q=hello\t-\tallow\n")
        with tempfile.TemporaryDirectory() as td:
            Path(td, "c.conf").write_text("\n".join(out) + "\n")
            Path(td, "c.tsv").write_text(cases)
            cp = subprocess.run([lc, f"{td}/c.conf", f"{td}/c.tsv"],
                                capture_output=True, text=True)
        self.assertEqual(cp.returncode, 0, cp.stdout[-2000:])

    def test_the_wasm_image_is_digest_pinned(self):
        text_ = (ROOT / "eg-poc/waf.yml").read_text()
        self.assertRegex(text_, r"coraza-wasm:[0-9.]+-mdapi\.\d+@sha256:[0-9a-f]{64}")


class Crs431ListFormat(unittest.TestCase):
    """CRS 4.31 matches 911100 as `|METHOD|` within tx.allowed_methods
    (REQUEST-901 default: '|GET| |HEAD| |POST| |OPTIONS|'). The nginx source
    still spells the CRS 4.22 form, 'GET HEAD POST'. Ported verbatim, EVERY
    request scored 911100 (+5) on Coraza and none on nginx: the WAF shadow's
    first night, 2026-12-14, 6748 of 7748 mirrored requests."""

    @staticmethod
    def methods(directives):
        for d in directives:
            m = re.search(r"setvar:tx\.allowed_methods=([^,\"]+)", d)
            if m:
                return m.group(1).strip()
        raise AssertionError("no tx.allowed_methods in the directives")

    def test_wasm_methods_are_pipe_delimited(self):
        got = self.methods(waf_port.wasm_directives(load_ported()[0]))
        self.assertRegex(got, r"^(\|[A-Z]+\| )*\|[A-Z]+\|$")

    def test_every_source_method_survives(self):
        src = self.methods(load_ported()[0]).split()
        got = self.methods(waf_port.wasm_directives(load_ported()[0]))
        self.assertEqual([m.strip("|") for m in got.split()], src)

    def test_nginx_artefact_keeps_the_source_spelling(self):
        ## eg-poc/waf-global.conf is the faithful port; only the wasm copy adapts.
        self.assertNotIn("|GET|", "\n".join(load_ported()[0]))


class GeneratedCopiesAreFresh(unittest.TestCase):
    """Both generated files must equal what their tool renders from the CURRENT
    nginx source. ntfy.mdapi.ch reached rules 1913/1914 in modsec-global-cm.yml
    without either file being regenerated (found 2026-12-14)."""

    def test_waf_global_conf(self):
        keep, _ = load_ported()
        self.assertEqual((ROOT / "eg-poc/waf-global.conf").read_text(), waf_port.render(keep))

    def test_waf_global_test_copy(self):
        import yaml
        import waf_policy
        text = (ROOT / "eg-poc/waf-global-test.yml").read_text()
        docs = [d for d in yaml.safe_load_all(text) if d]
        route, policy = docs[0], docs[1]
        pairs = [tuple(p.split("->")) for p in
                 re.search(r"config: (.*)\n", text).group(1).split(", ")]
        image = policy["spec"]["wasm"][0]["code"]["image"]["url"]
        self.assertEqual(text, waf_policy.render(
            pairs, route["metadata"]["name"], route["spec"]["hostnames"][0], image))
