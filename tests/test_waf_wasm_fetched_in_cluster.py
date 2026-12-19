"""The WAF wasm image must never be fetched through the edge it protects.

infra-qwet.8, requirement 1 (measured 2026-11-30): eg-poc pulled its WAF from
zot.mdapi.ch, which resolves to the ingress VIP .191. During the 11-29 .191
takeover the fetch got CN=harvester.mdapi.ch, the policy went Invalid, and with
failOpen false every WAF route answered 500. Envoy Gateway never refetches on
its own, so the edge stayed broken until the controller restarted.

zot.internal.mdapi.ch is the in-cluster TLS front (zot/zot-internal-tls.yml):
it resolves to a ClusterIP through split horizon and never crosses the edge.
"""
import re
import unittest

from tests import fleetlib

INTERNAL = "zot.internal.mdapi.ch/"
WASM_URL = re.compile(r"^\s*url:\s*(\S*coraza-wasm\S*)", re.M)


def wasm_urls() -> list[tuple[str, str]]:
    root = fleetlib.repo_root()
    found = []
    for rel in fleetlib.tracked_files():
        if not rel.endswith((".yml", ".yaml")) or rel.startswith("tests/"):
            continue
        text = (root / rel).read_text(errors="replace")
        found += [(rel, m.group(1)) for m in WASM_URL.finditer(text)]
    return found


class WasmFetchPath(unittest.TestCase):
    def test_the_repo_has_wasm_policies(self):
        self.assertTrue(wasm_urls(), "no coraza-wasm url found: the check below proves nothing")

    def test_every_wasm_url_uses_the_in_cluster_front(self):
        bad = [f"{rel}: {url}" for rel, url in wasm_urls() if not url.startswith(INTERNAL)]
        self.assertEqual(bad, [], "wasm fetched through the edge:\n" + "\n".join(bad))

    def test_every_wasm_url_is_digest_pinned(self):
        bad = [f"{rel}: {url}" for rel, url in wasm_urls()
               if not re.search(r"@sha256:[0-9a-f]{64}$", url)]
        self.assertEqual(bad, [], "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
