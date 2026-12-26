"""Renovate must not propose two bogus jumps for the sigstore stack.

rekor-server: upstream's newest release is v1.6.5, but the registry carries a
v99.99.x tag that docker versioning sorts above it (fleet!3357, closed
unmerged 2026-12-09).

mysql (the Trillian database under rekor/ctlog, pinned "8.4"): 8.4 is the LTS
line, and Renovate offered 26.7, an innovation release with no downgrade path
for the data dir (fleet!3355, closed unmerged 2026-12-09, user decision: hold
on 8.4).

Both caps are regexes, so a parse error fails closed. The test checks what
Renovate would accept, not the text of the rule.
"""

from __future__ import annotations

import json
import re
import unittest

from tests.fleetlib import repo_root

# The names Renovate matches packageRules against: registryAliases has already
# rewritten the zot.mdapi.ch mirror path to the upstream registry by then.
REKOR = "ghcr.io/sigstore/rekor/rekor-server"
MYSQL = "docker.io/library/mysql"
CT_SERVER = "ghcr.io/sigstore/scaffolding/ct_server"


def allowed_patterns(package):
    rules = json.loads((repo_root() / "renovate.json").read_text())["packageRules"]
    out = []
    for r in rules:
        if package in r.get("matchPackageNames", []) and "allowedVersions" in r:
            av = r["allowedVersions"]
            assert av.startswith("/") and av.endswith("/"), f"{package}: {av!r} is not a regex"
            out.append(re.compile(av[1:-1]))
    return out


def accepts(package, version):
    pats = allowed_patterns(package)
    return bool(pats) and all(p.search(version) for p in pats)


def alias_maps(node):
    if isinstance(node, dict):
        if isinstance(node.get("registryAliases"), dict):
            yield node["registryAliases"]
        for v in node.values():
            yield from alias_maps(v)
    elif isinstance(node, list):
        for v in node:
            yield from alias_maps(v)


def upstream_name(mirror_path):
    """The name every manager's registryAliases turns mirror_path into (they must agree)."""
    config = json.loads((repo_root() / "renovate.json").read_text())
    names = {_rewrite(mirror_path, m) for m in alias_maps(config)}
    assert len(names) == 1, f"managers disagree on {mirror_path}: {names}"
    return names.pop()


def _rewrite(mirror_path, aliases):
    for mirror, upstream in aliases.items():
        if mirror_path.startswith(mirror + "/"):
            return upstream + mirror_path[len(mirror):]
    return mirror_path


class SigstoreCapsTest(unittest.TestCase):
    def test_the_capped_names_are_what_the_aliases_produce(self):
        self.assertEqual(upstream_name("zot.mdapi.ch/library/mysql"), MYSQL)
        self.assertEqual(upstream_name("zot.mdapi.ch/sigstore/rekor/rekor-server"), REKOR)
        self.assertEqual(upstream_name("zot.mdapi.ch/sigstore/scaffolding/ct_server"), CT_SERVER)

    def test_ct_server_stays_on_scaffolding_v0(self):
        self.assertTrue(accepts(CT_SERVER, "v0.7.42"))
        self.assertTrue(accepts(CT_SERVER, "v0.8.0"))
        self.assertFalse(accepts(CT_SERVER, "v1.4.0"))

    def test_rekor_server_accepts_real_releases_only(self):
        self.assertTrue(accepts(REKOR, "v1.6.5"))
        self.assertTrue(accepts(REKOR, "v1.7.0"))
        self.assertTrue(accepts(REKOR, "v2.0.0"))
        self.assertFalse(accepts(REKOR, "v99.99.12"))

    def test_mysql_stays_on_the_8_4_lts(self):
        self.assertTrue(accepts(MYSQL, "8.4"))
        self.assertTrue(accepts(MYSQL, "8.4.7"))
        self.assertFalse(accepts(MYSQL, "26.7"))
        self.assertFalse(accepts(MYSQL, "9.5"))
        self.assertFalse(accepts(MYSQL, "8.40"))


if __name__ == "__main__":
    unittest.main()
