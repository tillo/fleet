"""Every Unbound `redirect` local-zone is excluded from external-dns-mdapi.

WHY (2026-12-01, infra-bnr66, fix !3137): eg.mdapi.ch is a `redirect` local-zone in
split-horizon/unbound-cm.yml. An Ingress under it (pp.eg.mdapi.ch) made the
external-dns Unbound webhook write `local-data: "pp.eg.mdapi.ch. ... A ..."` into
split-horizon/unbound-generated. Unbound refuses local-data below a redirect zone
("local-data in redirect zone must reside at top of zone", fatal), so every NEW
unbound pod crash-looped for ten hours while the two old pods kept DNS up.

The fix is `--exclude-domains=<zone>` on external-dns-mdapi for each redirect zone,
and nothing enforced the pairing: the next redirect zone added without its
exclusion reproduces the outage. This pins it. The reverse is not required:
mirror/plex/ftth are excluded without being redirect zones.

⚠️ Adding the exclusion AFTER a record was written is not enough on its own: an
excluded domain is filtered from desired AND current, so policy=sync never deletes
the line already in unbound-generated — delete it by hand (memory
split_horizon_redirect_zone_vs_external_dns_record_crashloops_unbound_2026_12_01).
"""

from __future__ import annotations

import re
import unittest

import fleetlib

UNBOUND = "split-horizon/unbound-cm.yml"
EXTERNAL_DNS = "external-dns-mdapi/external-dns-mdapi.yml"

_REDIRECT = re.compile(r'^\s*local-zone:\s*"?([^"\s]+?)\.?"?\s+redirect\s*$', re.M)
_EXCLUDE = re.compile(r"^--exclude-domains=(.+)$")


def redirect_zones(unbound_conf: str) -> set[str]:
    """Zone names (no trailing dot) declared `redirect`; commented lines do not count."""
    live = "\n".join(line for line in unbound_conf.splitlines() if not line.lstrip().startswith("#"))
    return {z.lower() for z in _REDIRECT.findall(live)}


def excluded_domains(args: list[str]) -> set[str]:
    out = set()
    for arg in args:
        m = _EXCLUDE.match(arg)
        if m:
            out.update(d.strip().rstrip(".").lower() for d in m.group(1).split(",") if d.strip())
    return out


def missing_exclusions(unbound_conf: str, args: list[str]) -> set[str]:
    return redirect_zones(unbound_conf) - excluded_domains(args)


def _repo():
    conf = next(d for d in fleetlib.load_docs(UNBOUND) if d.get("kind") == "ConfigMap")["data"]["unbound.conf"]
    dep = next(d for d in fleetlib.load_docs(EXTERNAL_DNS) if d.get("kind") == "Deployment")
    args = [a for c in dep["spec"]["template"]["spec"]["containers"] for a in c.get("args") or []]
    return conf, args


class TheCheckItself(unittest.TestCase):
    def test_the_12_01_shape_is_caught(self):
        conf = 'server:\n  local-zone: "eg.mdapi.ch." redirect\n  local-data: "eg.mdapi.ch. A 192.168.1.191"\n'
        self.assertEqual({"eg.mdapi.ch"}, missing_exclusions(conf, ["--exclude-domains=mirror.mdapi.ch"]))

    def test_an_excluded_zone_passes_including_comma_lists(self):
        conf = '  local-zone: "eg.mdapi.ch." redirect\n  local-zone: "kgw.mdapi.ch" redirect\n'
        self.assertEqual(set(), missing_exclusions(conf, ["--exclude-domains=kgw.mdapi.ch,eg.mdapi.ch."]))

    def test_other_zone_types_and_comments_are_not_redirect_zones(self):
        conf = ('  local-zone: "home.tillo.ch." static\n'
                '  local-zone: "mdapi.ch." transparent\n'
                '  # local-zone: "old.mdapi.ch." redirect\n')
        self.assertEqual(set(), redirect_zones(conf))


class TheRepo(unittest.TestCase):
    def test_the_regex_reads_the_repo_s_local_zone_lines(self):
        # Guards the regex: if the config format changes and nothing matches, the
        # pairing check below would pass vacuously. The repo declares no redirect
        # zone since the gateway PoCs retired (2026-12-28), so the guard uses the
        # local-zone lines it does declare, retyped to redirect.
        conf, _ = _repo()
        lines = re.findall(r'(?m)^(\s*local-zone:\s*"[^"]+"\s+)\w+\s*$', conf)
        self.assertTrue(lines, f"no local-zone line found in {UNBOUND}")
        retyped = "\n".join(prefix + "redirect" for prefix in lines)
        self.assertEqual(len(redirect_zones(retyped)), len(set(lines)))

    def test_every_redirect_zone_is_excluded_from_external_dns(self):
        conf, args = _repo()
        missing = missing_exclusions(conf, args)
        self.assertEqual(set(), missing,
                         f"add --exclude-domains=<zone> to {EXTERNAL_DNS} for {sorted(missing)} "
                         f"(an Ingress under a redirect zone crash-loops every new Unbound pod)")


if __name__ == "__main__":
    unittest.main()
