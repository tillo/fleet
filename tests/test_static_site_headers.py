"""Security headers on the sites built from our own code (infra-7rog.31.29).

The weekly service-dast scan and the monthly dom-dast scan both read these sites at their
nginx Service, so the headers have to be set there, not at the ingress. What each site can
carry differs: tillo-pages loads no external asset and gets a policy that allows none;
rum-assets is fetched cross-origin by other sites, so its CORP must stay cross-origin or the
RUM bundle stops working; showcase embeds a vendor script, so it gets no CSP yet.

nginx drops every server-level add_header in a location that declares one of its own, which is
how a header quietly disappears from one path while still passing a grep of the file.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

from tests.fleetlib import repo_root

ROOT = Path(repo_root())
BASE = ("X-Content-Type-Options nosniff", "X-Frame-Options SAMEORIGIN",
        "Cross-Origin-Opener-Policy same-origin", "Referrer-Policy strict-origin-when-cross-origin")
SITES = {("showcase/showcase-cm.yml", "showcase-nginx"),
         ("tillo/pages-cm.yml", "tillo-pages-nginx"),
         ("rum-assets/rum-assets-deploy.yml", "rum-assets-nginx")}


def nginx(path, name):
    for d in yaml.safe_load_all((ROOT / path).read_text()):
        if d and d.get("kind") == "ConfigMap" and d["metadata"]["name"] == name:
            return d["data"]["default.conf"]
    raise AssertionError(f"{name} not in {path}")


def locations(conf):
    """The text of each location block."""
    out, rest = [], conf
    while "location" in rest:
        rest = rest.split("location", 1)[1]
        out.append(rest.split("location", 1)[0])
    return out


class Headers(unittest.TestCase):
    def test_every_site_sets_the_base_headers_at_its_server(self):
        for path, name in SITES:
            conf = nginx(path, name)
            self.assertIn("listen 8080", conf, path)
            self.assertIn("server_tokens off", conf, path)
            for header in BASE:
                self.assertIn(header, conf, (path, header))

    def test_a_location_with_its_own_headers_repeats_them(self):
        for path, name in SITES:
            for block in locations(nginx(path, name)):
                if "add_header" in block:
                    self.assertIn("X-Content-Type-Options nosniff", block, path)

    def test_tillo_pages_gets_a_policy_that_allows_no_third_party(self):
        conf = nginx("tillo/pages-cm.yml", "tillo-pages-nginx")
        self.assertIn("Content-Security-Policy \"default-src 'self'", conf)
        self.assertIn("frame-ancestors 'none'", conf)
        self.assertIn("object-src 'none'", conf)
        self.assertNotIn("unsafe-eval", conf)
        # server block and the live-page location both carry it
        self.assertEqual(conf.count("Content-Security-Policy"), 2)

    def test_rum_assets_stays_fetchable_from_other_origins(self):
        conf = nginx("rum-assets/rum-assets-deploy.yml", "rum-assets-nginx")
        self.assertIn("Cross-Origin-Resource-Policy cross-origin", conf)
        self.assertNotIn("Cross-Origin-Resource-Policy same-origin", conf)
        self.assertIn('Access-Control-Allow-Origin "*"', conf)

    def test_showcase_serves_the_config_from_the_confd_directory(self):
        # The ConfigMap key has to end in .conf and the mount must be the directory:
        # a single-file subPath mount would ignore a second file added later.
        deploy = yaml.safe_load((ROOT / "showcase/showcase-deploy.yml").read_text())
        mounts = deploy["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
        (conf,) = [m for m in mounts if m["name"] == "nginx"]
        self.assertEqual(conf["mountPath"], "/etc/nginx/conf.d")
        self.assertNotIn("subPath", conf)
        self.assertTrue(nginx("showcase/showcase-cm.yml", "showcase-nginx"))  # the key is default.conf


if __name__ == "__main__":
    unittest.main()
