"""Sites we own load RUM from their own HTML, not from an ingress sub_filter.

WHY THIS EXISTS (2026-12-15, infra-2987):

RUM used to reach every instrumented site through a configuration-snippet on
its Ingress (Accept-Encoding cleared for HTML, then sub_filter put the rum.js
tag before </head>). configuration-snippet is the nginx surface the Envoy
Gateway edge (infra-qwet) does not reproduce, and RUM was its biggest user.
For the sites whose source we own, the tag now ships in the app:

- portal (start.mdapi.ch)                    mdapi/portal web/index.html
- start-request (start.mdapi.ch/request)     mdapi/dellambrogio lib/rum.php
- envuassu-site (envuassu.ch)                mdapi/envuassu _includes/head.html
- showcase (mdapi.ch, www.mdapi.ch)          showcase/showcase-cm.yml (here)

An ingress injection left on one of these would load the SDK twice. The
third-party apps (GitLab, Keycloak, Nextcloud, Roundcube, Windmill) keep their
snippet until each gets a native hook, so $rum_accept_encoding stays.
"""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SNIPPET = "nginx.ingress.kubernetes.io/configuration-snippet"
RUM_TAG = '<script defer src="https://rum.mdapi.ch/rum.js"></script>'

OWNED = [
    ("portal/portal.yml", "portal"),
    ("dellambrogio/start-request-ing.yml", "start-request"),
    ("envuassu/site/site.yml", "envuassu-site"),
    ("showcase/showcase-ing.yml", "showcase"),
]


def _docs(path: str):
    return [d for d in yaml.safe_load_all((ROOT / path).read_text()) if d]


def _annotations(path: str, name: str) -> dict:
    for doc in _docs(path):
        if doc.get("kind") == "Ingress" and doc["metadata"]["name"] == name:
            return doc["metadata"].get("annotations") or {}
    raise AssertionError(f"no Ingress {name} in {path}")


class RumLoadedByOwnedApps(unittest.TestCase):
    def test_owned_ingresses_do_not_inject_rum(self):
        for path, name in OWNED:
            with self.subTest(ingress=f"{path}:{name}"):
                snippet = _annotations(path, name).get(SNIPPET, "")
                self.assertNotIn("sub_filter", snippet)
                self.assertNotIn("$rum_accept_encoding", snippet)

    def test_showcase_page_carries_the_tag_once_in_head(self):
        (cm,) = [d for d in _docs("showcase/showcase-cm.yml") if d["metadata"]["name"] == "showcase-html"]
        html = cm["data"]["index.html"]
        self.assertEqual(html.count(RUM_TAG), 1)
        self.assertLess(html.index(RUM_TAG), html.index("</head>"))


if __name__ == "__main__":
    unittest.main()
