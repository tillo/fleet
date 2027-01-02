"""paperless-kustodyan marks its own cookies Secure, in prod and in both QA copies.

Its image (mdapi/paperless-kustodyan) is now based on paperless-ngx 3.6.3, which has
PAPERLESS_COOKIE_SECURE (SESSION_, CSRF_ and LANGUAGE_COOKIE_SECURE). Before the rebase
the edge appended Secure instead (`proxy_cookie_flags ~ secure;`). DefectDojo IAST
findings 114091/114093/114094 (INSECURE_COOKIE) came from the QA copy, which has no
edge, so the setting belongs in the app. infra-7rog.41.19.
"""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (manifest, Deployment): every copy that runs the paperless-kustodyan image.
DEPLOYMENTS = [
    ("paperless-kustodyan/paperless.yml", "paperless-kustodyan"),
    ("qa/paperless-kustodyan/paperless-deploy.yml", "paperless"),
    ("qa/paperless-kustodyan/paperless-deploy.yml", "paperless-off"),
]


def _env(path: str, name: str) -> dict:
    for doc in yaml.safe_load_all((ROOT / path).read_text()):
        if doc and doc.get("kind") == "Deployment" and doc["metadata"]["name"] == name:
            (container,) = [c for c in doc["spec"]["template"]["spec"]["containers"]
                            if c["name"] == "paperless"]
            return {e["name"]: e.get("value") for e in container.get("env", [])}
    raise AssertionError(f"no Deployment {name} in {path}")


class PaperlessKustodyanMarksItsOwnCookiesSecure(unittest.TestCase):
    def test_cookie_secure_is_on_in_every_copy(self):
        for path, name in DEPLOYMENTS:
            with self.subTest(deployment=f"{path}:{name}"):
                self.assertEqual(_env(path, name).get("PAPERLESS_COOKIE_SECURE"), "true")

    def test_the_edge_does_not_rewrite_its_cookies(self):
        """One place decides Secure: the app. The edge rewrite would hide a regression."""
        for doc in yaml.safe_load_all((ROOT / "paperless-kustodyan/paperless.yml").read_text()):
            if doc and doc.get("kind") == "Ingress":
                annotations = doc["metadata"].get("annotations") or {}
                self.assertNotIn("proxy_cookie_flags", " ".join(annotations.values()))
        self.assertNotIn("set-cookie", (ROOT / "paperless-kustodyan/edge.yml").read_text())


if __name__ == "__main__":
    unittest.main()
