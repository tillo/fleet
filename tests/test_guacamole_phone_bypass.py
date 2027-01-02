"""jump.mdapi.ch's phone SSO bypass stays exactly as narrow as nginx's auth-snippet.

nginx (jump/guacamole.yml auth-snippet) skips the oauth2-proxy-admin check only for
User-Agent "; tenant-2[ ;)]" with a Guacamole token on /api/, /websocket-tunnel or /tunnel,
or on /api/(languages|patches|tokens). On the Envoy edge that is the HTTPRoute
guacamole-phone, which has no SecurityPolicy (user decision 2026-12-25, infra-qwet.9).
Every way it could widen (a match without the UA, a new path, a SecurityPolicy dropped
from the SSO route) is a hole in the seat's own front door.
"""
import unittest

from tests import fleetlib

FILE = "jump/edge-guacamole.yml"
UA = ".*; tenant-2[ ;)].*"
TOKEN_PATHS = {("PathPrefix", "/api/"), ("Exact", "/websocket-tunnel"), ("Exact", "/tunnel")}
OPEN_PATHS = {("Exact", f"{p}/api/{n}") for p in ("", "/guacamole") for n in ("languages", "patches", "tokens")}


def _docs(kind):
    return [d for d in fleetlib.load_docs(FILE) if d.get("kind") == kind]


def _route(name):
    return next(d for d in _docs("HTTPRoute") if d["metadata"]["name"] == name)


def _matches():
    return [m for r in _route("guacamole-phone")["spec"]["rules"] for m in r.get("matches", [])]


def _has_token(m):
    heads = {h["name"].lower() for h in m.get("headers", [])}
    query = {q["name"] for q in m.get("queryParams", [])}
    return "guacamole-token" in heads or "token" in query


class GuacamolePhoneBypass(unittest.TestCase):
    def test_every_match_requires_the_phone_user_agent(self):
        for m in _matches():
            with self.subTest(match=m):
                self.assertIn({"type": "RegularExpression", "name": "User-Agent", "value": UA}, m["headers"])

    def test_paths_are_only_the_nginx_ones(self):
        paths = {(m["path"]["type"], m["path"]["value"]) for m in _matches()}
        self.assertEqual(paths, TOKEN_PATHS | OPEN_PATHS)

    def test_token_paths_need_a_token(self):
        for m in _matches():
            if (m["path"]["type"], m["path"]["value"]) in TOKEN_PATHS:
                with self.subTest(match=m):
                    self.assertTrue(_has_token(m))

    def test_no_policy_on_the_bypass_and_sso_on_the_main_route(self):
        targets = {(t["kind"], t["name"]) for p in _docs("SecurityPolicy") for t in p["spec"]["targetRefs"]}
        self.assertIn(("HTTPRoute", "guacamole"), targets)
        self.assertNotIn(("HTTPRoute", "guacamole-phone"), targets)
        (main,) = [r for r in _route("guacamole")["spec"]["rules"]]
        self.assertFalse(main.get("matches", [{}])[0].get("headers"), "the SSO route must match everyone")

    def test_bypass_strips_client_authorization_like_the_sso_route(self):
        for r in _route("guacamole-phone")["spec"]["rules"]:
            removed = [x for f in r.get("filters", []) for x in f.get("requestHeaderModifier", {}).get("remove", [])]
            self.assertIn("Authorization", removed)


if __name__ == "__main__":
    unittest.main()
