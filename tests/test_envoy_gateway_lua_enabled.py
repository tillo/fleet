"""A Lua EnvoyExtensionPolicy needs Lua switched on in the Envoy Gateway controller.

Since Envoy Gateway v1.10 Lua policies are OFF by default
(EnvoyGateway.extensionApis.enableLua). With it off the controller marks every Lua
policy Invalid ("Skipping Lua EnvoyExtensionPolicy as feature is disabled in the
Gateway") and the routes it targets answer 500. Renovate's 1.8.6 -> 1.10.0 bump did
exactly that to eg-poc/rum, with no red pipeline.
"""
import functools
import unittest

import yaml

from tests import fleetlib

CONTROLLER = "envoy-gateway/fleet.yaml"


@functools.lru_cache(maxsize=1)
def lua_policies() -> tuple[str, ...]:
    """Every Lua EnvoyExtensionPolicy in a bundle manifest.

    Cached, and parsed through fleetlib.load_docs (parse-once per process): the two
    tests below ask for the same scan, and walking the tree per test cost 60 s of the
    suite (2026-12-11).
    """
    root = fleetlib.repo_root()
    found = []
    for path in sorted(root.glob("*/*.y*ml")):
        rel = path.relative_to(root).as_posix()
        for doc in fleetlib.load_docs(rel):
            if doc.get("kind") == "EnvoyExtensionPolicy" and (doc.get("spec") or {}).get("lua"):
                found.append(f"{path.parent.name}/{path.name}:{doc['metadata']['name']}")
    return tuple(found)


@functools.lru_cache(maxsize=1)
def lua_enabled() -> bool:
    values = yaml.safe_load((fleetlib.repo_root() / CONTROLLER).read_text())["helm"]["values"]
    api = values["config"]["envoyGateway"].get("extensionApis") or {}
    return api.get("enableLua") is True


class EnvoyGatewayLua(unittest.TestCase):
    def test_the_repo_ships_a_lua_policy(self):
        self.assertTrue(lua_policies(), "no Lua policy found: the scan below proves nothing")

    def test_lua_policies_have_lua_enabled_in_the_controller(self):
        if lua_policies():
            self.assertTrue(lua_enabled(),
                            f"{lua_policies()} need extensionApis.enableLua: true in {CONTROLLER}")


if __name__ == "__main__":
    unittest.main()
