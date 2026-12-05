"""A Lua EnvoyExtensionPolicy needs Lua switched on in the Envoy Gateway controller.

Since Envoy Gateway v1.10 Lua policies are OFF by default
(EnvoyGateway.extensionApis.enableLua). With it off the controller marks every Lua
policy Invalid ("Skipping Lua EnvoyExtensionPolicy as feature is disabled in the
Gateway") and the routes it targets answer 500. Renovate's 1.8.6 -> 1.10.0 bump did
exactly that to eg-poc/rum, with no red pipeline.
"""
import unittest

import yaml

from tests import fleetlib

CONTROLLER = "envoy-gateway/fleet.yaml"


def lua_policies() -> list:
    found = []
    for path in sorted(fleetlib.repo_root().glob("*/*.y*ml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if (isinstance(doc, dict) and doc.get("kind") == "EnvoyExtensionPolicy"
                    and (doc.get("spec") or {}).get("lua")):
                found.append(f"{path.parent.name}/{path.name}:{doc['metadata']['name']}")
    return found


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
