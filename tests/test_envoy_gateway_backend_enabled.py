"""A Backend (gateway.envoyproxy.io) needs the Backend API switched on in the controller.

It is OFF by default (EnvoyGateway.extensionApis.enableBackend). With it off, every
route naming a Backend gets ResolvedRefs=False, "Backend is disabled in Envoy Gateway
configuration", and answers 500. Measured on eg-poc on 2026-12-25.
harvester.mdapi.ch needs a Backend to reach the Harvester apiserver over TLS without
verifying its self-signed certificate, as nginx does (proxy-ssl-verify off; user
decision 2026-12-25, infra-qwet.9).
"""
import functools
import unittest

import yaml

from tests import fleetlib

CONTROLLER = "envoy-gateway/fleet.yaml"


@functools.lru_cache(maxsize=1)
def backends() -> tuple[str, ...]:
    found = []
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if doc.get("kind") == "Backend" and doc.get("apiVersion", "").startswith("gateway.envoyproxy.io/"):
                found.append(f"{rel}:{doc['metadata']['name']}")
    return tuple(found)


def backend_enabled(values: dict) -> bool:
    api = values["config"]["envoyGateway"].get("extensionApis") or {}
    return api.get("enableBackend") is True


def controller_values() -> dict:
    return yaml.safe_load((fleetlib.repo_root() / CONTROLLER).read_text())["helm"]["values"]


class EnvoyGatewayBackend(unittest.TestCase):
    def test_the_controller_enables_the_backend_api(self):
        # On before the first Backend lands, so a route never meets a disabled API.
        self.assertTrue(backend_enabled(controller_values()),
                        f"set extensionApis.enableBackend: true in {CONTROLLER}")

    def test_backends_have_the_api_enabled(self):
        if backends():
            self.assertTrue(backend_enabled(controller_values()), f"{backends()} need the Backend API")

    def test_the_check_reads_the_flag(self):
        self.assertFalse(backend_enabled({"config": {"envoyGateway": {}}}))
        self.assertFalse(backend_enabled({"config": {"envoyGateway": {"extensionApis": {"enableBackend": "true"}}}}))
        self.assertTrue(backend_enabled({"config": {"envoyGateway": {"extensionApis": {"enableBackend": True}}}}))


if __name__ == "__main__":
    unittest.main()
