#!/usr/bin/env python3
"""Every in-cluster backend of a litellm search tool is a Service this repo declares.

WHY THIS FILE EXISTS (2026-12-25, infra-8ww3)
litellm's `searxng` search tool calls http://searxng.openwebui.svc.cluster.local:8080, a
Service owned by the openwebui bundle, and that bundle `dependsOn: mdapi-prod-litellm`.
The runtime dependency therefore runs against the deploy order. The choice made: keep
SearXNG where it is (moving it means a new namespace, its edge route, SSO fence, netpol
and DAST enrolment, plus an edit of Open WebUI's searxng_query_url row in the PVC SQLite
DB) and make the hazard loud instead. A rename or move of that Service, or of the bundle
that owns it, used to break /v1/search only at call time, with nothing failing in git.
Now it fails here, in the MR that does it.

WHAT IS ASSERTED
For each `search_tools[*].litellm_params.api_base` in litellm/litellm-cm.yml that points
at `<svc>.<ns>.svc[.cluster.local]`, some tracked manifest declares a Service named <svc>
in namespace <ns> exposing that port.
"""

from __future__ import annotations

import unittest
import urllib.parse

import yaml

import fleetlib

CONFIG = "litellm/litellm-cm.yml"


def search_backends(cm_docs: list[dict]) -> list[tuple[str, str, str, int]]:
    """(tool name, service, namespace, port) for every in-cluster search backend."""
    out = []
    for doc in cm_docs:
        raw = (doc.get("data") or {}).get("config.yaml")
        if doc.get("kind") != "ConfigMap" or not raw:
            continue
        for tool in (yaml.safe_load(raw) or {}).get("search_tools") or []:
            base = (tool.get("litellm_params") or {}).get("api_base")
            url = urllib.parse.urlsplit(base or "")
            labels = (url.hostname or "").split(".")
            if len(labels) >= 3 and labels[2] == "svc":
                port = url.port or (443 if url.scheme == "https" else 80)
                out.append((tool["search_tool_name"], labels[0], labels[1], port))
    return out


def declared_services() -> set[tuple[str, str, int]]:
    """(name, namespace, port) for every Service port in a tracked manifest."""
    found = set()
    for rel in fleetlib.tracked_yaml():
        for doc in fleetlib.load_docs(rel):
            if doc.get("kind") != "Service":
                continue
            meta = doc.get("metadata") or {}
            for p in (doc.get("spec") or {}).get("ports") or []:
                found.add((meta.get("name"), meta.get("namespace"), p.get("port")))
    return found


class LitellmSearchBackendsAreDeclared(unittest.TestCase):
    def test_config_has_an_in_cluster_search_backend(self):
        # Guards the guard: if the parse finds nothing, the next test passes vacuously.
        self.assertTrue(search_backends(fleetlib.load_docs(CONFIG)))

    def test_every_in_cluster_search_backend_is_a_declared_service(self):
        services = declared_services()
        for tool, svc, ns, port in search_backends(fleetlib.load_docs(CONFIG)):
            with self.subTest(tool=tool):
                self.assertTrue(
                    (svc, ns, port) in services,
                    f"litellm search tool {tool!r} calls {svc}.{ns}:{port}, but no tracked "
                    f"manifest declares that Service port. Moving or renaming it breaks "
                    f"/v1/search at call time: update litellm/litellm-cm.yml in the same MR.")

    def test_a_missing_service_is_reported(self):
        cm = {"kind": "ConfigMap", "data": {"config.yaml": yaml.safe_dump({"search_tools": [
            {"search_tool_name": "x",
             "litellm_params": {"api_base": "http://gone.nowhere.svc.cluster.local:9"}},
            {"search_tool_name": "ext", "litellm_params": {"search_provider": "tavily"}}]})}}
        self.assertEqual(search_backends([cm]), [("x", "gone", "nowhere", 9)])
        self.assertNotIn(("gone", "nowhere", 9), declared_services())


if __name__ == "__main__":
    unittest.main()
