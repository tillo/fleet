"""Every MySQL receiver of the OpenObserve dbmetrics collector targets a real Service.

A receiver pointing at a namespace with no MariaDB fails every scrape with
"no such host" and only adds log noise (infra-jme5q: ivodellambrogio runs a
static site, no database). The endpoint's Service must be declared in this repo,
and every ESO password the collector fetches must be used by some receiver.
"""

import re
import unittest

import yaml

from tests.fleetlib import load_docs, tracked_yaml

MANIFEST = "openobserve/o2-dbmetrics-collector.yml"


def collector_docs() -> dict:
    return {d["kind"]: d for d in load_docs(MANIFEST) if d["kind"] in ("ConfigMap", "ExternalSecret")}


def collector_config() -> dict:
    return yaml.safe_load(collector_docs()["ConfigMap"]["data"]["config.yaml"])


def declared_services() -> set[tuple[str, str]]:
    return {
        ((d.get("metadata") or {}).get("name"), (d.get("metadata") or {}).get("namespace"))
        for rel in tracked_yaml()
        for d in load_docs(rel)
        if d.get("kind") == "Service"
    }


class O2DbmetricsMysqlTargetsExist(unittest.TestCase):
    def test_every_mysql_endpoint_is_a_declared_service(self):
        services = declared_services()
        receivers = {k: v for k, v in collector_config()["receivers"].items() if k.startswith("mysql/")}
        self.assertTrue(receivers)
        for name, rx in receivers.items():
            host = rx["endpoint"].split(":")[0]
            svc, ns = host.split(".")[:2]
            self.assertTrue((svc, ns) in services, f"{name} targets {host}, which no manifest declares")

    def test_every_fetched_password_feeds_a_receiver(self):
        config_text = collector_docs()["ConfigMap"]["data"]["config.yaml"]
        used = set(re.findall(r"\$\{env:([A-Z0-9_]+)\}", config_text))
        template = collector_docs()["ExternalSecret"]["spec"]["target"]["template"]["data"]
        self.assertEqual(set(template) - used, set())


if __name__ == "__main__":
    unittest.main()
