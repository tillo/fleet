#!/usr/bin/env python3
"""Hosted zones the eg-edge TLS passthrough catch-all must name (infra-qwet.12).

A GA TLSRoute needs hostnames (no bare "*"), so eg-edge/passthrough.yml lists a
wildcard and the apex for each zone below. After the DNAT flip, an SNI in a zone
missing here is refused at the TLS handshake instead of reaching nginx, so a new
hosted zone must be added here first.

    kubectl --context mdapi-prod-direct get ingress -A -o json > ing.json
    python3 tools/edge_catchall.py ing.json   # exit 1 + the missing zones

Zones are the last two labels: every hosted domain today is a second-level name
(measured 2026-12-14: 104 hosts in 11 zones; coders.ch and lithia.eu added
the same day, found only in server-alias annotations of the mail Ingresses).
"""
import json
import sys

ZONES = frozenset({
    "coders.ch", "coiffuredreams.ch", "dellambrogio.ch", "dellambrogio.com",
    "dellambrogio.net", "dellambrogio.org", "envuassu.ch", "ivodellambrogio.ch",
    "lithia.eu", "mdapi.ch", "mdapi.org", "spider3.ch", "tillo.ch",
})


def zone(host: str) -> str:
    return ".".join(host.split(".")[-2:])


def hostnames(zones) -> list[str]:
    return [name for z in sorted(zones) for name in (f"*.{z}", z)]


ALIAS = "nginx.ingress.kubernetes.io/server-alias"


def ingress_hosts(item: dict) -> set[str]:
    """Every name nginx answers for: rule hosts, TLS hosts and server-alias."""
    spec = item["spec"]
    hosts = {rule.get("host") for rule in spec.get("rules", [])}
    hosts.update(h for tls in spec.get("tls", []) for h in tls.get("hosts", []))
    alias = item.get("metadata", {}).get("annotations", {}).get(ALIAS, "")
    hosts.update(alias.replace(",", " ").split())
    return hosts - {None, ""}


def missing(ingresses: dict, zones) -> list[str]:
    hosts = {h for item in ingresses["items"] for h in ingress_hosts(item)}
    return sorted({zone(h) for h in hosts} - set(zones))


def main(argv: list[str]) -> int:
    with open(argv[1], encoding="utf-8") as f:
        gaps = missing(json.load(f), ZONES)
    for z in gaps:
        print(f"missing zone: {z}")
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
