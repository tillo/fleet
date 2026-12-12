#!/usr/bin/env python3
"""Render the egress proxy's host allow-list from egress-proxy/allowlist.yml.

infra-qo96q.3. The proxy is a CONNECT forward proxy: it sees the host name a client
asks for, tunnels the bytes, and decrypts nothing. Its allow-list lives in one
reviewable file (allowlist.yml); this tool turns it into the Envoy matcher block that
egress-proxy/envoy.yml carries, between two marker lines. tests/test_egress_proxy.py
regenerates and compares, so the checked-in block cannot drift from the file.

usage:  egress_allowlist.py check   # exit 1 when envoy.yml is stale (what CI runs)
        egress_allowlist.py render  # print the block
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIST = ROOT / "egress-proxy" / "allowlist.yml"
ENVOY = ROOT / "egress-proxy" / "envoy.yml"
BEGIN = "              # BEGIN GENERATED allow_dynamic_hosts (tools/egress_allowlist.py)"
END = "              # END GENERATED allow_dynamic_hosts"


def validate(document):
    """(mode, hosts), or ValueError naming the first bad entry."""
    mode = document.get("mode")
    if mode not in ("observe", "enforce"):
        raise ValueError(f"mode must be observe or enforce, not {mode!r}")
    hosts = document.get("hosts") or []
    if not isinstance(hosts, list):
        raise ValueError("hosts must be a list")
    for host in hosts:
        if not isinstance(host, str) or not host:
            raise ValueError(f"bad host entry {host!r}")
        if any(c in host for c in "/:* \t"):
            raise ValueError(f"{host!r}: no scheme, port, path or wildcard")
        if host.count(".") < 1:
            raise ValueError(f"{host!r}: not a host name")
    dupes = sorted({h for h in hosts if hosts.count(h) > 1})
    if dupes:
        raise ValueError(f"duplicate hosts: {dupes}")
    return mode, hosts


def matcher(host):
    """An Envoy StringMatcher for one entry: '.x' is the domain and its subdomains."""
    if host.startswith("."):
        return {"suffix": host}
    return {"exact": host}


def render(mode, hosts):
    """The Envoy lines that go between the markers, newline-terminated."""
    if mode == "observe":
        return ("              # mode: observe — no allow_dynamic_hosts, so every host is "
                "tunnelled and logged\n")
    lines = ["              allow_dynamic_hosts:", "                - safe_matchers:"]
    for host in sorted(hosts):
        (kind, value), = matcher(host).items()
        lines.append(f"                    - {kind}: {value}")
    return "\n".join(lines) + "\n"


def block(document):
    mode, hosts = validate(document)
    return render(mode, hosts)


def current(text):
    """The generated block as it stands in envoy.yml."""
    start = text.index(BEGIN) + len(BEGIN)
    block = text[start:text.index(END, start)]
    return block[1:] if block.startswith("\n") else block


def main(argv):
    import yaml
    want = block(yaml.safe_load(LIST.read_text()))
    if not argv or argv[0] not in ("check", "render"):
        print(__doc__, file=sys.stderr)
        return 2
    if argv[0] == "render":
        print(want, end="")
        return 0
    if current(ENVOY.read_text()) != want:
        print(f"MISSING/stale: the generated allow-list in {ENVOY.name} differs from "
              f"{LIST.name}. Run tools/egress_allowlist.py render and paste the block "
              "between its markers.", file=sys.stderr)
        return 1
    print("allow-list: envoy.yml matches allowlist.yml")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
