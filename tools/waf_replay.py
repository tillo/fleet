"""Replay recorded nginx WAF transactions through the Coraza port and diff verdicts.

Input: ModSecurity JSON audit lines (one per line), as the nginx edge writes to
pod stdout:

    kubectl logs <nginx pod> --since=24h | \
      CRS_DIR=... LOADCHECK=... tools/waf_replay.py --report

Why: the synthetic corpus (tests/waf-cases.tsv) covers the exceptions that can be
isolated; real traffic covers everything else — multi-rule payloads, odd
encodings, bodies — and it is the only oracle that is not derived from the same
translation the port itself uses.

⛔ PRIVACY: audit records carry real request lines, headers and bodies, and some
hosts serve customer content. This tool NEVER prints a request field: the report
is aggregate only (per host: agreement/mismatch counts) and the temp case file
is deleted before it exits. Do not add a --verbose that echoes case data.

Verdicts:
  nginx  block  <=> nginx DENIED the request: a 403 reply, or a message whose
                    details.disruptive is set. A bare 949110/949111 (inbound anomaly
                    score exceeded) is NOT a block on its own: on a host outside
                    the 1914 enforcing allowlist the engine is DetectionOnly, CRS
                    logs the score and the app still answers (measured 2026-12-13:
                    all 95 replay mismatches were exactly that, app 404s scored
                    930130/920440/949110 on DetectionOnly hosts).
  Coraza block  <=> loadcheck interrupts the same host+uri+body (GET/POST only;
                    other methods and bodies with tabs/newlines are skipped).

Measured 2026-11-30 (24 h, 4 pods): 2304 transactions, 2297 agree, 7 mismatch on 4
hosts. Every mismatch is a request nginx LOGGED but did not block (scoring rules
930130, header rules 920330/920450); loadcheck rebuilds the request with only
Host/UA/Accept, so rules that read other headers cannot be matched faithfully.
Since 2026-12-13 the case format carries a base64(JSON) header column
(coraza-extproc tools/loadcheck), and this tool sends the transaction's real
headers, so a header-reading rule can be replayed.
Exit: 0 when every replayed transaction agrees, 1 otherwise, 2 prerequisites missing.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

MAX_BODY = 64 * 1024
MAX_HEADERS_B64 = 8 * 1024
## Hop-by-hop and framing headers: rebuilding them changes the request shape and
## only produces noise (a replayed Content-Length against a rebuilt body, say).
SKIP_HEADERS = frozenset({"connection", "content-length", "transfer-encoding",
                          "expect", "keep-alive", "upgrade"})
ROOT = Path(__file__).resolve().parent.parent


def nginx_blocked(tx: dict) -> bool:
    code = str((tx.get("response") or {}).get("http_code") or "")
    if code:
        ## The WAF's deny/block replies are 403; an app's own 403 usually comes
        ## without any audit message, which the loop below cannot tell apart —
        ## so a record with NO message and a 403 is counted as allowed here and
        ## shows up as a mismatch rather than being silently trusted.
        if code == "403":
            return True
    for m in tx.get("messages") or []:
        det = m.get("details") or {}
        if det.get("disruptive") in (True, "true"):
            return True
    return False


def case_of(tx: dict):
    req = tx.get("request") or {}
    headers = {str(k).lower(): v for k, v in (req.get("headers") or {}).items()}
    host = headers.get("host")
    uri = req.get("uri") or ""
    if isinstance(uri, list):
        uri = uri[0] if uri else ""
    method = str(req.get("method") or "GET").upper()
    if not host or not uri or method not in ("GET", "POST"):
        return None
    body = req.get("body") or "-"
    if len(body) > MAX_BODY or "\t" in body or "\n" in body:
        return None
    if any(c in host for c in "\t\n") or any(c in uri for c in "\t\n"):
        return None
    hdrs = {}
    for k, v in headers.items():
        if k in SKIP_HEADERS or not isinstance(v, str):
            continue
        if any(c in v for c in "\t\n\r"):
            continue
        hdrs[k] = v
    hcol = ""
    if hdrs:
        enc = base64.b64encode(json.dumps(hdrs).encode()).decode()
        ## A case line stays bounded; a header set too large for that is
        ## replayed without headers rather than dropped.
        if len(enc) <= MAX_HEADERS_B64:
            hcol = enc
    return host, uri, body or "-", hcol, ("block" if nginx_blocked(tx) else "allow")


def build_conf(crs: Path, tmpdir: str) -> str:
    conf = Path(tmpdir) / "default.conf"
    lines = [
        "SecRuleEngine On",
        "SecRequestBodyAccess On",
        "SecResponseBodyAccess Off",
        *ROOT.joinpath("eg-edge/waf-global.conf").read_text().splitlines()[3:],
    ]
    for inc in ("crs-setup.conf", "plugins/*-config.conf", "plugins/*-before.conf",
                "rules/*.conf", "plugins/*-after.conf"):
        lines.append(f"Include {crs / inc}")
    conf.write_text("\n".join(lines) + "\n")
    return str(conf)


def run(conf: str, cases: list) -> list[str]:
    fd, tsv = tempfile.mkstemp(suffix=".tsv")
    try:
        with os.fdopen(fd, "w") as f:
            for host, uri, body, hcol, _ in cases:
                f.write(f"{host}\t{uri}\t{body}\tallow\t{hcol}\n")
        out = subprocess.run([os.environ["LOADCHECK"], conf, tsv],
                             capture_output=True, text=True, check=False)
    finally:
        os.unlink(tsv)
    verdicts = []
    for line in out.stdout.splitlines():
        p = line.split()
        if len(p) >= 2 and p[0] in ("ok", "FAIL"):
            verdicts.append(p[1])
    if len(verdicts) != len(cases):
        sys.exit(f"loadcheck returned {len(verdicts)} verdicts for {len(cases)} cases")
    return verdicts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--crs", default=os.environ.get("CRS_DIR", ""))
    args = ap.parse_args()
    if not args.crs or not os.environ.get("LOADCHECK"):
        print("need CRS_DIR and LOADCHECK", file=sys.stderr)
        return 2

    cases = []
    for line in sys.stdin:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            tx = (json.loads(line) or {}).get("transaction")
        except json.JSONDecodeError:
            continue
        if tx and (c := case_of(tx)):
            cases.append(c)
    if not cases:
        print("no replayable transactions", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as td:
        got = run(build_conf(Path(args.crs), td), cases)

    per_host = defaultdict(Counter)
    detail = Counter()
    for (host, _, _, _, expect), verdict in zip(cases, got):
        per_host[host][("agree" if verdict == expect else "MISMATCH")] += 1
        detail[(host, expect, verdict)] += 1
    mism = sum(c["MISMATCH"] for c in per_host.values())
    print(f"replayed {len(cases)} transactions: {len(cases) - mism} agree, {mism} mismatch")
    for host, c in sorted(per_host.items()):
        print(f"  {host:<44} agree={c['agree']:<5} mismatch={c['MISMATCH']}")
    mism_details = [k for k in detail if k[1] != k[2]]
    if mism_details:
        print("mismatch detail (host, nginx, coraza):")
        for k in sorted(mism_details):
            print(f"  {k[0]:<44} nginx={k[1]:<5} coraza={k[2]:<5} n={detail[k]}")
    return 0 if mism == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
