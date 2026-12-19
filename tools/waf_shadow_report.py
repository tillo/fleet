"""Per-host WAF shadow verdict over the acceptance window (infra-qwet.4 (b)).

Joins nginx's access log (ingress_access.req_id) with the shadow gateway's
verdict log (envoy_access.shadow_id) in OpenObserve, one query per day, and
grades each host:

  CLEAN   traffic on every day of the window, and Coraza never blocked (403) a
          request nginx answered without an error (status < 400; a request
          nginx already refused or failed is an error either way);
  REVIEW  at least one such request: read it before the host moves;
  THIN    clean, but too little traffic or a day without any: moves only after
          a logged review (user rule 2026-11-30; window 7 days, 2026-12-13).

Prints hosts and counts only, never a request. Exit 1 when any host is REVIEW.

    tools/waf_shadow_report.py [--days 7] [--min-requests 200] [--json]
"""
from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import subprocess
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass
from typing import Callable

DAY_US = 86_400_000_000
# One day in one join ran O2 out of hash-join memory (HTTP 400 "Resources
# exhausted", 2026-12-14), so each day is queried an hour at a time. A slice
# counts the nginx requests inside it; its range reaches MARGIN_US past both
# edges so a shadow line logged a little later still joins.
SLICE_US = 3_600_000_000
MARGIN_US = 300_000_000
SQL = (
    "SELECT i.vhost AS host, count(distinct i.req_id) AS n, "
    "count(distinct CASE WHEN e.status = 403 AND i.status < 400 THEN i.req_id END) AS shadow_only "
    "FROM (SELECT vhost, req_id, status FROM \"ingress_access\" "
    "WHERE uri <> '/_waf_shadow_mirror' AND _timestamp >= {start} AND _timestamp < {end}) i "
    "JOIN (SELECT shadow_id, status FROM \"envoy_access\" "
    "WHERE not_access_line IS NULL AND shadow_id IS NOT NULL) e "
    "ON i.req_id = e.shadow_id "
    "GROUP BY i.vhost"
)
O2 = "http://openobserve.openobserve.svc.cluster.local:5080"
RANK = {"REVIEW": 0, "THIN": 1, "CLEAN": 2}

Query = Callable[[str, int, int], list]


@dataclass
class HostVerdict:
    host: str
    verdict: str
    requests: int
    shadow_only: int
    days_seen: int


def verdicts(days: list[list[dict]], min_requests: int) -> list[HostVerdict]:
    agg: dict[str, list[int]] = {}
    for rows in days:
        for row in rows:
            a = agg.setdefault(row["host"], [0, 0, 0])
            a[0] += int(row["n"])
            a[1] += int(row["shadow_only"])
            a[2] += 1
    out = [HostVerdict(h, _grade(n, s, seen, len(days), min_requests), n, s, seen)
           for h, (n, s, seen) in agg.items()]
    return sorted(out, key=lambda v: (RANK[v.verdict], -v.requests, v.host))


def _grade(n: int, shadow_only: int, seen: int, window: int, min_requests: int) -> str:
    if shadow_only:
        return "REVIEW"
    if seen < window or n < min_requests:
        return "THIN"
    return "CLEAN"


def slice_sql(start: int, end: int) -> str:
    return SQL.format(start=start, end=end)


def collect(query: Query, days: int, end_us: int) -> list[list[dict]]:
    return [_day(query, end_us - (d + 1) * DAY_US) for d in reversed(range(days))]


def _day(query: Query, start: int) -> list[dict]:
    hosts: dict[str, list[int]] = {}
    for a in range(start, start + DAY_US, SLICE_US):
        for row in query(slice_sql(a, a + SLICE_US), a - MARGIN_US, a + SLICE_US + MARGIN_US):
            h = hosts.setdefault(row["host"], [0, 0])
            h[0] += int(row["n"])
            h[1] += int(row["shadow_only"])
    return [{"host": k, "n": n, "shadow_only": s} for k, (n, s) in hosts.items()]


def render(vs: list[HostVerdict]) -> str:
    lines = ["| host | verdict | requests | shadow-only blocks | days |",
             "| --- | --- | --- | --- | --- |"]
    lines += [f"| {v.host} | {v.verdict} | {v.requests} | {v.shadow_only} | {v.days_seen} |"
              for v in vs]
    return "\n".join(lines) + "\n"


def o2_query() -> Query:  # pragma: no cover - needs the cluster
    sec = json.loads(subprocess.check_output(
        ["kubectl", "--context", "mdapi-prod-direct", "-n", "openobserve", "get", "secret",
         "openobserve-admin", "-o", "json"]))["data"]
    user = base64.b64decode(sec["ZO_ROOT_USER_EMAIL"]).decode()
    pw = base64.b64decode(sec["ZO_ROOT_USER_PASSWORD"]).decode()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        urllib.request.ProxyHandler({}))
    opener.open(urllib.request.Request(  # name must equal the root email
        O2 + "/auth/login", json.dumps({"name": user, "email": user, "password": pw}).encode(),
        {"Content-Type": "application/json"}))

    def run(sql: str, start: int, end: int) -> list:
        body = {"query": {"sql": sql, "start_time": start, "end_time": end,
                          "from": 0, "size": 10_000}}
        resp = opener.open(urllib.request.Request(
            O2 + "/api/default/_search", json.dumps(body).encode(),
            {"Content-Type": "application/json"}))
        return json.load(resp)["hits"]
    return run


def main(argv: list[str] | None = None, query: Query | None = None, out=sys.stdout,
         clock: Callable[[], float] = time.time) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--min-requests", type=int, default=200)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    q = query or o2_query()
    vs = verdicts(collect(q, args.days, int(clock() * 1e6)), args.min_requests)
    out.write(json.dumps([asdict(v) for v in vs]) if args.json else render(vs))
    return 1 if any(v.verdict == "REVIEW" for v in vs) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
