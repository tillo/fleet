"""Per-host acceptance report for the WAF shadow (infra-qwet.4 (b) -> .9 waves).

The verdict a wave relies on, per host, over the user's 7-day window
(decision 2026-12-13): CLEAN = traffic on every day and Coraza never blocked a
request nginx let through; REVIEW = at least one such request; THIN = clean but
too little traffic to prove anything, so it moves only after a logged review
(the 11-30 rule: busiest hosts need the full clean window).
"""
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent  # not resolve(): see test_edge_host_tool.py
sys.path.insert(0, str(ROOT / "tools"))
import waf_shadow_report as r  # noqa: E402


def day(*rows):
    return [{"host": h, "n": n, "shadow_only": s} for h, n, s in rows]


class Verdicts(unittest.TestCase):
    def test_clean_needs_traffic_every_day_and_no_shadow_only_block(self):
        days = [day(("a", 500, 0)) for _ in range(7)]
        (v,) = r.verdicts(days, min_requests=0)
        self.assertEqual((v.host, v.verdict, v.requests, v.days_seen), ("a", "CLEAN", 3500, 7))

    def test_one_shadow_only_block_anywhere_means_review(self):
        days = [day(("a", 500, 0)) for _ in range(6)] + [day(("a", 500, 1))]
        (v,) = r.verdicts(days, min_requests=0)
        self.assertEqual((v.verdict, v.shadow_only), ("REVIEW", 1))

    def test_a_missing_day_is_thin_not_clean(self):
        days = [day(("a", 500, 0)) for _ in range(6)] + [day()]
        (v,) = r.verdicts(days, min_requests=0)
        self.assertEqual((v.verdict, v.days_seen), ("THIN", 6))

    def test_the_request_minimum_is_inclusive(self):
        ## 7 days x 10 = 70 requests: below 71 is THIN, at 70 it is enough.
        for minimum, want in ((71, "THIN"), (70, "CLEAN")):
            (v,) = r.verdicts([day(("a", 10, 0)) for _ in range(7)], min_requests=minimum)
            self.assertEqual(v.verdict, want, minimum)

    def test_review_wins_over_thin(self):
        (v,) = r.verdicts([day(("a", 1, 1))], min_requests=0)
        self.assertEqual(v.verdict, "REVIEW")

    def test_order_is_review_then_thin_then_clean_busiest_first(self):
        days = [day(("a-small", 300, 0), ("z-big", 900, 0), ("rev", 5, 2), ("thin", 1, 0))
                for _ in range(7)]
        got = [v.host for v in r.verdicts(days, min_requests=100)]
        self.assertEqual(got, ["rev", "thin", "z-big", "a-small"])

    def test_ties_sort_by_host_name(self):
        got = [v.host for v in r.verdicts([day(("b", 9, 0), ("a", 9, 0))], min_requests=0)]
        self.assertEqual(got, ["a", "b"])

    def test_window_is_the_number_of_days_given(self):
        (v,) = r.verdicts([day(("a", 500, 0)) for _ in range(3)], min_requests=0)
        self.assertEqual((v.verdict, v.days_seen), ("CLEAN", 3))


class Query(unittest.TestCase):
    SQL = r.slice_sql(7, 9)

    def test_sql_excludes_mirror_lines_and_coraza_text(self):
        self.assertIn("uri <> '/_waf_shadow_mirror'", self.SQL)
        self.assertIn("WHERE not_access_line IS NULL AND shadow_id IS NOT NULL) e", self.SQL)
        self.assertIn("i.req_id = e.shadow_id", self.SQL)
        self.assertIn("count(distinct i.req_id)", self.SQL)

    def test_join_sides_carry_only_the_columns_it_needs(self):
        # 2026-12-14: joining the bare streams carried every column into the
        # hash join and O2 answered 400 "Resources exhausted" on one full day.
        self.assertIn('(SELECT vhost, req_id, status FROM "ingress_access"', self.SQL)
        self.assertIn('(SELECT shadow_id, status FROM "envoy_access"', self.SQL)

    def test_shadow_only_means_nginx_answered_without_an_error(self):
        # User 2026-12-14: a request nginx already answered with an error (the
        # spider3.ch 404 scanner probes) gets an error under Coraza too, so a
        # Coraza 403 on it changes nothing for the visitor and is not counted.
        self.assertIn("WHEN e.status = 403 AND i.status < 400 THEN", self.SQL)

    def test_only_nginx_requests_inside_the_slice_count(self):
        self.assertIn("_timestamp >= 7 AND _timestamp < 9", self.SQL)

    def test_hourly_slices_with_a_margin_for_late_shadow_lines(self):
        calls = []
        r.collect(lambda sql, start, end: calls.append((sql, start, end)) or [], days=2,
                  end_us=10 * r.DAY_US)
        self.assertEqual(len(calls), 48)
        first, last = calls[0], calls[-1]
        self.assertEqual(first, (r.slice_sql(8 * r.DAY_US, 8 * r.DAY_US + r.SLICE_US),
                                 8 * r.DAY_US - r.MARGIN_US,
                                 8 * r.DAY_US + r.SLICE_US + r.MARGIN_US))
        self.assertEqual(last[2], 10 * r.DAY_US + r.MARGIN_US)

    def test_a_day_sums_its_slices_per_host(self):
        rows = iter([day(("a", 2, 1), ("b", 1, 0)), day(("a", 3, 0))] + [[]] * 22)
        (d,) = r.collect(lambda sql, start, end: next(rows), days=1, end_us=r.DAY_US)
        self.assertEqual(sorted(d, key=lambda x: x["host"]),
                         day(("a", 5, 1), ("b", 1, 0)))


class Render(unittest.TestCase):
    def test_markdown_has_one_row_per_host_and_the_counts(self):
        out = r.render(r.verdicts([day(("a", 5, 2))], min_requests=0))
        self.assertIn("| a | REVIEW | 5 | 2 | 1 |", out)
        self.assertTrue(out.endswith("|\n"))

    def test_main_prints_json_with_injected_query(self):
        buf = io.StringIO()
        rc = r.main(["--days", "2", "--min-requests", "0", "--json"], query=lambda s, a, b: day(("a", 50, 0)) if (a + r.MARGIN_US) % r.DAY_US == 0 else [],
                    out=buf, clock=lambda: 2 * 86_400.0)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())[0],
                         {"host": "a", "verdict": "CLEAN", "requests": 100,
                          "shadow_only": 0, "days_seen": 2})

    def test_main_ends_the_window_now_in_microseconds(self):
        ends = []
        r.main(["--days", "1"], query=lambda s, a, b: ends.append(b) or [],
               out=io.StringIO(), clock=lambda: 1000.0)
        self.assertEqual(ends[-1], 1_000_000_000 + r.MARGIN_US)

    def test_main_exits_1_when_any_host_needs_review(self):
        rc = r.main(["--days", "1"], query=lambda s, a, b: day(("a", 50, 3)), out=io.StringIO())
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
