#!/usr/bin/env python3
"""Tests for oo-plex-alerts.py (loaded by path: the name has hyphens).

    cd ~/fleet && python3 -m unittest discover -s openobserve/scripts -p '*_test.py'
"""
import importlib.util
import pathlib
import unittest

_spec = importlib.util.spec_from_file_location(
    "oo_plex_alerts", pathlib.Path(__file__).with_name("oo-plex-alerts.py"))
p = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(p)


def spec(name):
    return next(a for a in p.ALERTS if a["name"] == name)


class PlexDown(unittest.TestCase):
    """media_plex_down paged for every node-window shed (o2 infra-ccglp)."""

    def test_reads_plex_status(self):
        self.assertEqual(p.payload(spec("media_plex_down"))["stream_name"], "plex_status")

    def test_counts_only_failures_while_plex_is_meant_to_run(self):
        sql = spec("media_plex_down")["query_condition"]["sql"]
        self.assertIn("plex_up = 0", sql)
        self.assertIn("plex_scaled_down = 0", sql)
        self.assertIn("HAVING count(*) >= 5", sql)

    def test_keeps_the_o2_incident_the_mirror_reads(self):
        self.assertTrue(p.payload(spec("media_plex_down"))["creates_incident"])

    def test_keeps_the_live_cadence(self):
        tc = spec("media_plex_down")["trigger_condition"]
        self.assertEqual((tc["period"], tc["frequency"], tc["silence"]), (10, 5, 120))


class TranscodeSlow(unittest.TestCase):
    def test_still_reads_plex_now(self):
        self.assertEqual(p.payload(spec("plex_transcode_slow"))["stream_name"], "plex_now")

    def test_no_incident_unless_asked(self):
        self.assertFalse(p.payload(spec("plex_transcode_slow"))["creates_incident"])


class Payload(unittest.TestCase):
    def test_carries_the_spec_and_destination(self):
        body = p.payload(spec("media_plex_down"))
        self.assertEqual(body["destinations"], ["pushover_mdapi"])
        self.assertEqual(body["query_condition"], spec("media_plex_down")["query_condition"])
        self.assertTrue(body["enabled"])
        self.assertFalse(body["is_real_time"])


if __name__ == "__main__":
    unittest.main()
