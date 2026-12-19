"""Media — who's watching.  uid media, folder Home.

Replaces the OpenObserve dashboard "Media — who's watching" (infra-4b4ei.5). Data: openobserve/vm-exporter
turns the Plex/Seerr collector streams into o2_plex_* / o2_seerr_* gauges every 5 min:
  o2_plex_status_*   latest 5 min (probe, sessions, transcodes, buffering, bandwidth, remote sessions)
  o2_plex_library_*  latest day per library
  o2_plex_plays_*    plays over the last 7 days per user / title / platform
  o2_plex_events_*   webhook events per type, last 5 min
  o2_seerr_requests_* latest 2 h
The live "now playing" list, the webhook event feed and per-user watch time stay in OpenObserve: they
are lists of individual events, not numbers.
Measured 2026-12-08: up 1, 0 sessions in the evening, 3 users with plays in 7 d, Seerr 12 users / 50 requests.
"""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, dashboard, stat, steps, table, target, timeseries, vmap)

L = Layout()
L.row("Now")
L.add(stat("Plex", [target("o2_plex_status_up", instant=True)], desc="Plex's own health probe, last 5 min.",
           mappings=vmap({0: ("DOWN", RED), 1: ("UP", GREEN)}), th=steps((None, RED), (1, GREEN)), nov="no data"), 4, 4)
L.add(stat("Streams", [target("o2_plex_status_sessions", instant=True)], desc="Active playback sessions.",
           decimals=0, th=steps((None, BLUE))), 4, 4)
L.add(stat("Transcoding", [target("o2_plex_status_transcodes", instant=True)],
           desc="Sessions Plex is transcoding (CPU-heavy). Direct play/stream is 0 here.",
           decimals=0, th=steps((None, GREEN), (2, AMBER), (4, RED))), 4, 4)
L.add(stat("Buffering", [target("o2_plex_status_buffering", instant=True)],
           desc="Sessions currently buffering: the server or the link can't keep up.",
           decimals=0, th=steps((None, GREEN), (1, AMBER), (2, RED))), 4, 4)
L.add(stat("Bandwidth", [target("o2_plex_status_bandwidth_kbps", instant=True)],
           desc="Total streaming bandwidth Plex reports.", unit="Kbits", decimals=0, th=steps((None, BLUE))), 4, 4)
L.add(stat("Remote streams", [target("o2_plex_status_wan_sessions", instant=True)],
           desc="Sessions coming from outside the LAN.", decimals=0, th=steps((None, BLUE))), 4, 4)

L.row("Over time")
L.add(timeseries("Streams, transcodes, buffering", [
    target("o2_plex_status_sessions", "streams"), target("o2_plex_status_transcodes", "transcoding", "B"),
    target("o2_plex_status_buffering", "buffering", "C"), target("o2_plex_status_wan_sessions", "remote", "D")],
    desc="Peak per 5-min window.", decimals=0, fill=0, calcs=("max",)), 12, 8)
L.add(timeseries("Bandwidth and availability", [
    target("o2_plex_status_bandwidth_kbps", "bandwidth"), target("o2_plex_status_up", "up", "B")],
    desc="Streaming bandwidth (Kbit/s) and the health probe (1 = up, right axis).", unit="Kbits", decimals=0,
    fill=10, calcs=("mean", "max"),
    overrides=[{"matcher": {"id": "byName", "options": "up"},
                "properties": [{"id": "custom.axisPlacement", "value": "right"}, {"id": "unit", "value": "none"},
                               {"id": "max", "value": 1}, {"id": "min", "value": 0},
                               {"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}}]}]), 12, 8)
L.add(timeseries("Webhook events per 5 min", [target("sum by (event) (o2_plex_events_events)", "{{event}}")],
                 desc="Plex webhook events by type (play, pause, resume, stop, scrobble, library.new …).",
                 decimals=0, draw="bars", stack=True, calcs=("sum",)), 24, 7)
L.panels[-1]["fieldConfig"]["defaults"]["noValue"] = "no events"

L.row("Last 7 days")
L.add(table("Plays per user", [target("sort_desc(o2_plex_plays_user_plays)", ref="A", instant=True, fmt="table"),
                               target("o2_plex_plays_user_titles", ref="B", instant=True, fmt="table")],
            desc="Plays and distinct titles per Plex user over 7 days.",
            organize={"excludeByName": {"Time 1": True, "Time 2": True, "__name__ 1": True, "__name__ 2": True},
                      "renameByName": {"plex_user": "user", "Value #A": "plays", "Value #B": "titles"}},
            sort=[{"displayName": "plays", "desc": True}]), 8, 10)
L.add(table("Most played", [target("sort_desc(o2_plex_plays_title_plays)", ref="A", instant=True, fmt="table"),
                            target("o2_plex_plays_title_users", ref="B", instant=True, fmt="table")],
            desc="Top 20 titles (a series counts as one title) over 7 days.",
            organize={"excludeByName": {"Time 1": True, "Time 2": True, "__name__ 1": True, "__name__ 2": True},
                      "renameByName": {"media_type": "type", "Value #A": "plays", "Value #B": "users"}},
            sort=[{"displayName": "plays", "desc": True}]), 10, 10)
L.add(table("By device platform", [target("sort_desc(o2_plex_plays_platform_plays)", ref="A", instant=True, fmt="table"),
                                   target("o2_plex_plays_platform_users", ref="B", instant=True, fmt="table")],
            desc="Plays per client platform over 7 days.",
            organize={"excludeByName": {"Time 1": True, "Time 2": True, "__name__ 1": True, "__name__ 2": True},
                      "renameByName": {"Value #A": "plays", "Value #B": "users"}},
            sort=[{"displayName": "plays", "desc": True}]), 6, 10)

L.row("Library and requests")
L.add(table("Library size", [target("o2_plex_library_items", ref="A", instant=True, fmt="table"),
                             target("o2_plex_library_episodes", ref="B", instant=True, fmt="table")],
            desc="Items (films / shows) and episodes per Plex library.",
            organize={"excludeByName": {"Time 1": True, "Time 2": True, "__name__ 1": True, "__name__ 2": True},
                      "renameByName": {"Value #A": "items", "Value #B": "episodes"}}), 8, 6)
for i, (name, desc) in enumerate((("users", "People with a Seerr account."), ("total", "Requests ever made."),
                                  ("pending", "Requests waiting for approval."), ("approved", "Approved, not yet available."),
                                  ("available", "Approved and in Plex."), ("declined", "Declined requests."))):
    L.add(stat(f"Seerr {name}", [target(f"o2_seerr_requests_{name}", instant=True)], desc=desc, decimals=0,
               th=steps((None, AMBER), (1, AMBER)) if name == "pending" else steps((None, BLUE))), 8 if i < 2 else 4, 3)

d = dashboard("media", "Media — who's watching", L.panels,
              "Plex and Seerr, from the collector streams in OpenObserve via openobserve/vm-exporter (o2_plex_*, "
              "o2_seerr_*). Replaces the OpenObserve dashboard of the same name; the live 'now playing' list and "
              "the webhook event feed stay there.", ["mdapi", "media", "plex"], time="now-7d", refresh="5m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
