#!/usr/bin/env python3
"""
OpenObserve alerts on Plex: media_plex_down (API availability from plex_status, in git since
2027-01-01, infra-ccglp) and plex_transcode_slow (infra-vywx1 / infra-r9mzd.140, 2026-12-07).

pms-docker is exempt from ContainerCpuThrottling: its CPU peaks were background library
work with no viewer. What matters to a viewer is a transcode falling behind real time,
read from the plex_now stream written by Windmill f/probe/media_activity_to_o2 (one row
per active session per minute). Same shape and destination as
oo-sidecar-push-alerts.py; idempotent (PUT by name, POST only when absent).
Run from the jump seat: python3 openobserve/scripts/oo-plex-alerts.py
"""
import base64
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

OO_HOST = "127.0.0.1"
OO_PORT = 15081
ORG = "default"

GATEWAY_URL = os.environ.get(
    "AKEYLESS_GATEWAY_URL", "https://cm.mdapi.ch/akeyless-api/")


def _akeyless(name):
    """Fetch a secret from Akeyless using the LOCAL akeyless CLI.

    Until 2026-09-02 this shelled out to `ssh mbptillo akeyless ...` because
    the machine running this script did not carry Akeyless credentials.
    mbptillo has been permanently retired, and the seat that replaced it —
    jump — carries its own working Akeyless profile (fixed 2026-08-08: the
    CLI ignores the profile's gateway_url key, so AKEYLESS_GATEWAY_URL has to
    be in the environment, and it was below .bashrc's non-interactive guard).
    That is why the gateway is passed explicitly here rather than trusted to
    the caller's shell: this script is run by hand, sometimes non-interactive,
    and a missing gateway fails as a confusing 404 on /api/derived-key rather
    than as a missing-variable error.
    """
    env = {**os.environ, "AKEYLESS_GATEWAY_URL": GATEWAY_URL}
    try:
        return subprocess.run(
            ["akeyless", "get-secret-value", "--name", name],
            capture_output=True, text=True, check=True, env=env,
        ).stdout.strip()
    except FileNotFoundError:
        raise SystemExit(
            "akeyless CLI not found on PATH. Run this from the jump seat "
            "(~/.local/bin/akeyless), which holds the credentials — the old "
            "'ssh mbptillo' proxy died with that machine on 2026-09-02.")
    except subprocess.CalledProcessError as e:
        raise SystemExit(
            f"akeyless get-secret-value --name {name} failed "
            f"(rc {e.returncode}): {(e.stderr or '').strip()[-300:]}")


DESTINATION_NAME = "pushover_mdapi"

ALERTS = [
    {
        "name": "plex_transcode_slow",
        "stream": "plex_now",
        "description": (
            "A Plex transcode ran slower than real time (speed < 1.0) for a playing or "
            "buffering session for 5+ of the last 10 min: the viewer is waiting. Check pms-docker CPU "
            "throttling and whether hardware transcoding was used (hw_transcode)."
        ),
        "trigger_condition": {"period": 10, "operator": ">=", "threshold": 1,
                              "frequency": 5, "frequency_type": "minutes",
                              "silence": 60, "tolerance_in_secs": 0},
        ## media_activity_to_o2 writes one plex_now row per session per minute. speed 0
        ## is the session just starting or paused, so only 0 < speed < 1 counts, and only
        ## when it holds for at least 5 of the 10 per-minute rows.
        "query_condition": {"type": "sql", "sql": (
            "SELECT player, count(*) AS slow_minutes, min(transcode_speed) AS worst "
            'FROM "plex_now" WHERE decision = \'transcode\' '
            "AND state IN ('playing', 'buffering') "
            "AND transcode_speed > 0 AND transcode_speed < 1 "
            "GROUP BY player HAVING count(*) >= 5")},
        "row_template": "{player}: transcode below real time for {slow_minutes} min (worst {worst}x)",
    },
    {
        ## Lived only in O2 until 2027-01-01. It paged for every node window: ~/bin/window_shed.py
        ## scales every Deployment in tv to 0 on purpose (infra-8f4.74), and a failed probe looked
        ## the same whether Plex had crashed or been shed (o2 row infra-ccglp; 12-27 and 12-31,
        ## every paging minute fell inside a spec.replicas=0 window). The probe now stamps each
        ## row with plex_scaled_down (1 = Deployment asks for 0 replicas; 0 when unreadable), so
        ## only failures while Plex is meant to run count. A shed left behind is
        ## WindowShedForgotten's (monitoring-rules/100-node-maintenance.yml).
        "name": "media_plex_down",
        "stream": "plex_status",
        "creates_incident": True,
        "description": (
            "Plex API availability from the Windmill media probe (every minute). Fires at >= 5 "
            "failed probes in 10 min while pms-docker is meant to run (plex_scaled_down = 0), "
            "which rides through an image-pull restart (~1-2 min) and a node-window shed, but "
            "catches a hung or crashed Plex that pod health would miss."
        ),
        "trigger_condition": {"period": 10, "operator": ">=", "threshold": 1,
                              "frequency": 5, "frequency_type": "minutes",
                              "silence": 120, "tolerance_in_secs": 0, "align_time": True},
        "query_condition": {"type": "sql", "sql": (
            'SELECT count(*) AS c FROM "plex_status" '
            "WHERE plex_up = 0 AND plex_scaled_down = 0 HAVING count(*) >= 5")},
        "row_template": (
            "Plex is not answering its API: {c} of the last 10 one-minute probes failed while it "
            "should be running (f/probe/media_activity_to_o2). Friends and family streams are "
            "down. Check pms-docker in ns tv (pod_logs, events) and the dashboard "
            "\"Media \u2014 who's watching\"."),
    },
]


def get_auth():
    pw = _akeyless("/mdapi/openobserve/o2/root-password")
    return base64.b64encode(f"tillo@tillo.ch:{pw}".encode()).decode()


def req(method, path, body=None, auth=None):
    url = f"http://{OO_HOST}:{OO_PORT}/api{path}"
    headers = {"Authorization": f"Basic {auth}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def payload(spec):
    return {
        "name": spec["name"],
        "description": spec["description"],
        "stream_name": spec["stream"],
        "stream_type": "logs",
        "destinations": [DESTINATION_NAME],
        "enabled": True,
        "is_real_time": False,
        "creates_incident": spec.get("creates_incident", False),
        "trigger_condition": spec["trigger_condition"],
        "query_condition": spec["query_condition"],
        "row_template": spec.get("row_template", ""),
    }


def ensure_alert(auth, spec):
    body = payload(spec)
    # List first: O2's alert POST is NOT an upsert — it returns 200 and creates a
    # new alert even when a same-named alert already exists, so POSTing before
    # checking is how re-runs pile up duplicate alerts. PUT-by-id when the name
    # exists, POST only when absent (the list GET is a projection, but it still
    # carries name + alert_id, which is all we need here).
    code_get, alerts = req("GET", f"/v2/{ORG}/alerts", None, auth)
    existing_id = None
    if code_get == 200:
        for a in (alerts.get("list") or []):
            if a.get("name") == spec["name"]:
                existing_id = a.get("alert_id") or a.get("id")
                break
    if existing_id:
        code, r = req("PUT", f"/v2/{ORG}/alerts/{existing_id}", body, auth)
        print(f"  alert: updated {spec['name']} (id={existing_id}) -> {code} {r}")
    else:
        code, r = req("POST", f"/v2/{ORG}/alerts", body, auth)
        print(f"  alert: created {spec['name']} -> {code} {r}")


def main():
    auth = get_auth()
    pf = subprocess.Popen(
        ["kubectl", "--context", "mdapi-prod-direct", "-n", "openobserve",
         "port-forward", "svc/openobserve", f"{OO_PORT}:5080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(3)
    try:
        print("=== Alerts ===")
        for spec in ALERTS:
            ensure_alert(auth, spec)
    finally:
        pf.terminate()
        pf.wait(timeout=5)


if __name__ == "__main__":
    main()
