#!/usr/bin/env python3
"""
OpenObserve alerts for the rclone push sidecars (infra-ydify.4, 2026-12-07).

The Home Assistant, Frigate and Paperless sidecars used to swallow rclone's exit code, so
a dead credential or an unreachable bucket left them Running and silent. Each cycle now
logs one `SIDECAR_PUSH ok ...` or `SIDECAR_PUSH FAILED rc=<n> ...` line
(tests/test_push_sidecars_report_each_cycle.py). Two alerts read the pod_logs stream:

  sidecar_push_failed  - any FAILED line in the last hour.
  sidecar_push_silent  - fewer than all three sidecars logged an `ok` line in the last
                         3 h. O2 keeps ~6 h of pod logs, which is why every loop runs at
                         most hourly and the window is 3 h (two missed cycles plus slack).

Both go to the shared pushover_mdapi destination, which Windmill
f/heal/openobserve_pushover_sync owns; this script never writes it.
Idempotent: PUT by name when the alert exists, POST only when absent.
Run from the jump seat: python3 openobserve/scripts/oo-sidecar-push-alerts.py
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
STREAM = "pod_logs"
SIDECARS = ("rclone-backups-s3", "rclone-recordings-s3", "library-pusher")
_IN = ", ".join(f"'{c}'" for c in SIDECARS)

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
        "name": "sidecar_push_failed",
        "description": (
            "A backup push sidecar (Home Assistant backups, Frigate recordings or the "
            "Paperless library) logged SIDECAR_PUSH FAILED: its last rclone run failed. "
            "Read the container log just above that line for rclone's error."
        ),
        "trigger_condition": {"period": 60, "operator": ">=", "threshold": 1,
                              "frequency": 15, "frequency_type": "minutes",
                              "silence": 240, "tolerance_in_secs": 0},
        "query_condition": {"type": "sql", "sql": (
            "SELECT k8s_namespace, k8s_container, count(*) AS failures "
            f'FROM "{STREAM}" WHERE k8s_container IN ({_IN}) '
            "AND str_match(_raw, 'SIDECAR_PUSH FAILED') "
            "GROUP BY k8s_namespace, k8s_container")},
        "row_template": "{k8s_namespace}/{k8s_container}: {failures} failed push(es) in 1 h",
    },
    {
        "name": "sidecar_push_silent",
        "description": (
            "Fewer than all three backup push sidecars logged a SIDECAR_PUSH ok line in the "
            "last 3 h: one is stuck, crash-looping or no longer shipping logs. Check which of "
            "home-assistant/rclone-backups-s3, frigate/rclone-recordings-s3 and "
            "paperless/library-pusher is missing."
        ),
        "trigger_condition": {"period": 180, "operator": ">=", "threshold": 1,
                              "frequency": 30, "frequency_type": "minutes",
                              "silence": 360, "tolerance_in_secs": 0},
        ## One aggregate row, filtered away by HAVING when all three reported: an
        ## absence query must still return a row when NOTHING matched, which a
        ## GROUP BY over the matches cannot do.
        "query_condition": {"type": "sql", "sql": (
            "SELECT count(DISTINCT k8s_container) AS reporting "
            f'FROM "{STREAM}" WHERE k8s_container IN ({_IN}) '
            "AND str_match(_raw, 'SIDECAR_PUSH ok') "
            f"HAVING count(DISTINCT k8s_container) < {len(SIDECARS)}")},
        "row_template": "only {reporting} of 3 backup push sidecars reported ok in 3 h",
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


def ensure_alert(auth, spec):
    payload = {
        "name": spec["name"],
        "description": spec["description"],
        "stream_name": STREAM,
        "stream_type": "logs",
        "destinations": [DESTINATION_NAME],
        "enabled": True,
        "is_real_time": False,
        "trigger_condition": spec["trigger_condition"],
        "query_condition": spec["query_condition"],
        "row_template": spec.get("row_template", ""),
    }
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
        code, r = req("PUT", f"/v2/{ORG}/alerts/{existing_id}", payload, auth)
        print(f"  alert: updated {spec['name']} (id={existing_id}) -> {code} {r}")
    else:
        code, r = req("POST", f"/v2/{ORG}/alerts", payload, auth)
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
