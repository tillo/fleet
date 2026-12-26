"""Frigate — Cameras & Detection, rebuilt on Frigate's own exporter (job="frigate").

Replaces the HA-bridge version, whose 'cameras online' counted each camera twice
(two HA integrations) and could not see a camera that stopped delivering frames.
Event-gated cameras (the battery Nest doorbell) rest at 0 fps BY DESIGN and are
drawn blue 'standby', never red."""
import json
import sys

from gb import (AMBER, BLUE, GREEN, RED, Layout, dashboard, gauge, override, rmap, stat, state_timeline,
                steps, target, targets, timeseries, bargauge)

GATED = "doorbell"  # cameras HA wakes only for event windows (memory frigate_doorbell_nest_sdm_...)
CONT = f'camera_name!~"{GATED}"'
FPS = 'max by (camera_name) (frigate_camera_fps{%s})'

L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Cameras streaming",
           [target(f'count(max by (camera_name) (frigate_camera_fps{{{CONT}}}) > 1) / '
                   f'count(max by (camera_name) (frigate_camera_fps{{{CONT}}}))', instant=True)],
           desc=f"Share of always-on cameras whose decoder sees >1 fps right now. Event-gated cameras ({GATED}) "
                "are excluded: they rest at 0 fps by design.",
           unit="percentunit", decimals=0, th=steps((None, RED), (0.99, GREEN))), 5, 4)
L.add(stat("Detector inference", [target("max(frigate_detector_inference_speed_seconds) * 1000", instant=True)],
           desc="Coral TPU time per inference. Baseline ~30 ms (p99 ≤ 42 ms over 7 d, σ ≈ 2 ms). "
                "Above 100 ms detection falls behind the cameras.",
           unit="suffix: ms", decimals=0, th=steps((None, GREEN), (60, AMBER), (100, RED)), graph=True), 4, 4)
L.add(stat("Frames skipped", [target("sum(max by (camera_name) (frigate_skipped_fps))", instant=True)],
           desc="Frames/s the detector dropped across all cameras. 0 is healthy; sustained >1 means the "
                "detector cannot keep up.",
           decimals=1, th=steps((None, GREEN), (1, AMBER), (5, RED))), 4, 4)
L.add(stat("Tracked events, 24 h", [target("sum(increase(frigate_camera_events_total[24h]))", instant=True)],
           desc="Objects Frigate tracked to an event in the last 24 h (all cameras, all labels).",
           decimals=0, th=steps((None, BLUE))), 4, 4)
L.add(gauge("Recordings disk", [target('max(frigate_storage_used_bytes{storage="/media/frigate/recordings"}) / '
                                       'max(frigate_storage_total_bytes{storage="/media/frigate/recordings"}) * 100',
                                       instant=True)],
            desc="Fill of the recordings volume (PVC frigate-media-ceph). Retention keeps it near 25 %; "
                 "a climb means retention stopped pruning.",
            decimals=0, th=steps((None, GREEN), (80, AMBER), (90, RED))), 4, 4)
L.add(stat("Up for", [target("max(frigate_service_uptime_seconds)", instant=True)],
           desc="Time since Frigate last started.", unit="dtdurations", th=steps((None, BLUE))), 3, 4)

L.row("Cameras")
L.add(state_timeline(
    "Is each camera delivering frames?",
    [target(FPS % CONT, "{{camera_name}}"), target(FPS % f'camera_name=~"{GATED}"', "{{camera_name}}", "B")],
    desc="Green = frames arriving. Red = an always-on camera delivering nothing (stream or camera down). "
         f"Blue = an event-gated camera ({GATED}) resting between event windows, which is normal.",
    mappings=rmap([(-1, 0.5, "no frames", RED), (0.5, 1000, "streaming", GREEN)])) | {"_ov": [
        {"matcher": {"id": "byFrameRefID", "options": "B"},
         "properties": [{"id": "mappings", "value": rmap([(-1, 0.5, "standby (event-gated)", BLUE),
                                                          (0.5, 1000, "awake", GREEN)])}]}]}, 24, 5)
L.add(timeseries("Frames per second — camera vs detection",
                 targets((FPS % 'camera_name!=""', "{{camera_name}} camera"),
                         ('max by (camera_name) (frigate_detection_fps{camera_name!=""})', "{{camera_name}} detect")),
                 desc="Camera fps is what the decoder receives (configured at 5). Detection fps is how often the "
                      "detector actually ran on that camera; it only rises when there is motion.",
                 decimals=1, calcs=("lastNotNull", "mean", "max")), 12, 8)
L.add(bargauge("Events per camera, 24 h",
               [target('sum by (camera) (increase(frigate_camera_events_total[24h])) and on (camera) '
                       'label_replace(max by (camera_name) (frigate_camera_fps), "camera", "$1", "camera_name", "(.*)")',
                       "{{camera}}", instant=True)],
               desc="Tracked events per configured camera over the last 24 h.", decimals=0, color="fixed"), 12, 8)

L.row("What was seen")
L.add(timeseries("Events per hour by object",
                 [target("sum by (label) (increase(frigate_camera_events_total[1h]))", "{{label}}") |
                  {"interval": "1h"}],
                 desc="Tracked events per hour, stacked by detected object label.",
                 stack=True, draw="bars", decimals=0, calcs=("sum",)), 16, 8)
L.add(bargauge("Objects, 24 h", [target("sum by (label) (increase(frigate_camera_events_total[24h]))", "{{label}}",
                                        instant=True)],
               desc="Tracked events per object label over the last 24 h.", decimals=0, color="fixed"),
      8, 8)

L.row("Engine")
L.add(timeseries("Detector inference time",
                 [target("max(frigate_detector_inference_speed_seconds) * 1000", "inference")],
                 desc="Coral inference latency. The dashed lines are the 60 ms / 100 ms thresholds.",
                 unit="suffix: ms", th=steps((None, GREEN), (60, AMBER), (100, RED)), th_style="dashed", decimals=0,
                 calcs=("mean", "max")), 8, 7)
L.add(timeseries("CPU by camera pipeline",
                 [target('sum by (name) (max by (name, process) (frigate_cpu_usage_percent{type="Camera"}))',
                         "{{name}}"),
                  target('max(frigate_cpu_usage_percent{pid="frigate.full_system"})', "whole container", "B")],
                 desc="CPU % per camera (ffmpeg decode + capture + detect) and for the whole Frigate container "
                      "(100 % = one core).", unit="percent", decimals=0), 8, 7)
L.add(timeseries("Storage by mount",
                 [target('max by (storage) (frigate_storage_used_bytes) / max by (storage) (frigate_storage_total_bytes) * 100',
                         "{{storage}}")],
                 desc="Fill of each Frigate mount: recordings/clips (Ceph PVC), /dev/shm frame buffers, /tmp/cache "
                      "segment staging. shm or cache near 100 % drops frames.",
                 unit="percent", mn=0, mx=100, decimals=0, th=steps((None, GREEN), (80, AMBER), (90, RED)),
                 th_style="dashed"), 8, 7)

for p in L.panels:  # state-timeline doorbell override (kept out of the generic helper)
    if "_ov" in p:
        p["fieldConfig"]["overrides"] = p.pop("_ov")
    if p.get("type") == "bargauge" and p["fieldConfig"]["defaults"]["color"]["mode"] == "fixed":
        p["fieldConfig"]["defaults"]["color"]["fixedColor"] = "blue"
        p["options"]["displayMode"] = "basic"

d = dashboard("frigate-overview", "Frigate — Cameras & Detection", L.panels,
              "Camera delivery, detection and storage from Frigate's own exporter. Event-gated cameras "
              "(the Nest doorbell) rest at 0 fps by design and show blue.",
              ["mdapi", "home", "frigate"], time="now-24h")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
