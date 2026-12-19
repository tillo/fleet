"""Tiny Grafana panel builder: one visual language for every rebuilt/new dashboard.

Conventions (the sweep's design rules):
  * a dashboard opens with a STATUS STRIP of stats/gauges whose colour IS the verdict;
  * thresholds are explicit per field, never inherited from another device class;
  * units are pinned (no SI auto-scaling on status numbers);
  * every timeseries has a legend in table mode with the calc that matters (last/max);
  * prose lives in panel `description` (hover ⓘ), never in text panels.
"""

DS = {"type": "prometheus", "uid": "victoriametrics"}
GREEN, AMBER, RED, BLUE, GREY = "green", "#EAB839", "red", "blue", "text"


class Layout:
    """Left-to-right, top-to-bottom grid placement on Grafana's 24-column grid."""

    def __init__(self):
        self.x = self.y = self.rowh = 0
        self.panels = []
        self.next_id = 1

    def add(self, panel, w, h):
        if self.x + w > 24:
            self.x, self.y, self.rowh = 0, self.y + self.rowh, 0
        panel["gridPos"] = {"x": self.x, "y": self.y, "w": w, "h": h}
        panel["id"] = self.next_id
        self.next_id += 1
        self.x += w
        self.rowh = max(self.rowh, h)
        self.panels.append(panel)
        return panel

    def row(self, title):
        if self.x:
            self.x, self.y, self.rowh = 0, self.y + self.rowh, 0
        p = {"type": "row", "title": title, "collapsed": False, "panels": [],
             "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "id": self.next_id}
        self.next_id += 1
        self.y += 1
        self.panels.append(p)
        return p


def target(expr, legend="", ref="A", instant=False, fmt=None):
    t = {"datasource": DS, "expr": expr, "refId": ref, "legendFormat": legend or "__auto"}
    if instant:
        t["instant"], t["range"] = True, False
    if fmt:
        t["format"] = fmt
    return t


def hourly(panel):
    """Pin every increase(...[1h]) target to a 1 h step: one bar per hour, and a legend Total that
    is the real total (evaluated at every scrape step, each hour would be counted ~30x)."""
    for t in panel.get("targets", []):
        if "[1h]" in t.get("expr", ""):
            t["interval"] = "1h"
    return panel


def targets(*pairs, instant=False, fmt=None):
    return [target(e, l, chr(65 + i), instant, fmt) for i, (e, l) in enumerate(pairs)]


def steps(*pairs):
    """steps((None, GREEN), (80, AMBER), (95, RED)) -> absolute thresholds."""
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in pairs]}


def vmap(mapping):
    """vmap({0: ("DOWN", RED), 1: ("UP", GREEN)}) -> value mappings."""
    return [{"type": "value", "options": {str(k): {"text": t, "color": c, "index": i}
                                          for i, (k, (t, c)) in enumerate(mapping.items())}}]


def rmap(ranges):
    """rmap([(0, 0.5, "standby", BLUE)]) -> range mappings."""
    return [{"type": "range", "options": {"from": a, "to": b, "result": {"text": t, "color": c}}}
            for a, b, t, c in ranges]


def _defaults(unit=None, th=None, mappings=None, decimals=None, mn=None, mx=None, nov=None, color="thresholds"):
    d = {"color": {"mode": color}, "mappings": mappings or []}
    if unit:
        d["unit"] = unit
    if th:
        d["thresholds"] = th
    if decimals is not None:
        d["decimals"] = decimals
    if mn is not None:
        d["min"] = mn
    if mx is not None:
        d["max"] = mx
    if nov is not None:
        d["noValue"] = nov
    return d


def stat(title, tg, desc="", unit=None, th=None, mappings=None, decimals=None, nov=None,
         graph=False, text_mode="value", calc="lastNotNull", overrides=None, orient="auto"):
    return {"type": "stat", "title": title, "description": desc, "datasource": DS, "targets": tg,
            "fieldConfig": {"defaults": _defaults(unit, th or steps((None, GREEN)), mappings, decimals, nov=nov),
                            "overrides": overrides or []},
            "options": {"colorMode": "background", "graphMode": "area" if graph else "none",
                        "justifyMode": "center", "textMode": text_mode, "orientation": orient,
                        "reduceOptions": {"calcs": [calc], "fields": "", "values": False},
                        "wideLayout": True, "showPercentChange": False}}


def gauge(title, tg, desc="", unit="percent", th=None, mn=0, mx=100, decimals=None, nov=None):
    return {"type": "gauge", "title": title, "description": desc, "datasource": DS, "targets": tg,
            "fieldConfig": {"defaults": _defaults(unit, th, None, decimals, mn, mx, nov), "overrides": []},
            "options": {"showThresholdMarkers": True, "showThresholdLabels": False,
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}}


def bargauge(title, tg, desc="", unit=None, th=None, mn=0, mx=None, decimals=None, calc="lastNotNull",
             orient="horizontal", mode="gradient", nov=None, color="thresholds"):
    return {"type": "bargauge", "title": title, "description": desc, "datasource": DS, "targets": tg,
            "fieldConfig": {"defaults": _defaults(unit, th, None, decimals, mn, mx, nov, color), "overrides": []},
            "options": {"displayMode": mode, "orientation": orient, "showUnfilled": True,
                        "valueMode": "color", "namePlacement": "left", "sizing": "auto",
                        "text": {"titleSize": 14, "valueSize": 18},  # auto-size blows up with few rows
                        "reduceOptions": {"calcs": [calc], "fields": "", "values": False}}}


def timeseries(title, tg, desc="", unit=None, th=None, stack=False, fill=10, calcs=("lastNotNull", "max"),
               legend="table", placement="bottom", draw="line", mn=None, mx=None, decimals=None,
               th_style="off", overrides=None, color="palette-classic"):
    custom = {"drawStyle": draw, "lineWidth": 1, "fillOpacity": fill, "showPoints": "never",
              "spanNulls": False, "thresholdsStyle": {"mode": th_style},
              "stacking": {"mode": "normal" if stack else "none", "group": "A"}}
    if draw == "bars":
        custom.update({"fillOpacity": 80, "barAlignment": 0})
    d = _defaults(unit, th, None, decimals, mn, mx, color=color)
    d["custom"] = custom
    return {"type": "timeseries", "title": title, "description": desc, "datasource": DS, "targets": tg,
            "fieldConfig": {"defaults": d, "overrides": overrides or []},
            "options": {"legend": {"displayMode": legend, "placement": placement, "calcs": list(calcs),
                                   "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def state_timeline(title, tg, desc="", mappings=None, th=None, unit=None):
    # ⛔ Grafana 13.3: with color.mode=thresholds a state-timeline buckets each value into its threshold
    # step BEFORE mappings are consulted, so every mapping is silently ignored (bar text reads "-∞+").
    # With mappings, colour must come from color.mode=fixed (grey = an unmapped value).
    d = _defaults(unit, th, mappings)
    if mappings:
        d["color"] = {"mode": "fixed", "fixedColor": "text"}
        d.pop("thresholds", None)
    return {"type": "state-timeline", "title": title, "description": desc, "datasource": DS, "targets": tg,
            "fieldConfig": {"defaults": d, "overrides": []},
            "options": {"showValue": "never", "mergeValues": True, "alignValue": "left", "rowHeight": 0.85,
                        "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"}}}


def table(title, tg, desc="", overrides=None, organize=None, sort=None, unit=None, th=None, mappings=None,
          nov=None):
    p = {"type": "table", "title": title, "description": desc, "datasource": DS, "targets": tg,
         "fieldConfig": {"defaults": _defaults(unit, th, mappings, nov=nov) | {"custom": {"align": "auto",
                                                                                   "cellOptions": {"type": "auto"}}},
                         "overrides": overrides or []},
         "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False},
                     "sortBy": sort or []},
         "transformations": []}
    if organize:
        p["transformations"].append({"id": "merge", "options": {}})
        p["transformations"].append({"id": "organize", "options": organize})
    return p


def override(name, **props):
    """override('Value #A', unit='bytes', **{'custom.cellOptions': {...}})"""
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": k.replace("__", "."), "value": v} for k, v in props.items()]}


def dashboard(uid, title, panels, desc, tags, time="now-24h", refresh="1m", templating=None, links=None):
    return {"uid": uid, "title": title, "description": desc, "tags": tags, "editable": False,
            "graphTooltip": 1, "schemaVersion": 41, "version": 1, "time": {"from": time, "to": "now"},
            "refresh": refresh, "timezone": "browser", "panels": panels,
            "templating": {"list": templating or []}, "annotations": {"list": []}, "links": links or []}
