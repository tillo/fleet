"""Convert AngularJS `singlestat` panels to the core `stat` panel, persistently.

Grafana 13 auto-migrates singlestat in the browser on every load, but the stored JSON stays
Angular, so the lint can't reason about it and every load pays the migration. This writes
the converted panel into the source. Field mapping follows Grafana's own
sharedSingleStatMigrationHandler: valueName -> reduce calc, format -> unit,
thresholds "a,b" + colors -> steps, colorBackground/colorValue -> colorMode,
sparkline.show -> graphMode, valueMaps/rangeMaps -> mappings."""

CALC = {"current": "lastNotNull", "avg": "mean", "total": "sum", "min": "min", "max": "max",
        "first": "firstNotNull", "delta": "delta", "diff": "diff", "range": "range", "name": "lastNotNull"}


def _is_number(s):
    try:
        float(s)
        return True
    except ValueError:
        return False


def _steps(p):
    colors = p.get("colors") or ["#299c46", "rgba(237, 129, 40, 0.89)", "#d44a3a"]
    th = [t.strip() for t in str(p.get("thresholds") or "").split(",") if _is_number(t.strip())]
    steps = [{"color": colors[0], "value": None}]
    for i, v in enumerate(th[:len(colors) - 1]):
        steps.append({"color": colors[i + 1], "value": float(v)})
    return {"mode": "absolute", "steps": steps}


def _mappings(p):
    out = []
    vm = [m for m in p.get("valueMaps") or [] if m.get("value") not in (None, "null")]
    if vm and p.get("mappingType", 1) == 1:
        out.append({"type": "value", "options": {str(m["value"]): {"text": m.get("text", ""), "index": i}
                                                 for i, m in enumerate(vm)}})
    for i, r in enumerate(p.get("rangeMaps") or []):
        if r.get("from") not in (None, "null"):
            out.append({"type": "range", "options": {"from": float(r["from"]), "to": float(r["to"]),
                                                     "result": {"text": r.get("text", ""), "index": i}}})
    return out


def _field_defaults(p):
    unit = p.get("format") or "none"
    d = {"unit": unit, "mappings": _mappings(p), "thresholds": _steps(p), "color": {"mode": "thresholds"}}
    if p.get("decimals") is not None:
        d["decimals"] = p["decimals"]
    if p.get("postfix") and unit == "none":
        d["unit"] = "suffix:" + p["postfix"]
    if p.get("gauge", {}).get("show"):
        d["min"], d["max"] = p["gauge"].get("minValue", 0), p["gauge"].get("maxValue", 100)
    if p.get("nullText"):
        d["noValue"] = p["nullText"]
    return d


def _options(p, is_gauge):
    reduce = {"calcs": [CALC.get(p.get("valueName", "avg"), "mean")], "fields": "", "values": False}
    if is_gauge:
        return {"reduceOptions": reduce, "showThresholdMarkers": True, "showThresholdLabels": False}
    color_mode = "background" if p.get("colorBackground") else ("value" if p.get("colorValue") else "none")
    return {"reduceOptions": reduce, "colorMode": color_mode,
            "graphMode": "area" if p.get("sparkline", {}).get("show") else "none",
            "justifyMode": "auto", "textMode": "name" if p.get("valueName") == "name" else "auto",
            "orientation": "horizontal"}


KEEP = ("id", "title", "description", "gridPos", "datasource", "targets", "links", "interval", "maxDataPoints",
        "transparent", "repeat", "repeatDirection", "timeFrom", "timeShift", "hideTimeOverride")


def singlestat_to_stat(p):
    is_gauge = bool(p.get("gauge", {}).get("show"))
    new = {k: p[k] for k in KEEP if k in p}
    new["type"] = "gauge" if is_gauge else "stat"
    new["fieldConfig"] = {"defaults": _field_defaults(p), "overrides": []}
    new["options"] = _options(p, is_gauge)
    return new


def convert(panels):
    """Convert in place, recursing into rows. Returns how many panels changed."""
    n = 0
    for i, p in enumerate(panels or []):
        if p.get("type") == "singlestat":
            panels[i] = singlestat_to_stat(p)
            n += 1
        n += convert(p.get("panels"))
    return n
