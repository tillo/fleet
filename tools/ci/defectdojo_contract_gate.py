#!/usr/bin/env python3
"""Fail a DefectDojo upgrade MR whose migrations change a column Windmill reads over SQL.

Windmill f/security/defectdojo_metrics and f/security/dd_dt_bridge read DefectDojo's
tables with column grants (defectdojo-mdapi/defectdojo-pg.yml lists them as GRANT lines).
A chart bump is a Renovate MR that can automerge, so this job reads the Django
migrations the NEW DefectDojo version adds over the old one, and fails when one of them
removes, renames or alters a granted column (or the table's model, or names the table in
raw SQL). The fix is in windmill first (the job's CONTRACT and queries), then the GRANTs
here, then this MR.

A hit a human has checked (e.g. an AlterField that only adds a constraint) goes into
tools/ci/defectdojo_contract_reviewed.yaml with the reason; it is then reported, not failed.

Exit 0: no DefectDojo version change, or every hit is reviewed.
Exit 1: a migration touches it (the hits are printed).
Exit 2: the chart index or GitHub could not be read. A failure on purpose: a silent pass
here is exactly the unreviewed upgrade the gate exists to stop.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

import yaml

FLEET_YAML = "defectdojo/fleet.yaml"
PG_YAML = "defectdojo-mdapi/defectdojo-pg.yml"
ACK = "tools/ci/defectdojo_contract_reviewed.yaml"
INDEX = "https://raw.githubusercontent.com/DefectDojo/django-DefectDojo/helm-charts/index.yaml"
CONTENTS = "https://api.github.com/repos/DefectDojo/django-DefectDojo/contents/dojo/db_migrations?ref={tag}"
RAW = "https://raw.githubusercontent.com/DefectDojo/django-DefectDojo/{tag}/dojo/db_migrations/{name}"

GRANT = re.compile(r"GRANT SELECT(?: \(([^)]*)\))? ON (\w+) TO", re.S)
# Many-to-many tables: the Django model and field that own them, not a model of their own.
M2M = {"dojo_product_tags": ("product", "tags"),
       "dojo_risk_acceptance_accepted_findings": ("risk_acceptance", "accepted_findings")}
OP = re.compile(r"migrations\.(RemoveField|RenameField|AlterField|DeleteModel|RenameModel|RunSQL)\((.*?)\)\s*,?\s*\n",
                re.S)
ARG = re.compile(r"""(model_name|name|old_name)\s*=\s*["']([^"']+)["']""")


def contract(text):
    """{table: {column}} from the GRANT lines (comment markers removed, wrapped lines joined)."""
    flat = " ".join(re.sub(r"^\s*##\s?", "", line) for line in text.splitlines())
    out = {}
    for cols, table in GRANT.findall(flat):
        out.setdefault(table, set()).update(c.strip() for c in cols.split(",") if c.strip())
    return out


def fields(c):
    """{(model, field)} the contract depends on: a column `x_id` is the foreign key `x`."""
    out = set()
    for table, cols in c.items():
        if table in M2M:
            out.add(M2M[table])
            continue
        model = table.removeprefix("dojo_")
        out |= {(model, col.removesuffix("_id")) for col in cols if col != "id"}
    return out


def models(c):
    return {t.removeprefix("dojo_") for t in c if t not in M2M}


def hits(name, text, c):
    found, deps, own = [], fields(c), models(c)
    for op, body in OP.findall(text):
        if op == "RunSQL":
            found += [f"{name}: RunSQL names {t}" for t in sorted(c) if t in body]
            continue
        args = dict(ARG.findall(body))
        model = (args.get("model_name") or args.get("name") or args.get("old_name", "")).lower()
        if op in ("DeleteModel", "RenameModel"):
            if model in own:
                found.append(f"{name}: {op} {model}")
            continue
        field = args.get("old_name") or args.get("name")
        if (model, field) in deps:
            found.append(f"{name}: {op} {model}.{field}")
    return found


def reviewed(text):
    """{hit: reason} a human checked."""
    return yaml.safe_load(text) or {}


def split(found, ack):
    """(failing hits, reviewed hits with their reason)."""
    return ([h for h in found if h not in ack], [f"{h} — {ack[h]}" for h in found if h in ack])


def chart_version(text):
    return yaml.safe_load(text)["helm"]["version"]


def new_migrations(old, new):
    return sorted(n for n in set(new) - set(old) if n.endswith(".py") and n != "__init__.py")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "fleet-ci-defectdojo-contract-gate"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode()


def app_version(index, chart):
    return next(e["appVersion"] for e in yaml.safe_load(index)["entries"]["defectdojo"]
                if e["version"] == chart)


def main():
    base = os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA", "origin/main")
    old_chart = chart_version(subprocess.check_output(["git", "show", f"{base}:{FLEET_YAML}"], text=True))
    new_chart = chart_version(open(FLEET_YAML).read())
    if old_chart == new_chart:
        print(f"DefectDojo chart unchanged ({new_chart}): nothing to check")
        return 0
    c = contract(open(PG_YAML).read())
    try:
        index = fetch(INDEX)
        old_app, new_app = app_version(index, old_chart), app_version(index, new_chart)
        listing = {tag: [e["name"] for e in json.loads(fetch(CONTENTS.format(tag=tag)))]
                   for tag in (old_app, new_app)}
        added = new_migrations(listing[old_app], listing[new_app])
        found = [h for name in added for h in hits(name, fetch(RAW.format(tag=new_app, name=name)), c)]
    except Exception as e:  # noqa: BLE001 - any read failure is exit 2, by design
        print(f"cannot read DefectDojo's migrations ({type(e).__name__}: {e}): failing closed")
        return 2
    print(f"DefectDojo {old_app} -> {new_app}: {len(added)} new migrations, "
          f"{sum(len(v) for v in c.values())} contract columns in {len(c)} tables")
    failing, checked = split(found, reviewed(open(ACK).read()))
    for h in checked:
        print("  reviewed: " + h)
    if failing:
        print("These migrations touch columns Windmill reads over SQL (defectdojo_metrics, dd_dt_bridge):")
        print("\n".join("  " + h for h in failing))
        print("Check each against windmill f/security/{defectdojo_metrics,dd_dt_bridge}: fix the CONTRACT,")
        print(f"queries and the GRANTs in {PG_YAML}, or, if harmless, add it to {ACK} with the reason.")
        return 1
    print("No migration touches the SQL contract.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
