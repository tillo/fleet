#!/usr/bin/env python3
"""Prove the pinned chart renders for the Envoy edge still equal what the charts render.

A chart bundle whose host moved onto eg-edge (infra-qwet.18) has its HTTPRoute and its
rollback Ingress only after `helm template`. The unit tests run in parallel with the
render step and never see that output, so tests/edge_chart_hosts/<slug>.yaml pins the
two kinds and the Services they name, labels dropped (the chart version label moves on
every bump). The edge tests read the pin; this script, run after tools/ci/render-bundles.py, fails when:

  * a pin no longer equals the render (re-pin with --write <slug> after checking why),
  * a pin names a bundle that rendered nothing,
  * a rendered HTTPRoute attaches to a ListenerSet and its bundle has no pin, so it would
    reach the edge with no test having read it.

Usage:
  edge_chart_pins.py --rendered .rendered               check (CI)
  edge_chart_pins.py --rendered .rendered --write SLUG  re-pin one bundle
"""

from __future__ import annotations

import argparse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / "tests" / "edge_chart_hosts"
KINDS = ("HTTPRoute", "Ingress")
HEADER = ("# PINNED render of this chart bundle's HTTPRoute, Ingress and the Services\n"
          "# they name, labels dropped (infra-qwet.18). Read by tests/test_edge_hosts.py\n"
          "# and the fence test; CI fails when it drifts from `helm template`. Re-pin with\n"
          "# tools/ci/edge_chart_pins.py --rendered <dir> --write {slug}\n")


def slug(bundle_dir: str) -> str:
    """The file stem render-bundles.py gives a bundle directory."""
    return bundle_dir.replace("/", "__") or "_root"


def _backends(doc: dict) -> set[str]:
    """Service names an Ingress or HTTPRoute sends traffic to."""
    spec = doc["spec"]
    paths = [p for r in spec.get("rules", []) for p in (r.get("http") or {}).get("paths", [])]
    refs = [b for r in spec.get("rules", []) for b in r.get("backendRefs", [])]
    return ({p["backend"]["service"]["name"] for p in paths}
            | {b["name"] for b in refs if b.get("kind", "Service") == "Service"})


def pinned(docs) -> list[dict]:
    """The Ingresses and HTTPRoutes, plus the Services they name (the edge tests resolve
    a named Ingress port from them), labels dropped, in a stable order."""
    docs = [yaml.safe_load(yaml.safe_dump(d)) for d in docs if isinstance(d, dict)]
    fronts = [d for d in docs if d.get("kind") in KINDS]
    named = set().union(*map(_backends, fronts))
    out = fronts + [d for d in docs if d.get("kind") == "Service" and d["metadata"]["name"] in named]
    for d in out:
        d["metadata"].pop("labels", None)
    return sorted(out, key=lambda d: (d["kind"], d["metadata"]["name"]))


def fronts_edge(doc: dict) -> bool:
    return doc.get("kind") == "HTTPRoute" and any(
        p.get("kind") == "ListenerSet" for p in doc["spec"].get("parentRefs", []))


def _docs(text: str) -> list:
    return list(yaml.safe_load_all(text))


def problems(rendered: dict[str, str], pins: dict[str, str]) -> list[str]:
    out = []
    for name, text in sorted(pins.items()):
        if name not in rendered:
            out.append(f"{name}: pinned, but the bundle rendered nothing")
        elif pinned(_docs(rendered[name])) != pinned(_docs(text)):
            out.append(f"{name}: the pin differs from the render; check why, then "
                       f"--write {name}")
    for name, text in sorted(rendered.items()):
        if name not in pins and any(fronts_edge(d) for d in pinned(_docs(text))):
            out.append(f"{name}: renders an edge HTTPRoute but has no pin in {PINS.name}/")
    return out


def _read(d: Path) -> dict[str, str]:
    return {p.stem: p.read_text() for p in sorted(d.glob("*.yaml"))}


def check(rendered: Path, pins: Path) -> list[str]:
    return problems(_read(rendered), _read(pins))


def write(rendered: Path, pins: Path, names: list[str]) -> None:
    for name in names:
        docs = pinned(_docs((rendered / f"{name}.yaml").read_text()))
        body = "".join("---\n" + yaml.safe_dump(d) for d in docs)
        (pins / f"{name}.yaml").write_text(HEADER.format(slug=name) + body)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rendered", required=True, type=Path)
    ap.add_argument("--pins", default=PINS, type=Path)
    ap.add_argument("--write", action="append", default=[], metavar="SLUG")
    args = ap.parse_args(argv)
    write(args.rendered, args.pins, args.write)
    found = check(args.rendered, args.pins)
    for p in found:
        print(f"edge chart pin: {p}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
