"""tools/ci/edge_chart_pins.py: the pinned copy of what a chart renders for the edge.

A chart bundle's Ingress and HTTPRoute exist only after `helm template`, which the unit
tests cannot run (CI renders in a parallel step). tests/edge_chart_hosts/<slug>.yaml pins
them so tests/test_edge_hosts.py and the fence test can read them, and this tool proves in
CI that the pin still equals the render (infra-qwet.18).
"""

import importlib.util
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import yaml

TOOL = Path(__file__).absolute().parent.parent / "tools" / "ci" / "edge_chart_pins.py"
_SPEC = importlib.util.spec_from_file_location("edge_chart_pins", TOOL)
pins = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pins)

ROUTE = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
         "metadata": {"name": "ui", "namespace": "kyverno",
                      "labels": {"helm.sh/chart": "x-1.0.0"}},
         "spec": {"parentRefs": [{"kind": "ListenerSet", "name": "ui"}],
                  "hostnames": ["ui.mdapi.ch"],
                  "rules": [{"backendRefs": [{"name": "ui", "port": 8080}]}]}}
INGRESS = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
           "metadata": {"name": "ui", "labels": {"helm.sh/chart": "x-1.0.0"},
                        "annotations": {"a": "b"}},
           "spec": {"rules": [{"host": "ui.mdapi.ch"}]}}
SERVICE = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ui"}, "spec": {}}


def _text(*docs) -> str:
    return "".join("---\n" + yaml.safe_dump(d) for d in docs)


def _with(doc, **meta):
    out = yaml.safe_load(yaml.safe_dump(doc))
    out["metadata"].update(meta)
    return out


class Pinned(unittest.TestCase):
    def test_keeps_ingress_and_route_only_without_labels(self):
        got = pins.pinned(yaml.safe_load_all(_text(_with(SERVICE, name="x"), ROUTE, INGRESS)))
        self.assertEqual([d["kind"] for d in got], ["HTTPRoute", "Ingress"])
        self.assertTrue(all("labels" not in d["metadata"] for d in got))
        self.assertEqual(got[1]["metadata"]["annotations"], {"a": "b"})

    def test_order_is_by_kind_then_name(self):
        other = _with(ROUTE, name="a")
        got = pins.pinned([INGRESS, ROUTE, other])
        self.assertEqual([(d["kind"], d["metadata"]["name"]) for d in got],
                         [("HTTPRoute", "a"), ("HTTPRoute", "ui"), ("Ingress", "ui")])

    def test_keeps_the_services_the_ingress_and_route_name(self):
        ing = _with(INGRESS)
        ing["spec"]["rules"][0]["http"] = {"paths": [{"backend": {"service": {"name": "web"}}}]}
        web, other = (_with(SERVICE, name=n) for n in ("web", "other"))
        got = pins.pinned([ROUTE, ing, SERVICE, web, other])
        self.assertEqual([(d["kind"], d["metadata"]["name"]) for d in got],
                         [("HTTPRoute", "ui"), ("Ingress", "ui"), ("Service", "ui"), ("Service", "web")])

    def test_skips_empty_documents(self):
        self.assertEqual(pins.pinned([None, ROUTE]), pins.pinned([ROUTE]))


class FrontsEdge(unittest.TestCase):
    def test_route_on_a_listenerset(self):
        self.assertTrue(pins.fronts_edge(ROUTE))

    def test_route_on_a_gateway_only(self):
        doc = _with(ROUTE)
        doc["spec"]["parentRefs"] = [{"kind": "Gateway", "name": "eg"}]
        self.assertFalse(pins.fronts_edge(doc))

    def test_not_a_route(self):
        self.assertFalse(pins.fronts_edge(INGRESS))


class Problems(unittest.TestCase):
    def test_matching_pin_is_fine_even_when_labels_differ(self):
        newer = _with(ROUTE, labels={"helm.sh/chart": "x-2.0.0"})
        self.assertEqual(pins.problems({"b": _text(SERVICE, newer, INGRESS)},
                                       {"b": _text(ROUTE, INGRESS, SERVICE)}), [])

    def test_stale_pin(self):
        changed = _with(INGRESS, annotations={"a": "c"})
        got = pins.problems({"b": _text(ROUTE, changed)}, {"b": _text(ROUTE, INGRESS)})
        self.assertEqual(len(got), 1)
        self.assertIn("b", got[0])
        self.assertIn("--write b", got[0])

    def test_pin_without_a_render(self):
        got = pins.problems({}, {"gone": _text(ROUTE)})
        self.assertEqual(len(got), 1)
        self.assertIn("gone", got[0])

    def test_edge_route_without_a_pin(self):
        got = pins.problems({"new": _text(ROUTE)}, {})
        self.assertEqual(len(got), 1)
        self.assertIn("new", got[0])

    def test_unpinned_bundle_without_edge_route_is_fine(self):
        self.assertEqual(pins.problems({"plain": _text(SERVICE, INGRESS)}, {}), [])


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.rendered, self.pins = self.tmp / "r", self.tmp / "p"
        self.rendered.mkdir()
        self.pins.mkdir()

    def test_write_then_check_round_trips(self):
        (self.rendered / "b.yaml").write_text(_text(SERVICE, ROUTE, INGRESS))
        pins.write(self.rendered, self.pins, ["b"])
        text = (self.pins / "b.yaml").read_text()
        self.assertTrue(text.startswith("# PINNED"))
        self.assertEqual(pins.check(self.rendered, self.pins), [])

    def test_check_reports_a_stale_file(self):
        (self.rendered / "b.yaml").write_text(_text(ROUTE))
        (self.pins / "b.yaml").write_text(_text(INGRESS))
        self.assertEqual(len(pins.check(self.rendered, self.pins)), 1)

    def test_main_exit_codes(self):
        (self.rendered / "b.yaml").write_text(_text(ROUTE))
        args = ["--rendered", str(self.rendered), "--pins", str(self.pins)]
        self.assertEqual(pins.main(args), 1)
        self.assertEqual(pins.main(args + ["--write", "b"]), 0)
        self.assertEqual(pins.main(args), 0)

    def test_main_needs_the_rendered_dir(self):
        with self.assertRaises(SystemExit), unittest.mock.patch("sys.stderr"):
            pins.main(["--pins", str(self.pins)])


class RepoPins(unittest.TestCase):
    def test_every_pin_names_a_chart_bundle(self):
        import fleetlib
        bundles = {pins.slug(d) for d, m in fleetlib.bundles()
                   if (fleetlib.bundle_spec(m).get("helm") or {}).get("chart")}
        for f in sorted(pins.PINS.glob("*.yaml")):
            with self.subTest(pin=f.name):
                self.assertIn(f.stem, bundles)


if __name__ == "__main__":
    unittest.main()
