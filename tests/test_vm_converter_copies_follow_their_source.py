"""A VM object converted from a Prometheus CR must disappear with its source.

infra-r9mzd.129 (2026-12-07): with prometheus_converter.convertWithOwnerReferences
false, a converted VMRule/VMProbe outlived the CR it came from. Formbricks was removed
from git on 2026-12-02, yet its two probes kept paging KustodyanEndpointUnreachable for
5 days, and an audit found 4 more such leftovers. The setting was false on purpose while
the core scrapes (kubelet, apiserver, KSM, node-exporter, coredns, operator) existed only
as converted copies of rancher-monitoring's ServiceMonitors; fleet !3483 made those
native (rancher-monitoring-config/core-scrapes.yml), so nothing core depends on a copy
any more and owner references can follow the source.
"""

import unittest

import yaml

from tests.fleetlib import repo_root


class VmConverterOwnsItsCopies(unittest.TestCase):
    def test_converted_copies_carry_owner_references(self):
        # victoria-metrics-operator chart 0.69.0 reads operator.enable_converter_ownership
        # into VM_ENABLEDPROMETHEUSCONVERTEROWNERREFERENCES (templates/server.yaml).
        values = yaml.safe_load((repo_root() / "monitoring-vm-operator" / "values.yml").read_text())
        self.assertIs(values["operator"].get("enable_converter_ownership"), True)
        self.assertIs(values["operator"].get("disable_prometheus_converter", False), False)

    def test_no_dead_converter_block(self):
        # operator.prometheus_converter.* is not a key of this chart: it was set for months
        # and never rendered, so "false on purpose" was in fact the chart default.
        values = yaml.safe_load((repo_root() / "monitoring-vm-operator" / "values.yml").read_text())
        self.assertNotIn("prometheus_converter", values["operator"])

    def test_core_scrapes_are_native_first(self):
        # The switch is only safe while the core scrapes are not conversions.
        self.assertTrue((repo_root() / "rancher-monitoring-config" / "core-scrapes.yml").is_file())


if __name__ == "__main__":
    unittest.main()
