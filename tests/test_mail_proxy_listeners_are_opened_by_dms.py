"""docker-mailserver opens the PROXY listeners itself; values.yml must not (infra-oufd6).

Chart 8 passes proxyProtocol.trustedNetworks to DMS as PROXY_PROTOCOL_TRUSTED_NETWORKS,
and DMS 18 then adds 12525/10587/10465 to master.cf (setup.d/proxy-protocol.sh) and
copies features/proxy-protocol.conf (10143/10993/10110/10995/14190) into Dovecot. A
second copy from our dovecot.cf or user-patches.sh means duplicate master.cf services
and two Dovecot listeners on one port: Postfix or Dovecot fails to start and all mail
stops.

The Postfix PROXY ports are fenced by the Calico policy ../mail/docker-mailserver-netpol.yml
(router only), so DMS's own nftables fence stays off: it needs NET_ADMIN, which PSA
baseline on ns mail does not allow, and DMS fails its start when it cannot install it.

Chart 8 also turned ENABLE_QUOTAS into "empty = off with LDAP"; the live server runs
quotas (features.d/quota.conf), so the value is pinned.
"""

from __future__ import annotations

import unittest

import yaml

from tests.fleetlib import repo_root

BUNDLE = repo_root() / "mail" / "docker-mailserver"
VALUES_TEXT = (BUNDLE / "values.yml").read_text()
VALUES = yaml.safe_load(VALUES_TEXT)
FLEET = yaml.safe_load((BUNDLE / "fleet.yml").read_text())


def major(version: str) -> int:
    return int(version.split(".")[0])


class ProxyListenersAreOpenedByDms(unittest.TestCase):
    def test_chart_is_8_or_later(self):
        self.assertGreaterEqual(major(FLEET["helm"]["version"]), 8)

    def test_proxy_protocol_is_opted_in(self):
        # Default false since chart 8: without it DMS opens no PROXY port, the router's
        # send-proxy connections are refused and all public mail stops.
        self.assertIs(VALUES["proxyProtocol"]["enabled"], True)

    def test_dms_firewall_is_off_because_calico_fences_the_ports(self):
        self.assertIs(VALUES["proxyProtocol"]["firewall"], False)
        self.assertTrue((repo_root() / "mail" / "docker-mailserver-netpol.yml").is_file())

    def test_dovecot_cf_declares_no_proxy_listener(self):
        dovecot = VALUES["configMaps"]["dovecot.cf"]["data"]
        self.assertNotIn("haproxy", dovecot)
        self.assertNotIn("proxyProtocol", dovecot)

    def test_user_patches_add_no_proxy_service_to_master_cf(self):
        patches = VALUES["configMaps"]["user-patches.sh"]["data"]
        for token in ("upstream_proxy_protocol", "12525", "10587", "10465", "postscreen_cache_map"):
            self.assertNotIn(token, patches)

    def test_ldap_quotas_stay_on(self):
        self.assertEqual(VALUES["deployment"]["env"]["ENABLE_QUOTAS"], 1)


if __name__ == "__main__":
    unittest.main()
