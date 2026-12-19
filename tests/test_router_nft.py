"""shomescale S2 tests: nftables renderer goldens + router applier.

L1: the generated ruleset and the router-role sysctl/wg0.conf artefacts are
golden-snapshotted (design §8 L1 — "the only realistic way to catch a
silently-widened forward rule"). L0: the applier's fail-closed refusals.
"""

import ipaddress
import json
import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from client_router import (RouterApplier, candidate_routes,
                           enumerate_interfaces, filter_local_overlaps,
                           lan_interface, local_overlap)
from shomescale_nft import render_ruleset
from tests.golden_files import assert_golden
from tests.fake_net import FakeNet

PREFIXES_MIXED = [
    {"cidr": "192.168.35.0/24", "mode": "nat",
     "sources": ["100.64.0.2", "100.64.0.3"], "lan_if": "eth0"},
    {"cidr": "10.7.7.0/24", "mode": "route",
     "sources": ["100.64.0.4"], "lan_if": "eth1"},
    {"cidr": "172.16.5.0/24", "mode": "nat",
     "sources": [], "lan_if": "eth0"},
]


class TestNftRenderer:
    def test_golden_mixed_modes(self):
        assert_golden("router-nft-mixed",
                      render_ruleset(PREFIXES_MIXED))

    def test_golden_route_only_has_no_postrouting(self):
        text = render_ruleset([PREFIXES_MIXED[1]])
        assert_golden("router-nft-route-only", text)
        assert "postrouting" not in text
        assert "masquerade" not in text

    def test_skeleton_invariants(self):
        text = render_ruleset(PREFIXES_MIXED)
        assert "type filter hook forward priority filter; policy drop;" \
            in text
        assert "iifname \"wg0\" ip saddr != 100.64.0.0/24 drop" in text
        assert 'iifname "wg0" drop' in text
        assert "ct state established,related accept" in text
        assert "tcp flags syn tcp option maxseg size set rt mtu" in text
        # T5: the ONLY way from the tunnel is via a per-prefix src set
        assert "ip saddr @lan_192_168_35_0_24_src ip daddr " \
               "192.168.35.0/24 accept" in text

    def test_empty_sources_renders_empty_set_not_wildcard(self):
        text = render_ruleset([{"cidr": "10.9.0.0/24", "mode": "nat",
                                "sources": [], "lan_if": "eth0"}])
        assert "set lan_10_9_0_0_24_src {" in text
        # empty elements => nobody may use the prefix; NOT an omitted match
        assert "elements = {}" in text

    def test_missing_lan_if_refused(self):
        with pytest.raises(ValueError):
            render_ruleset([{"cidr": "10.9.0.0/24", "mode": "nat",
                             "sources": []}])

    def test_no_prefixes_renders_nothing(self):
        assert render_ruleset([]) == ""

    def test_clamp_disabled_is_labelled_as_test_scaffolding(self):
        text = render_ruleset([PREFIXES_MIXED[0]], clamp=False)
        assert "# tcp flags syn tcp option maxseg size set rt mtu" in text
        assert "\n    tcp flags syn tcp option maxseg size set rt mtu" \
            not in text


# ------------------------------------------------------------ enumeration
def _fake_with_lans():
    fake = FakeNet()
    fake.add_addr("lo", "127.0.0.1", 8)
    fake.add_addr("eth0", "192.168.35.7", 24)
    fake.add_addr("eth1", "10.7.7.1", 24)
    fake.add_addr("wg0", "100.64.0.1", 24)
    fake.add_addr("docker0", "172.17.0.1", 16)
    return fake


class TestSelfCheck:
    def test_candidates_exclude_lo_mesh_and_accept_lans(self):
        cands = candidate_routes(enumerate_interfaces(_fake_with_lans().run))
        cidrs = sorted(c["cidr"] for c in cands)
        assert cidrs == ["10.7.7.0/24", "172.17.0.0/16", "192.168.35.0/24"]
        by_cidr = {c["cidr"]: c["ifname"] for c in cands}
        assert by_cidr["192.168.35.0/24"] == "eth0"

    def test_lan_interface_resolution(self):
        ifaces = enumerate_interfaces(_fake_with_lans().run)
        assert lan_interface("192.168.35.128/25", ifaces) == "eth0"
        assert lan_interface("192.168.99.0/24", ifaces) is None
        assert lan_interface("100.64.0.0/24", ifaces) is None  # wg excluded

    def test_local_overlap_guard(self):
        ifaces = enumerate_interfaces(_fake_with_lans().run)
        assert local_overlap("192.168.35.0/24", ifaces) == "eth0"
        assert local_overlap("192.168.1.0/24", ifaces) is None

    def test_filter_local_overlaps_prunes_foreign_prefix_keeps_host(self):
        ifaces = enumerate_interfaces(_fake_with_lans().run)
        peers = [{"name": "router-r", "internal_ip": "100.64.0.9",
                  "allowed_ips": "100.64.0.9/32, 192.168.35.0/24, "
                                 "10.20.0.0/24",
                  "approved_routes": "192.168.35.0/24, 10.20.0.0/24"}]
        pruned, skipped = filter_local_overlaps(peers, ifaces)
        assert pruned[0]["allowed_ips"] == "100.64.0.9/32, 10.20.0.0/24"
        assert pruned[0]["approved_routes"] == "10.20.0.0/24"
        assert skipped == [{"cidr": "192.168.35.0/24", "via": "router-r"}]


# ---------------------------------------------------------------- applier
class TestRouterApplier:
    def _applier(self, tmp_path, fake):
        return RouterApplier(runner=fake.run, clamp=True,
                             nft_dest=str(tmp_path / "shomescale.nft"),
                             sysctl_dest=str(tmp_path / "90-shomescale.conf"))

    ROUTES_SELF = [{"cidr": "192.168.35.0/24", "approved": True,
                    "present": True, "mode": "nat"}]
    RULES = {"192.168.35.0/24": {"mode": "nat",
                                 "sources": ["100.64.0.2"]}}

    def test_apply_writes_sysctl_then_nft(self, tmp_path):
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        rpt = applier.apply(self.ROUTES_SELF, self.RULES)
        assert rpt["enabled"] == ["192.168.35.0/24"] and not rpt["refused"]
        assert rpt["sysctl_applied"] is True
        sysctl = open(str(tmp_path / "90-shomescale.conf")).read()
        assert sysctl.index("net.ipv4.ip_forward") \
            < sysctl.index("net.ipv4.conf.all.rp_filter")   # §6.5 order
        assert "net.ipv4.conf.eth0.rp_filter = 2" in sysctl
        assert "net.ipv4.conf.wg0.rp_filter = 0" in sysctl
        assert fake.sysctl["net.ipv4.ip_forward"] == "1"
        applied = open(str(tmp_path / "shomescale.nft")).read()
        assert "iifname \"wg0\" ip saddr @lan_192_168_35_0_24_src" in applied
        assert "masquerade" in applied

    def test_apply_refuses_prefix_not_local(self, tmp_path):
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        rpt = applier.apply(
            [{"cidr": "192.168.99.0/24", "approved": True,
              "present": True, "mode": "nat"}],
            {"192.168.99.0/24": {"mode": "nat", "sources": []}})
        assert rpt["enabled"] == []
        assert rpt["refused"][0]["reason"] == "prefix_not_local"
        # no sysctl, no nft writes — refusing must not touch the dataplane
        assert not (tmp_path / "shomescale.nft").exists()
        assert not any(c[0] == "sysctl" for c in fake.calls)

    def test_revocation_tears_table_down(self, tmp_path):
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        applier.apply(self.ROUTES_SELF, self.RULES)
        assert fake.nft != ""
        rpt = applier.apply([], {})
        assert rpt["enabled"] == []
        assert fake.nft == ""            # table deleted
        nft_calls = [c for c in fake.calls if c[0] == "nft"]
        assert nft_calls[-1][:3] == ["nft", "delete", "table"]

    def test_first_apply_with_nothing_never_touches_nft(self, tmp_path):
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        rpt = applier.apply(None, None)
        assert rpt == {"enabled": [], "refused": [], "nft": "",
                       "sysctl_applied": False}
        assert not any(c[0] == "nft" for c in fake.calls)

    def test_torn_down_state_does_not_repeat_deletes(self, tmp_path):
        """A router that was revoked while offline tears down exactly once."""
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        revoked = [{"cidr": "192.168.35.0/24", "approved": False,
                    "present": True, "mode": None}]
        applier.apply(revoked, {})       # record present => one teardown
        applier.apply(revoked, {})       # subsequent reconciles: no-op
        assert len([c for c in fake.calls if c[0] == "nft"]) == 1

    def test_safe_mode_refuses_forwarding_change(self, tmp_path):
        fake = _fake_with_lans()
        applier = RouterApplier(runner=fake.run, clamp=True,
                                nft_dest=str(tmp_path / "s.nft"),
                                sysctl_dest=str(tmp_path / "s.conf"),
                                safe_mode=True)
        rpt = applier.apply(self.ROUTES_SELF, self.RULES)
        assert rpt["refused"][0]["reason"] == \
            "safe_mode_refuses_forwarding_change"
        assert not (tmp_path / "s.nft").exists()

    def test_unapproved_records_never_render_rules(self, tmp_path):
        fake = _fake_with_lans()
        applier = self._applier(tmp_path, fake)
        rpt = applier.apply(
            [{"cidr": "192.168.35.0/24", "approved": False,
              "present": True, "mode": "nat"}], {})
        assert rpt["enabled"] == []
        # at most a table-delete teardown; NEVER a ruleset apply or sysctl
        assert ["nft", "-f"] not in [c[:2] for c in fake.calls]
        assert ["sysctl", "-p"] not in [c[:2] for c in fake.calls]


# ------------------------------------------------------------- wg0.conf L1
class TestWgConfGolden:
    def test_golden_wg0_conf_with_subnet_routes(self):
        from client_wireguard import generate_conf
        config = {"internal_ip": "100.64.0.2", "privkey": "PRIV" + "x" * 39,
                  "listen_port": 51820, "name": "node-b"}
        peers = [
            {"name": "node-b", "pubkey": "self", "endpoint": "e",
             "allowed_ips": "100.64.0.2/32"},
            {"name": "router-a", "pubkey": "PUB" + "y" * 40 + "=",
             "endpoint": "203.0.113.7:51820",
             "allowed_ips": "100.64.0.1/32, 192.168.35.0/24"},
        ]
        assert_golden("wg0-conf-subnets",
                      generate_conf(config, peers, include_interface=True))

    def test_route_manager_desired_includes_prefix_only_when_flag_on(self):
        from client_routes import build_desired
        peers = [{"name": "router-a", "internal_ip": "100.64.0.1",
                  "allowed_ips": "100.64.0.1/32, 192.168.35.0/24",
                  "approved_routes": "192.168.35.0/24"}]
        off = build_desired(peers, {"subnet_routing": False}, me="node-b")
        assert set(off) == {"100.64.0.1/32"}
        on = build_desired(peers, {"subnet_routing": True}, me="node-b")
        assert set(on) == {"100.64.0.1/32", "192.168.35.0/24"}
