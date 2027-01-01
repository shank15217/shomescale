"""R10-M7: last-resort DNS upstream is derived/validated, never baked.

client_resolvers.FALLBACK_UPSTREAM used to hardcode ONE operator-home
gateway (192.168.35.1) — a black hole on every other network. The
replacement (client_resolvers.fallback_upstream) resolves:
  1. validated SHOMESCALE_DNS_FALLBACK_UPSTREAM env,
  2. the default-route gateway from the kernel route table,
  3. documented public anchors.
"""

import os
import sys

import client_resolvers as cr

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

ROUTE_HEADER = ("Iface\tDestination\tGateway \tFlags\t RefCnt\tUse\t"
                "Metric\tMask\t\tMTU\tWindow\tIRTT\n")


def _gw_line(gw_hex, metric, iface="eth0"):
    return ("%s\t00000000\t%s\t0003\t0\t0\t%d\t0000FFFF\t0\t0\t0\n"
            % (iface, gw_hex, metric))


def _route_file(tmp_path, body):
    p = tmp_path / "route"
    p.write_text(ROUTE_HEADER + body)
    return str(p)


def test_gateway_decoded_little_endian(tmp_path):
    # 01 23 A8 C0 little-endian == 192.168.35.1
    rf = _route_file(tmp_path, _gw_line("0123A8C0", 100))
    assert cr.default_gateway_ip(rf) == "192.168.35.1"


def test_lowest_metric_default_route_wins(tmp_path):
    rf = _route_file(tmp_path,
                     _gw_line("0100000A", 600) + _gw_line("FE00000A", 100))
    # FE00000A LE == 10.0.0.254 (metric 100 beats 10.0.0.1 metric 600)
    assert cr.default_gateway_ip(rf) == "10.0.0.254"


def test_no_default_route_or_missing_file_returns_none(tmp_path):
    only_lan = ("eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
    assert cr.default_gateway_ip(_route_file(tmp_path, only_lan)) is None
    assert cr.default_gateway_ip(str(tmp_path / "absent")) is None
    # on-link default (gateway field zero) is not a gateway
    assert cr.default_gateway_ip(
        _route_file(tmp_path, _gw_line("00000000", 100))) is None


def test_env_override_wins_over_gateway(tmp_path):
    rf = _route_file(tmp_path, _gw_line("0123A8C0", 100))
    env = {cr.FALLBACK_ENV_VAR: "10.1.2.3, 10.1.2.4"}
    assert cr.fallback_upstream(rf, env) == ["10.1.2.3", "10.1.2.4"]


def test_invalid_env_entries_dropped_good_ones_kept(tmp_path, caplog):
    rf = _route_file(tmp_path, _gw_line("0123A8C0", 100))
    env = {cr.FALLBACK_ENV_VAR: "not-an-ip, 10.9.9.9, 999.1.1.1"}
    assert cr.fallback_upstream(rf, env) == ["10.9.9.9"]


def test_all_env_entries_invalid_falls_through_to_gateway(tmp_path):
    rf = _route_file(tmp_path, _gw_line("0123A8C0", 100))
    env = {cr.FALLBACK_ENV_VAR: "garbage,,nonsense"}
    assert cr.fallback_upstream(rf, env) == ["192.168.35.1"]


def test_island_network_final_fallback_is_public(tmp_path):
    missing = str(tmp_path / "no-route-file")
    assert cr.fallback_upstream(missing, {}) == list(
        cr.PUBLIC_FALLBACK_UPSTREAM)


def test_no_operator_home_literal_survives_in_module():
    # The audit's headline: no 192.168.35 (operator lab) anywhere near the
    # DNS fallback path. (tests/test_hardcoded_ip_literals_gate.py is the
    # repo-wide gate; this pins the class explicitly.)
    import client_dns
    for mod in (cr, client_dns):
        with open(mod.__file__, encoding="utf-8") as f:
            assert "192.168.35" not in f.read(), mod.__file__
