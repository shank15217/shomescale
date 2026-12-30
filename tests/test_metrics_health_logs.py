"""P7 acceptance: /metrics exposition, path/reason counters, health object,
structured logs with redaction, atomic textfile output.

Every acceptance criterion of card t_f56901cb maps to tests here:
  L1-a  strict Prometheus parse + HELP/TYPE on every family   -> TestExposition
  L1-b  scripted traffic fixture; paired ACL positive/negative -> TestTraffic
  L1-c  health gauge == messages; none orphan; status --json  -> TestHealth
  L1-d  valid-JSON logs; redaction sweep over a corpus        -> TestLogging
  L1-e  textfile atomic under mid-write SIGKILL               -> TestTextfile
  G4    loopback/reserved bind only                           -> TestBindGuard
"""

import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

import shomescale_health
import shomescale_logging as slog
import shomescale_metrics as sm

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# Strict Prometheus text parser (the in-test stand-in for promtool)
# ---------------------------------------------------------------------------

_LABEL = (r'[a-zA-Z_][a-zA-Z0-9_]*="[^"\\]*(?:\\.[^"\\]*)*"')
SAMPLE_RE = re.compile(
    r'^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)'
    r'(?:\{(?P<labels>' + _LABEL + r'(?:,' + _LABEL + r')*)\})?'
    r' (?P<value>[-+]?(?:\d+(?:\.\d+)?|NaN|\+Inf|-Inf))$')
HELP_RE = re.compile(r"^# HELP [a-zA-Z_:][a-zA-Z0-9_:]* \S.*$")
TYPE_RE = re.compile(r"^# TYPE [a-zA-Z_:][a-zA-Z0-9_:]* "
                     r"(counter|gauge|histogram|summary|untyped)$")


def strict_parse(text, check_families=True):
    """Parse Prometheus exposition strictly; return {(name, labels): value}.

    Raises AssertionError on ANY line that is not a valid HELP/TYPE/sample
    or on a sample whose family never declared HELP/TYPE first — the same
    class of error `promtool check metrics` reports. ``check_families``
    additionally asserts every family belongs to the shomescaled set
    (skip for synthetic fixtures).
    """
    series = {}
    declared = set()
    help_seen = set()
    type_seen = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if line.startswith("# HELP "):
            assert HELP_RE.match(line), f"line {lineno}: bad HELP: {line!r}"
            name = line.split()[2]
            assert name not in help_seen, f"line {lineno}: dup HELP {name}"
            help_seen.add(name)
            declared.add(name)
            continue
        if line.startswith("# TYPE "):
            assert TYPE_RE.match(line), f"line {lineno}: bad TYPE: {line!r}"
            name = line.split()[2]
            assert name not in type_seen, f"line {lineno}: dup TYPE {name}"
            type_seen.add(name)
            declared.add(name)
            continue
        assert not line.startswith("#") or line.startswith(("# HELP ",
                                                            "# TYPE ")), \
            f"line {lineno}: invalid comment: {line!r}"
        if line.startswith("#"):
            continue
        m = SAMPLE_RE.match(line)
        assert m, f"line {lineno}: unparseable sample: {line!r}"
        name = m.group("name")
        assert name in type_seen, f"line {lineno}: {name} sample before TYPE"
        assert name in help_seen, f"line {lineno}: {name} has no HELP"
        labels = m.group("labels") or ""
        key = (name, labels)
        assert key not in series, f"line {lineno}: duplicate series {key}"
        series[key] = float(m.group("value"))
    # every declared family must also parse as a name we know (L1 closure)
    if check_families:
        assert type_seen <= set(sm.FAMILIES), (
            f"unknown families exposed: {type_seen - set(sm.FAMILIES)}")
    return series


@pytest.fixture
def registry():
    return sm.MetricsRegistry()


# ---------------------------------------------------------------------------
# Scripted traffic fixture (byte-level packet builders)
# ---------------------------------------------------------------------------

def ipv4(dst=b"\x0a\x00\x00\x02", proto=17, frag=0, ihl=5, total=None,
         payload=b"x" * 10):
    header_len = ihl * 4
    length = total if total is not None else header_len + len(payload)
    return (bytes([0x40 | ihl, 0]) + length.to_bytes(2, "big")
            + b"\x00\x01" + frag.to_bytes(2, "big")
            + b"\x40" + bytes([proto]) + b"\x00\x00"
            + b"\x0a\x00\x00\x01" + dst + payload)


def ipv6(dst=b"\x20\x01\x0d\xb8" + b"\x00" * 12, nh=17):
    # fixed 40-byte header: ver/TC/flow(4) + len(2) + nh(1) + hop(1)
    # + src(16) + dst(16)
    return (b"\x60\x00\x00\x00\x00\x00" + bytes([nh, 64])
            + b"\x00" * 16 + dst)


GOOD_V4 = ipv4()
GOOD_V6 = ipv6()


class TestTraffic:
    def test_reason_labels_closed_set_exact(self):
        assert sm.DROP_REASONS == ("acl", "multicast", "fragment",
                                   "too_short", "unknown_protocol", "error")
        assert sm.PATHS == ("direct_ipv4", "direct_ipv6", "relay")

    def test_classification_matrix(self):
        cases = [
            (GOOD_V4, None),
            (GOOD_V6, None),
            (b"\x45" + b"\x00" * 11, "too_short"),          # < 20 bytes
            (ipv4(total=1500), "too_short"),                # truncated
            (ipv4(dst=b"\xe0\x00\x00\x01"), "multicast"),   # 224/4
            (ipv4(dst=b"\xff\xff\xff\xff"), "multicast"),   # broadcast
            (b"\x60\x00\x00\x00\x00\x00\x11\x40" + b"\x00" * 16
             + b"\xff\x02" + b"\x00" * 14, "multicast"),         # ff00::/8
            (ipv4(frag=0x2000), "fragment"),                # MF set
            (ipv4(frag=0x0005), "fragment"),                # offset > 0
            (ipv6(nh=44), "fragment"),                      # v6 frag ext
            (ipv4(proto=99), "unknown_protocol"),
            (ipv6(nh=132), "unknown_protocol"),
            (b"\x50" + b"\x00" * 19, "unknown_protocol"),   # version 5
        ]
        for raw, expected in cases:
            assert sm.classify_packet(raw) == expected, raw[:8].hex()

    def test_counters_under_scripted_fixture(self, registry):
        fixture = [
            (GOOD_V4, "direct_ipv4", True),
            (GOOD_V4, "direct_ipv4", True),
            (GOOD_V6, "direct_ipv6", True),
            (ipv4(), "relay", True),
            (ipv4(dst=b"\xe0\x00\x00\x01"), "direct_ipv4", True),
            (ipv4(proto=99), "direct_ipv4", True),
        ]
        for raw, path, allowed in fixture:
            registry.observe_packet("inbound", raw, path,
                                    acl_allowed=allowed)
        series = strict_parse(registry.render())
        assert series[("shomescaled_inbound_packets_total",
                       'path="direct_ipv4"')] == 2
        assert series[("shomescaled_inbound_packets_total",
                       'path="direct_ipv6"')] == 1
        assert series[("shomescaled_inbound_packets_total",
                       'path="relay"')] == 1
        assert series[("shomescaled_inbound_bytes_total",
                       'path="direct_ipv4"')] == 2 * len(GOOD_V4)
        assert series[("shomescaled_inbound_dropped_packets_total",
                       'reason="multicast"')] == 1
        assert series[("shomescaled_inbound_dropped_packets_total",
                       'reason="unknown_protocol"')] == 1
        assert ('shomescaled_inbound_dropped_packets_total',
                'reason="acl"') not in series  # no ACL denials in fixture

    def test_acl_reason_paired_positive_negative(self, registry):
        """reason="acl" increments EXACTLY when an ACL-denied packet drops."""
        before_pkts = registry.snapshot().get(
            "shomescaled_inbound_packets_total", {}).get('path="relay"', 0)
        before_acl = registry.snapshot().get(
            "shomescaled_inbound_dropped_packets_total", {}) \
            .get('reason="acl"', 0)

        # positive half: same GOOD packet, ACL denies -> acl drop only
        reason = registry.observe_packet("inbound", GOOD_V4, "relay",
                                         acl_allowed=False)
        assert reason == "acl"
        s = registry.snapshot()
        assert s["shomescaled_inbound_dropped_packets_total"][
                   'reason="acl"'] == before_acl + 1
        assert s.get("shomescaled_inbound_packets_total", {}).get(
            'path="relay"', 0) == before_pkts

        # negative half: ACL allows -> counted, acl counter untouched
        reason = registry.observe_packet("inbound", GOOD_V4, "relay",
                                         acl_allowed=True)
        assert reason is None
        s = registry.snapshot()
        assert s["shomescaled_inbound_dropped_packets_total"][
                   'reason="acl"'] == before_acl + 1
        assert s["shomescaled_inbound_packets_total"]['path="relay"'] == \
            before_pkts + 1

    def test_closed_label_enforcement(self, registry):
        with pytest.raises(sm.MetricError):
            registry.inc("shomescaled_inbound_packets_total",
                         {"path": "direct_mpls"})
        with pytest.raises(sm.MetricError):
            registry.observe_drop("outbound", "gremlin")
        with pytest.raises(sm.MetricError):
            registry.inc("shomescaled_advertised_routes")  # gauge, not ctr
        with pytest.raises(sm.MetricError):
            registry.inc("shomescaled_inbound_bytes_total",
                         {"path": "relay"}, value=-5)
        with pytest.raises(sm.MetricError):
            registry.inc("nope_not_a_family", {})

    def test_update_transfer_deltas_and_rebaseline(self, registry):
        registry.update_transfer({"A": (1000, 500)}, {"A": "relay"})
        registry.update_transfer({"A": (1500, 500)}, {"A": "relay"})
        s = registry.snapshot()
        assert s["shomescaled_inbound_bytes_total"]['path="relay"'] == 1500
        assert s["shomescaled_outbound_bytes_total"]['path="relay"'] == 500
        # counter regression rebaselines, never goes negative
        registry.update_transfer({"A": (100, 100)}, {"A": "relay"})
        registry.update_transfer({"A": (110, 105)}, {"A": "relay"})
        s = registry.snapshot()
        assert s["shomescaled_inbound_bytes_total"]['path="relay"'] == 1510
        assert s["shomescaled_outbound_bytes_total"]['path="relay"'] == 505


# ---------------------------------------------------------------------------
# Exposition + HTTP surface
# ---------------------------------------------------------------------------

class TestExposition:
    def test_render_strict_parse_with_help_type(self, registry):
        registry.set("shomescaled_advertised_routes", 3)
        registry.inc("shomescaled_inbound_packets_total",
                     {"path": "direct_ipv6"})
        registry.set("shomescaled_peer_connections", 2, {"state": "online"})
        series = strict_parse(registry.render())
        text = registry.render()
        for family, (mtype, _help, _labels) in sm.FAMILIES.items():
            assert f"# HELP {family} " in text
            assert f"# TYPE {family} {mtype}" in text
        assert series[("shomescaled_advertised_routes", "")] == 3
        assert series[("shomescaled_peer_connections",
                       'state="online"')] == 2

    def test_http_metrics_endpoint(self, registry):
        registry.inc("shomescaled_outbound_packets_total",
                     {"path": "direct_ipv4"}, value=7)
        srv = sm.MetricsHTTPServer(registry, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = srv.serve_in_thread()
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                body = r.read().decode()
                assert r.headers["Content-Type"].startswith("text/plain")
            strict_parse(body)
            assert 'shomescaled_outbound_packets_total{path="direct_ipv4"} 7' \
                in body
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/nope", timeout=5)
            assert e.value.code == 404
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_collector_runs_per_scrape(self, registry):
        calls = []

        def collector(reg):
            calls.append(1)
            reg.set("shomescaled_approved_routes", 42)

        srv = sm.MetricsHTTPServer(registry, host="127.0.0.1", port=0,
                                   collector=collector)
        port = srv.server_address[1]
        t = srv.serve_in_thread()
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                body = r.read().decode()
            assert calls and "shomescaled_approved_routes 42" in body
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_server_gauge_collector_from_store(self, registry):
        class FakeStore:
            peers = {
                "a": {"advertised_routes": "10.1.0.0/24, 10.2.0.0/24",
                      "approved_routes": "10.1.0.0/24", "online": True},
                "b": {"advertised_routes": "", "approved_routes": "",
                      "online": False},
                "c": {"advertised_routes": "192.168.9.0/24",
                      "approved_routes": "", "online": True,
                      "revoked": True},
            }
        sm.collect_server_gauges(registry, FakeStore())
        series = strict_parse(registry.render())
        assert series[("shomescaled_advertised_routes", "")] == 3
        assert series[("shomescaled_approved_routes", "")] == 1
        assert series[("shomescaled_peer_connections",
                       'state="online"')] == 1
        assert series[("shomescaled_peer_connections",
                       'state="offline"')] == 1


# ---------------------------------------------------------------------------
# G4 bind guard
# ---------------------------------------------------------------------------

class TestBindGuard:
    @pytest.mark.parametrize("host", [
        "127.0.0.1", "127.0.0.53", "::1", "localhost"])
    def test_loopback_allowed(self, host):
        if host == "localhost":
            pytest.skip("guard takes IP literals; localhost resolves "
                        "host-dependently")
        assert sm.assert_bind_allowed(host) == host

    @pytest.mark.parametrize("host", ["100.64.0.100", "100.64.0.1",
                                      "100.127.255.255"])
    def test_reserved_cgnat_allowed(self, host):
        assert sm.assert_bind_allowed(host) == host
        assert ipaddress.ip_address(host) in sm.CGNAT_RESERVED

    @pytest.mark.parametrize("host", [
        "", "0.0.0.0", "::", "8.8.8.8", "192.168.1.10", "100.128.0.1",
        "0.0.0.1", "2001:4860:4860::8888", "metrics.example.com"])
    def test_public_and_wildcard_refused(self, host):
        with pytest.raises(ValueError):
            sm.assert_bind_allowed(host)

    def test_server_construction_refuses_public_bind(self, registry):
        with pytest.raises(ValueError):
            sm.MetricsHTTPServer(registry, host="0.0.0.0", port=0)

    def test_daemon_config_public_bind_disables_not_crashes(self, tmp_path):
        """A bad metrics_bind must disable metrics, never kill the mesh."""
        import client_daemon
        cfg = {"metrics_port": 9999, "metrics_bind": "8.8.8.8"}
        metrics, health, paths, flows = client_daemon._init_observability(
            cfg, str(tmp_path / "config.json"))
        assert metrics is not None and health is not None
        assert paths["health"].endswith("health.json")


# ---------------------------------------------------------------------------
# Health object (L1-c)
# ---------------------------------------------------------------------------

class TestHealth:
    def _registry_with(self, n=3):
        h = shomescale_health.HealthRegistry()
        h.add("coordination_unreachable", {"server": "10.0.0.9"})
        for i in range(n):
            h.add("peer_path_relay", {"peer": f"laptop-{i}"})
        return h

    def test_orphan_codes_are_impossible(self):
        h = shomescale_health.HealthRegistry()
        with pytest.raises(shomescale_health.HealthError):
            h.add("totally_invented_code")
        with pytest.raises(shomescale_health.HealthError):
            h.add("coordination_unreachable", severity="critical")

    def test_gauge_equals_message_count(self):
        h = self._registry_with(3)
        reg = sm.MetricsRegistry()
        h.publish_to(reg)
        series = strict_parse(reg.render())
        total = sum(v for (name, labels), v in series.items()
                    if name == "shomescaled_health_messages")
        assert total == h.total() == 4
        assert series[("shomescaled_health_messages",
                       'type="peer_path_relay"')] == 3
        # all registered codes render (explicit zeros, no missing series)
        assert len([1 for (name, _l) in series
                    if name == "shomescaled_health_messages"]) == \
            len(shomescale_health.HEALTH_CODES)

    def test_snapshot_roundtrip_and_status_visibility(self, tmp_path):
        h = self._registry_with(2)
        path = str(tmp_path / "health.json")
        h.save(path)
        loaded = shomescale_health.HealthRegistry()
        assert loaded.load(path) == h.total()
        # every saved message is reachable (code+ids identical)
        saved = json.load(open(path))["messages"]
        assert {(m["code"], tuple(sorted(m["ids"].items())))
                for m in saved} == {(m["code"],
                                     tuple(sorted(m["ids"].items())))
                                    for m in h.messages()}
        assert all(m["code"] in shomescale_health.HEALTH_CODES
                   for m in saved)  # no orphan codes on disk either

    def test_status_json_exposes_health(self, tmp_path, monkeypatch,
                                        capsys):
        import client
        import client_wireguard
        import client_daemon

        h = self._registry_with(2)
        paths = {"config": str(tmp_path / "config.json"),
                 "health": str(tmp_path / "health.json"),
                 "metrics": str(tmp_path / "metrics.prom"),
                 "pid": str(tmp_path / "client.pid")}
        h.save(paths["health"])
        json.dump({"name": "box", "internal_ip": "100.64.1.5",
                   "listen_port": 51820}, open(paths["config"], "w"))
        monkeypatch.setattr(client_wireguard, "is_up", lambda: True)
        monkeypatch.setattr(client_daemon, "daemonize_check_stale",
                            lambda pid: True)
        client.cmd_status(None, None, paths, as_json=True)
        out = json.loads(capsys.readouterr().out)
        codes = {m["code"] for m in out["health"]}
        assert {"coordination_unreachable", "peer_path_relay"} <= codes
        # every daemon message is present verbatim
        assert out["health"][0]["ids"] == h.messages()[0]["ids"]
        # healthy node adds nothing
        assert "daemon_stopped" not in codes and "interface_down" not in codes

    def test_status_json_observes_local_conditions(self, tmp_path,
                                                   monkeypatch, capsys):
        import client
        import client_wireguard
        import client_daemon
        paths = {"config": str(tmp_path / "config.json"),
                 "health": str(tmp_path / "health.json"),
                 "metrics": str(tmp_path / "metrics.prom"),
                 "pid": str(tmp_path / "client.pid")}
        monkeypatch.setattr(client_wireguard, "is_up", lambda: False)
        monkeypatch.setattr(client_daemon, "daemonize_check_stale",
                            lambda pid: False)
        client.cmd_status(None, None, paths, as_json=True)
        out = json.loads(capsys.readouterr().out)
        codes = {m["code"] for m in out["health"]}
        assert {"daemon_stopped", "interface_down",
                "not_registered"} <= codes

    def test_eviction_is_bounded(self):
        h = shomescale_health.HealthRegistry(max_messages=5)
        for i in range(20):
            h.add("peer_path_relay", {"peer": f"p{i}"}, )
        assert h.total() == 5

    def test_client_path_labels_map_to_vendor_set(self):
        import client_path
        pm = client_path.PathManager(runner=lambda argv: (0, ""))

        def fake_track(key, state, endpoint):
            ctx = {"name": "n-" + key, "pubkey": key}
            ladder = []
            if state in (client_path.LAN_DIRECT, client_path.OBSERVED_DIRECT,
                         client_path.PEER_RELAY, client_path.RELAY_TLS):
                ladder = [state]
                ctx[state] = endpoint
            tr = client_path._PeerTrack(ctx, ladder, 0)
            pm._tracks[key] = tr
            return tr

        fake_track("KA=", client_path.LAN_DIRECT, "192.168.1.9:51820")
        fake_track("KB=", client_path.OBSERVED_DIRECT, "[fd00::5]:51820")
        fake_track("KC=", client_path.PEER_RELAY, "100.64.0.9:443")
        fake_track("KE=", client_path.RELAY_TLS, "derp1:443")
        fake_track("KD=", client_path.BLOCKED, "")
        assert pm.path_labels() == {"KA=": "direct_ipv4",
                                    "KB=": "direct_ipv6",
                                    "KC=": "relay",
                                    "KE=": "relay"}


# ---------------------------------------------------------------------------
# Structured logs (L1-d)
# ---------------------------------------------------------------------------

SECRET_VALUES = {
    "api_key": "ssk_A1B2C3D4_topsekret0123456789",
    "oauth": "sat1.p1eyJub2RlIjoiYSJ9.sigAAAABBBBcccc",
    "wg_priv": "k" * 43 + "=",
    "password": "hunter2-sup3r-s3cret",
    "token": "tok_" + "Z" * 40,
}


class TestLogging:
    def _corpus(self, logger):
        """Every plausible leak shape for this codebase."""
        logger.info("peers applied: %d", 3)  # legacy free-text call
        slog.log_event(logger, "info", "packet", "inbound_drop",
                       ids={"peer": "node-a"}, fields={"reason": "acl"})
        logger.warning("config: admin_secret= %s rejected",
                       SECRET_VALUES["password"])
        logger.error("auth failed for Authorization: Bearer %s",
                     SECRET_VALUES["token"])
        logger.info("key material ssk_A1B2C3D4_topsekret0123456789 issued")
        logger.info("issued sat1.p1eyJub2RlIjoiYSJ9.sigAAAABBBBcccc now")
        logger.info("interface privkey: %s", SECRET_VALUES["wg_priv"])
        logger.info("using token: %s", SECRET_VALUES["token"])
        try:
            raise RuntimeError(f"handshake blew up with "
                               f"password={SECRET_VALUES['password']}")
        except RuntimeError:
            logger.exception("crash path")

    def test_json_lines_and_redaction_sweep(self, tmp_path):
        logfile = tmp_path / "shomescale.jsonl"
        slog.clear_secrets()
        slog.register_secret(SECRET_VALUES["token"])
        slog.register_secret(SECRET_VALUES["api_key"])
        handler = slog.setup_logging("shomescaled", logfile=str(logfile),
                                     stream=False)
        assert handler is not None
        logger = __import__("logging").getLogger("shomescale-test-corpus")
        try:
            self._corpus(logger)
            handler.flush()
            raw = logfile.read_text()
            lines = [l for l in raw.splitlines() if l.strip()]
            assert len(lines) >= 8
            for line in lines:
                obj = json.loads(line)  # L1: every line parses
                assert {"ts", "level", "component", "event",
                        "ids"} <= set(obj)
                assert re.match(r"^\d{4}-\d{2}-\d{2}T", obj["ts"])
                assert re.match(r"^[a-z][a-z0-9_]*$", obj["event"])
            # L1 redaction sweep: no secret material anywhere in the file
            for name, value in SECRET_VALUES.items():
                assert value not in raw, f"{name} leaked"
            assert "topsekret" not in raw
            assert slog.REDACTED in raw  # positive control: we did redact
        finally:
            slog.clear_secrets()
            slog.setup_logging("shomescale-test-teardown", stream=True)

    def test_structured_event_fields(self, tmp_path):
        import logging
        logfile = tmp_path / "e.jsonl"
        slog.setup_logging("dataplane", logfile=str(logfile), stream=False)
        logger = logging.getLogger("shomescale-test-fields")
        try:
            slog.log_event(logger, "info", "packet", "inbound_drop",
                           ids={"peer": "n1"},
                           fields={"reason": "acl", "bytes": 512})
            logging.getLogger().handlers[0].flush()
            obj = json.loads(logfile.read_text().splitlines()[-1])
            assert obj["event"] == "inbound_drop"
            # event-level component wins over the formatter default
            assert obj["component"] == "packet"
            assert obj["ids"] == {"peer": "n1"}
            assert obj["fields"]["bytes"] == 512
            assert "detail" not in obj  # structured call adds no free text
        finally:
            slog.setup_logging("shomescale-test-teardown", stream=True)

    def test_rotation_keeps_file_bounded(self, tmp_path):
        logfile = tmp_path / "r.jsonl"
        handler = slog.setup_logging("rot", logfile=str(logfile),
                                     stream=False, max_bytes=4096,
                                     backups=3)
        logger = __import__("logging").getLogger("shomescale-test-rot")
        try:
            for i in range(200):
                logger.info("padding line %d %s", i, "x" * 60)
            handler.flush()
            assert os.path.exists(str(logfile) + ".1")
            assert os.path.getsize(str(logfile)) <= 4096 + 512
        finally:
            slog.setup_logging("shomescale-test-teardown", stream=True)

    def test_redact_is_idempotent_and_narrow(self):
        assert slog.redact("route 10.0.0.0/24 via relay") == \
            "route 10.0.0.0/24 via relay"
        once = slog.redact("token: abc123def456")
        assert slog.redact(once) == once
        assert "abc123def456" not in once


# ---------------------------------------------------------------------------
# Textfile atomicity (L1-e)
# ---------------------------------------------------------------------------

class TestTextfile:
    def test_atomic_replace_valid_and_no_tmp_visible_as_prom(self, registry,
                                                             tmp_path):
        registry.set("shomescaled_advertised_routes", 1)
        target = tmp_path / "node" / "shomescaled.prom"
        sm.write_textfile(str(target), registry.render())
        strict_parse(target.read_text())
        leftovers = [p for p in target.parent.iterdir()
                     if p.name.endswith(".prom") and p.name != target.name]
        assert leftovers == []  # tmp files never masquerade as .prom

    def test_survives_mid_write_sigkill(self, tmp_path):
        """SIGKILL a writer loop; the .prom target is ALWAYS one whole
        generation — the primed file or the new body, never a mix/torn."""
        target = tmp_path / "textfile" / "shomescaled.prom"
        body_a = "# HELP x h\n# TYPE x gauge\nx 1\n"
        sm.write_textfile(str(target), body_a)  # prime (never absent)

        def _generation(n=2000):
            return "".join(f"# HELP x{i} h\n# TYPE x{i} gauge\n"
                           f"x{i} {i}\n" for i in range(n))
        body_b = _generation()  # ~90 KB of fully valid exposition
        script = tmp_path / "writer.py"
        script.write_text(
            "import sys\n"
            f"sys.path.insert(0, {REPO!r})\n"
            "import shomescale_metrics as sm\n"
            "text = ''.join(f'# HELP x{i} h\\n# TYPE x{i} gauge\\n'"
            "                 f'x{i} {i}\\n' for i in range(2000))\n"
            "while True:\n"
            f"    sm.write_textfile({str(target)!r}, text)\n")
        for _ in range(8):
            proc = subprocess.Popen([sys.executable, str(script)],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            time.sleep(0.25)  # let it churn through writes
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            content = target.read_text()
            assert content in (body_a, body_b), \
                "live file is a torn generation, not a complete one"
            strict_parse(content, check_families=False)

    def test_write_failure_leaves_previous_content(self, tmp_path):
        target = tmp_path / "a.prom"
        sm.write_textfile(str(target), "good 1\n")
        blocker = tmp_path / "blocker"
        blocker.write_text("I am a file, not a directory")
        with pytest.raises(OSError):
            sm.write_textfile(str(blocker / "nested" / "c.prom"), "x")
        assert target.read_text() == "good 1\n"
        assert not list(tmp_path.glob(".*tmp-*"))  # tmp cleaned up
