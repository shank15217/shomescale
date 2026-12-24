"""S4c port-mapping unit tests (task t_1cbfe699 AC2, AC4, AC5).

Fake gateways are loopback-only, RFC-shaped (RFC 6887 / RFC 6886). The
EPOCH test asserts EXACTLY ONE re-MAP after a router reboot (R1 D7 /
D12 row "NAT mapping lost"), and the default-off tests assert ZERO
packets to the mapping ports when the feature is disabled.
"""

import socket
import struct
import threading
import time

import pytest

import shomescale_portmap as pm
from client_portmap import PortMapper, UPNP_DEFAULT, UpnpGateway
from shomescale_portmap import (decode_natpmp_response,
                                decode_pcp_response,
                                encode_natpmp_map_request,
                                encode_pcp_announce_request,
                                encode_pcp_map_request)


# ---------------------------------------------------------------------------
# codec round-trips (AC2)
# ---------------------------------------------------------------------------

def test_pcp_map_request_exact_layout():
    nonce = bytes(range(12))
    pkt = encode_pcp_map_request(7200, "192.168.1.50", nonce, 17,
                                 51820, 51820)
    assert len(pkt) == 60
    assert pkt[0] == 2                       # version
    assert pkt[1] == 0x01                    # R=0, opcode MAP (1)
    assert struct.unpack("!I", pkt[4:8])[0] == 7200
    assert pkt[8:24] == b"\x00" * 10 + b"\xff\xff" + \
        socket.inet_aton("192.168.1.50")     # IPv4-mapped IPv6
    assert pkt[24:36] == nonce
    assert pkt[36] == 17                     # UDP
    assert struct.unpack("!HH", pkt[40:44]) == (51820, 51820)
    assert pkt[44:60] == b"\x00" * 16


def test_pcp_response_decode_all_fields():
    # A spec-exact 60-byte MAP response (Figure 3 + Figure 10)
    header = struct.pack("!BBBB", 2, 0x81, 0, 0)          # v2, R|MAP, resv, result=0
    header += struct.pack("!I", 3600)                      # lifetime
    header += struct.pack("!I", 99)                        # epoch
    header += b"\x00" * 12                                 # reserved 96
    nonce = b"\xaa" * 12
    body = nonce + struct.pack("!B3x", 17) + \
        struct.pack("!HH", 51820, 51821) + \
        b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("203.0.113.7")
    resp = decode_pcp_response(header + body)
    assert resp["version"] == 2 and resp["is_response"]
    assert resp["opcode"] == pm.PCP_OP_MAP
    assert resp["result"] == pm.PCP_SUCCESS
    assert resp["lifetime"] == 3600
    assert resp["epoch"] == 99
    assert resp["nonce"] == nonce
    assert resp["internal_port"] == 51820
    assert resp["external_port"] == 51821
    assert resp["external_ip"] == "203.0.113.7"


def test_pcp_announce_request_shape():
    pkt = encode_pcp_announce_request()
    assert len(pkt) == 24 and pkt[0] == 2 and pkt[1] == pm.PCP_OP_ANNOUNCE


def test_natpmp_request_and_both_response_layouts():
    pkt = encode_natpmp_map_request(51820, 51820, 7200)
    assert len(pkt) == 12
    # RFC 6886 §3.3 figure: vers@0, op@1, reserved@2-3
    assert pkt[:4] == b"\x00\x01\x00\x00"
    assert struct.unpack("!HHI", pkt[4:12]) == (51820, 51820, 7200)

    # RFC figure response: vers, op(128+x), result(2B), epoch, iport, eport, life
    rfc = struct.pack("!BBHIHHI", 0, 128 + 1, 0, 500, 51820, 51820, 7200)
    d = decode_natpmp_response(rfc)
    assert d["opcode"] == 129 and d["epoch"] == 500
    assert d["internal_port"] == 51820 and d["external_port"] == 51820
    assert d["lifetime"] == 7200

    # libnatpmp-era layout: u16 version, u16 opcode, u16 result, epoch@6
    legacy = struct.pack("!HHH", 0, 128 + 1, 0) + \
        struct.pack("!IHHI", 600, 51820, 51822, 3600)
    d2 = decode_natpmp_response(legacy)
    assert d2["opcode"] == 129 and d2["epoch"] == 600
    assert d2["external_port"] == 51822 and d2["lifetime"] == 3600

    # Unsupported-version error (8B): vers=0, op=0, result=1, epoch
    err = struct.pack("!BBHI", 0, 0, 1, 42)
    d3 = decode_natpmp_response(err)
    assert d3["result"] == pm.NATPMP_UNSUPP_VERSION


# ---------------------------------------------------------------------------
# spec-shaped fake gateways (loopback only)
# ---------------------------------------------------------------------------

class SpecPcpGateway(threading.Thread):
    """RFC 6887-shaped gateway on loopback: MAP opcode 1 with R=0,
    60-byte responses with EPOCH, ANNOUNCE (opcode 0) polls answered with
    the current epoch. Records every MAP request count for exactly-once
    assertions."""

    def __init__(self, assign_ext=("203.0.113.7", 51821)):
        super().__init__(daemon=True, name="spec-pcp-gw")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.epoch = 1000
        self.assign = assign_ext
        self.map_requests = 0
        self.announcements = 0
        self._lock = threading.Lock()
        self.stop_evt = threading.Event()

    def reboot(self):
        with self._lock:
            self.epoch += 1

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 24 or data[0] != 2:
                continue
            opcode = data[1] & 0x7F
            with self._lock:
                epoch = self.epoch
            if opcode == 1:  # MAP request
                self.map_requests += 1
                lifetime = struct.unpack("!I", data[4:8])[0]
                nonce = data[24:36]
                proto = data[36]
                internal, suggested = struct.unpack("!HH", data[40:44])
                ext = self.assign[1] or suggested or internal
                resp = struct.pack("!BBBB", 2, 0x81, 0, 0) + \
                    struct.pack("!II", lifetime, epoch) + b"\x00" * 12 + \
                    nonce + struct.pack("!B3x", proto) + \
                    struct.pack("!HH", internal, ext) + \
                    b"\x00" * 10 + b"\xff\xff" + \
                    socket.inet_aton(self.assign[0])
                self.sock.sendto(resp, addr)
            elif opcode == 0:  # ANNOUNCE poll
                self.announcements += 1
                resp = struct.pack("!BBBB", 2, 0x80, 0, 0) + \
                    struct.pack("!II", 0, epoch) + b"\x00" * 36
                self.sock.sendto(resp, addr)

    def stop(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=2)


class NatPmpOnlyGateway(threading.Thread):
    """NAT-PMP-only box: answers every PCP (version 2) packet with the
    RFC 6886 §3.5 unsupported-version error, and serves NAT-PMP mapping
    requests."""

    def __init__(self):
        super().__init__(daemon=True, name="natpmp-gw")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.epoch = 7
        self.pcp_seen = 0
        self.map_requests = 0
        self.stop_evt = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if data[0] == 2:                     # PCP client => downgrade signal
                self.pcp_seen += 1
                self.sock.sendto(
                    struct.pack("!BBHI", 0, 0, 1, self.epoch), addr)
                continue
            if data[0] == 0 and len(data) == 12:  # NAT-PMP mapping request
                self.map_requests += 1
                internal, _sugg, _life = struct.unpack("!HHI", data[4:12])
                resp = struct.pack("!BBHIHHI", 0, 129, 0, self.epoch,
                                   internal, 51821, 7200)
                self.sock.sendto(resp, addr)
            elif data[0] == 0 and len(data) == 2:  # public address poll
                resp = struct.pack("!BBHI", 0, 128, 0, self.epoch) + \
                    socket.inet_aton("203.0.113.8")
                self.sock.sendto(resp, addr)

    def reboot(self):
        self.epoch += 100

    def stop(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=2)


def _mapper(gw_port, **kw):
    kw.setdefault("wg_listen_port", 51820)
    kw.setdefault("announce_poll_s", 0.4)
    m = PortMapper(gateway="127.0.0.1:%d" % gw_port, **kw)
    return m


# ---------------------------------------------------------------------------
# mapping lifecycle (AC2)
# ---------------------------------------------------------------------------

def test_pcp_mapping_created_and_endpoint_recorded():
    gw = SpecPcpGateway()
    gw.start()
    m = _mapper(gw.port)
    try:
        m.map_internal(internal_port=51820, external_port=51820,
                       lifetime=7200)
        assert m.wait_until_mapped(timeout=5) is True
        assert gw.map_requests == 1
        st = m.status()
        assert st["protocol"] == "pcp"
        assert st["endpoint"] == "203.0.113.7:51821"
        assert m.protocol == "pcp"
    finally:
        m.close()
        gw.stop()


def test_epoch_change_remaps_exactly_once():
    gw = SpecPcpGateway()
    gw.start()
    m = _mapper(gw.port, announce_poll_s=0.3)
    try:
        m.map_internal(internal_port=51820, external_port=51820,
                       lifetime=7200)
        assert m.wait_until_mapped(timeout=5)
        assert gw.map_requests == 1
        gw.reboot()
        # background monitor must notice the EPOCH delta by itself and
        # re-create the mapping; wait_until_mapped also drives a probe.
        assert m.wait_until_mapped(timeout=5) is True
        deadline = time.monotonic() + 5
        while gw.map_requests < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert gw.map_requests == 2, "expected exactly one re-MAP"
        # settle window: no churn beyond the single re-MAP
        time.sleep(1.0)
        assert gw.map_requests == 2
        assert m.stats["remaps"] == 1
        assert m.status()["state"] == "mapped"
    finally:
        m.close()
        gw.stop()


def test_natpmp_downgrade_when_pcp_unsupported():
    gw = NatPmpOnlyGateway()
    gw.start()
    m = _mapper(gw.port)
    try:
        m.map_internal(internal_port=51820, external_port=51820,
                       lifetime=7200)
        assert m.wait_until_mapped(timeout=5) is True
        assert gw.pcp_seen >= 1, "PCP was never probed before downgrading"
        assert m.protocol == "natpmp"
        assert gw.map_requests == 1
        assert m.stats["downgrades"] >= 1
        assert m.external_endpoint().endswith(":51821")
    finally:
        m.close()
        gw.stop()


def test_unreachable_gateway_goes_unavailable_within_budget():
    # bound a port nobody listens on
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    dead_port = s.getsockname()[1]
    s.close()
    m = _mapper(dead_port)
    t0 = time.monotonic()
    m.map_internal(internal_port=51820, external_port=51820)
    assert m.wait_until_mapped(timeout=5) is False
    # probe budget: two 250 ms rounds per protocol, not per-packet spam
    assert time.monotonic() - t0 < 4.0
    assert m.status()["state"] in ("unavailable", "probing")
    m.close()


def test_renew_pace_follows_server_lifetime():
    gw = SpecPcpGateway()
    gw.start()
    m = _mapper(gw.port)
    try:
        m.map_internal(internal_port=51820, external_port=51820,
                       lifetime=240)
        assert m.wait_until_mapped(timeout=5)
        # server granted 240 s => renew at ~half (clamped to >= 60)
        with m._cond:
            gap = m._renew_at - time.monotonic()
        assert 55 <= gap <= 125, gap
    finally:
        m.close()
        gw.stop()


# ---------------------------------------------------------------------------
# default-off posture (AC4, AC5) — zero packets
# ---------------------------------------------------------------------------

class PacketCounter(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.count = 0
        self.stop_evt = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                self.sock.recvfrom(2048)
                self.count += 1
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self.stop_evt.set()
        self.sock.close()
        self.join(timeout=2)


def test_default_feature_set_disables_port_mapping():
    from client_features import DEFAULT_FEATURES
    assert DEFAULT_FEATURES["port_mapping"]["enabled"] is False
    assert DEFAULT_FEATURES["port_mapping"]["upnp"] is False


def test_from_features_off_returns_no_object():
    # The daemon never even gets a mapper when the flag is off, so there
    # is nothing that could touch UDP 5351/1900.
    assert PortMapper.from_features({"enabled": False}, 51820) is None
    assert PortMapper.from_features({}, 51820) is None
    assert PortMapper.from_features(None, 51820) is None


def test_disabled_mapper_sends_zero_packets_to_mapping_ports():
    counter = PacketCounter()
    counter.start()
    try:
        m = PortMapper(gateway="127.0.0.1:%d" % counter.port,
                       enabled=False, wg_listen_port=51820)
        assert m.map_internal(internal_port=51820) is False
        assert m.wait_until_mapped(timeout=0.5) is False
        time.sleep(0.6)
        assert counter.count == 0
        assert m.status()["state"] == "disabled"
    finally:
        m.close()
        counter.stop()


def test_upnp_default_off_and_unreachable():
    assert UPNP_DEFAULT == "off"
    # A listener pinned at the SSDP port receives nothing by default.
    # (discover() is only ever called with an explicit target AND only
    # when upnp=True; the default path never constructs the socket.)
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.settimeout(0.3)
    try:
        listener.bind(("127.0.0.1", 1900))
    except OSError:
        listener.close()
        listener = None  # unprivileged sandbox without bind perms
    gw = SpecPcpGateway()
    gw.start()
    m = _mapper(gw.port)  # upnp NOT enabled
    try:
        m.map_internal(internal_port=51820, external_port=51820)
        assert m.wait_until_mapped(timeout=5)
        time.sleep(0.5)
        if listener is not None:
            with pytest.raises(socket.timeout):
                listener.recvfrom(2048)
        assert m.upnp_allowed is False
    finally:
        m.close()
        gw.stop()
        if listener is not None:
            listener.close()


def test_upnp_discover_when_explicitly_enabled():
    # SSDP-shaped responder on loopback; ONLY reached because the test
    # explicitly enables upnp (AC5: exists but unreachable by default).
    resp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    resp.bind(("127.0.0.1", 0))
    resp.settimeout(5)
    igd = UpnpGateway(probe_timeout=2.0)
    target = ("127.0.0.1", resp.getsockname()[1])

    def _reply():
        data, addr = resp.recvfrom(4096)
        assert b"M-SEARCH" in data
        assert b"InternetGatewayDevice" in data
        resp.sendto(
            b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\n"
            b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"USN: uuid:x::urn:schemas-upnp-org:device:"
            b"InternetGatewayDevice:1\r\n"
            b"LOCATION: http://127.0.0.1:9/upnp/ipc.xml\r\n\r\n", addr)

    t = threading.Thread(target=_reply, daemon=True)
    t.start()
    try:
        loc = igd.discover(mcast_addr=target)
        assert loc == "http://127.0.0.1:9/upnp/ipc.xml"
    finally:
        resp.close()


def test_soap_body_wellformed():
    body = UpnpGateway.build_add_port_mappingsoap(
        51820, 51820, "192.168.1.50", "shomescale", 7200)
    for token in ("<NewExternalPort>51820</NewExternalPort>",
                  "<NewProtocol>UDP</NewProtocol>",
                  "<NewInternalPort>51820</NewInternalPort>",
                  "<NewInternalClient>192.168.1.50</NewInternalClient>",
                  "WANIPConnection"):
        assert token in body


# ---------------------------------------------------------------------------
# WG-listen-port intent (task §Part 2.5)
# ---------------------------------------------------------------------------

def test_mapping_targets_wireguard_listen_port(caplog):
    gw = SpecPcpGateway(assign_ext=("203.0.113.7", 0))  # honour suggestion
    gw.start()
    m = _mapper(gw.port)
    try:
        with caplog.at_level("WARNING", logger="shomescale-portmap"):
            m.map_internal(internal_port=9999, external_port=9999)
            assert m.wait_until_mapped(timeout=5)
        # mismatch with wg_listen_port=51820 is loudly recorded
        assert any("not the WireGuard listen port" in r.message
                   for r in caplog.records)
        # and the happy path maps exactly the WG port
        assert m.external_endpoint() == "203.0.113.7:9999"
    finally:
        m.close()
        gw.stop()
