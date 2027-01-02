"""shomescale S4 tests: RFC 5389 STUN codec + NAT classifier + beacon constants.

Fake responders are real UDP servers on loopback returning a *configured*
XOR-MAPPED-ADDRESS, so the classifier is exercised over real sockets and
real message bytes (server.build_stun_response shares the production
encoding used by --stun-port).
"""

import base64
import importlib
import os
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_nat
import server


# ---------------------------------------------------------------------------
# Message codec
# ---------------------------------------------------------------------------

class TestBindingRequest:
    def test_layout(self):
        packet, tid = client_nat.build_binding_request(b"012345678901")
        assert len(packet) == 20
        msg_type, length, cookie = struct.unpack("!HHI", packet[:8])
        assert msg_type == 0x0001
        assert length == 0
        assert cookie == 0x2112A442
        assert packet[8:] == b"012345678901"
        assert tid == b"012345678901"

    def test_random_tid_when_unspecified(self):
        a, _ = client_nat.build_binding_request()
        b, _ = client_nat.build_binding_request()
        assert a[8:20] != b[8:20]
        assert len(a[8:20]) == 12


class TestParseMappedAddress:
    def test_xor_mapped_v4_roundtrip(self):
        resp = server.build_stun_response(
            client_nat.build_binding_request(b"T" * 12)[0],
            ("198.51.100.9", 51234))
        assert client_nat.parse_mapped_address(resp) == "198.51.100.9:51234"

    def test_manual_v6_xor_attr(self):
        tid = b"A" * 12
        raw6 = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        key = struct.pack("!I", 0x2112A442) + tid
        xored = bytes(b ^ key[i] for i, b in enumerate(raw6))
        value = struct.pack("!BBH", 0, 0x02, 3479 ^ (0x2112A442 >> 16)) + xored
        attr = struct.pack("!HH", 0x0020, len(value)) + value
        msg = struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr
        assert client_nat.parse_mapped_address(msg) == "[2001:db8::1]:3479"

    def test_legacy_mapped_address(self):
        tid = b"B" * 12
        value = struct.pack("!BBH4s", 0, 0x01, 4321, socket.inet_aton("192.0.2.5"))
        attr = struct.pack("!HH", 0x0001, len(value)) + value
        msg = struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr
        assert client_nat.parse_mapped_address(msg) == "192.0.2.5:4321"

    def test_rejects_garbage(self):
        assert client_nat.parse_mapped_address(b"") is None
        assert client_nat.parse_mapped_address(b"\x01\x01" + b"\x00" * 30) is None
        wrong_cookie = struct.pack("!HHI", 0x0101, 0, 0xdeadbeef) + b"\x00" * 12
        assert client_nat.parse_mapped_address(wrong_cookie) is None
        header = struct.pack("!HHI", 0x0101, 12, 0x2112A442) + b"T" * 12
        assert client_nat.parse_mapped_address(header + b"\x00\x20\x00\x08\x00") is None


# ---------------------------------------------------------------------------
# Classifier over real loopback UDP
# ---------------------------------------------------------------------------

class FakeResponder(threading.Thread):
    """UDP server answering every binding request with a fixed mapping."""

    def __init__(self, mapped_ip, mapped_port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.mapped_ip = mapped_ip
        self.mapped_port = mapped_port
        self.port = self.sock.getsockname()[1]
        self._stop = False

    def run(self):
        self.sock.settimeout(0.5)
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            if len(data) < 20 or data[1] != 0x01:
                continue
            tid = data[8:20]
            xor_port = self.mapped_port ^ (0x2112A442 >> 16)
            value = struct.pack("!BBHI", 0, 0x01, xor_port,
                                int.from_bytes(socket.inet_aton(self.mapped_ip),
                                               "big") ^ 0x2112A442)
            attr = struct.pack("!HH", 0x0020, len(value)) + value
            resp = struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr
            try:
                self.sock.sendto(resp, addr)
            except OSError:
                pass

    def shutdown(self):
        self._stop = True
        self.sock.close()


def _target(r):
    return "127.0.0.1:%d" % r.port


def test_classify_eim_same_mapping_two_responders():
    r1 = FakeResponder("203.0.113.55", 40000)
    r2 = FakeResponder("203.0.113.55", 40000)
    r1.start()
    r2.start()
    try:
        nat, ev = client_nat.classify_nat([_target(r1), _target(r2)],
                                          timeout=1.5, local_ip="192.168.1.10")
        assert nat == "eim", ev
        assert "same mapped address" in ev["reason"]
    finally:
        r1.shutdown()
        r2.shutdown()


def test_classify_edm_different_mappings():
    r1 = FakeResponder("203.0.113.55", 40000)
    r2 = FakeResponder("203.0.113.55", 41111)
    r1.start()
    r2.start()
    try:
        nat, ev = client_nat.classify_nat([_target(r1), _target(r2)],
                                          timeout=1.5, local_ip="192.168.1.10")
        assert nat == "edm", ev
        assert "different mapped addresses" in ev["reason"]
    finally:
        r1.shutdown()
        r2.shutdown()


def test_classify_edm_different_mapped_ip():
    r1 = FakeResponder("203.0.113.55", 40000)
    r2 = FakeResponder("203.0.113.99", 40000)  # multi-pool NAT: same port, new ip
    r1.start()
    r2.start()
    try:
        nat, ev = client_nat.classify_nat([_target(r1), _target(r2)],
                                          timeout=1.5, local_ip="192.168.1.10")
        assert nat == "edm", ev
    finally:
        r1.shutdown()
        r2.shutdown()


def test_classify_no_nat_mapped_equals_source():
    # A socket bound to 127.0.0.1; responders report that very address back.
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    fixed = probe.getsockname()
    probe.close()
    r1 = FakeResponder("127.0.0.1", fixed[1])
    r2 = FakeResponder("127.0.0.1", fixed[1])
    r1.start()
    r2.start()
    try:
        nat, ev = client_nat.classify_nat([_target(r1), _target(r2)],
                                          timeout=1.5, local_ip="127.0.0.1")
        assert nat == "no_nat", ev
    finally:
        r1.shutdown()
        r2.shutdown()


def test_classify_single_responder_is_unknown_not_eim():
    r1 = FakeResponder("203.0.113.55", 40000)
    r1.start()
    try:
        nat, ev = client_nat.classify_nat([_target(r1)], timeout=1.5,
                                          local_ip="192.168.1.10")
        assert nat == "unknown", ev
        assert "cannot distinguish" in ev["reason"]
    finally:
        r1.shutdown()


def test_classify_unreachable_is_unknown():
    nat, ev = client_nat.classify_nat(["127.0.0.1:1"], timeout=0.3,
                                      local_ip="192.168.1.10")
    assert nat == "unknown"
    assert "no responder" in ev["reason"]


def test_stun_query_ignores_cruft_and_finds_response():
    r1 = FakeResponder("203.0.113.77", 42000)
    r1.start()
    try:
        # Pre-poison a shared socket with a non-STUN datagram, then query:
        # the classifier must drain junk and still parse the real response.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        junk_src = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        junk_src.sendto(b"not-stun-at-all", s.getsockname())
        import time
        time.sleep(0.05)
        mapped = client_nat.stun_query("127.0.0.1", r1.port, 2.0, sock=s)
        s.close()
        junk_src.close()
        assert mapped == "203.0.113.77:42000"
    finally:
        r1.shutdown()


# ---------------------------------------------------------------------------
# Beacon constants (inherited decision — locked by test)
# ---------------------------------------------------------------------------

def test_beacon_constants_locked():
    assert client_nat.BEACON_MESH_IP == "100.64.0.254"
    assert client_nat.BEACON_ALLOWED_IPS == "100.64.0.254/32"
    assert client_nat.BEACON_KEEPALIVE == 25
    assert client_nat.BEACON_PORT == 3478
    assert len(base64.b64decode(client_nat.BEACON_PUBKEY)) == 32
    reloaded = importlib.reload(client_nat)
    assert reloaded.BEACON_PUBKEY == client_nat.BEACON_PUBKEY


def test_start_server_rejects_same_stun_and_observe_port():
    """D2: following the old '--observe-port ... use 3478' help used to bind
    two UDP sockets on 3478 and fail late with EADDRINUSE. Validation now
    refuses the collision up front with exit code 2."""
    try:
        server.start_server("127.0.0.1", 1, False, "", "", "", 0, 0, None,
                            observe_port=3478, stun_port=3478)
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("expected start_server to reject equal ports")
