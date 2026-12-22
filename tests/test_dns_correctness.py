"""shomescale P1: DNS answer correctness and identity-stable records.

Mirrors the R3 §4.5 wire probe table (byte-level assertions) and covers the
P1 acceptance criteria: NOERROR/NODATA on unsupported qtypes, trailing-dot
and multi-label resolution, REFUSED out of zone, retention-bounded offline
records, configurable TTL / negative TTL, EDNS0 sizes, TC=1 + TCP fallback,
and the G4 bind/source allow-list. All servers bind loopback on an ephemeral
(port 0) socket — no privileged port is used.
"""

import socket
import struct
import threading
import time

import dns.flags
import dns.message
import dns.query
import dns.rdatatype

import pytest

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
from shomescale_dns import DNSServer
from shomescale_store import PeersStore

RECORDS = {
    "node-a": "100.64.0.1",
    "node-b": "100.64.0.2",
    "node-6": "fd7a:117c::6",  # dual-stack ready: v6 answers AAAA
}


class MockPeerStore:
    def __init__(self, records=None):
        self.records = records if records is not None else dict(RECORDS)

    def get_dns_records(self):
        return dict(self.records)


def raw_query(domain, qtype=1, txid=0x1234, udp_size=None):
    """Build a raw query; udp_size adds an EDNS0 OPT with that buffer size."""
    arcount = 1 if udp_size else 0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, arcount)
    question = b""
    for label in domain.split("."):
        if not label:  # trailing dot is inherent to absolute wire names
            continue
        question += struct.pack("!B", len(label)) + label.encode()
    question += b"\x00"
    question += struct.pack("!HH", qtype, 1)
    if udp_size:
        question += b"\x00" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return header + question


def raw_udp(port, packet, expect_response=True):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    sock.sendto(packet, ("127.0.0.1", port))
    if not expect_response:
        try:
            data, _ = sock.recvfrom(65535)
            return data
        except socket.timeout:
            return None
    data, _ = sock.recvfrom(65535)
    return data


def raw_tcp(port, packet):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    sock.connect(("127.0.0.1", port))
    sock.sendall(struct.pack("!H", len(packet)) + packet)
    length = sock.recv(2)
    (size,) = struct.unpack("!H", length)
    body = b""
    while len(body) < size:
        chunk = sock.recv(size - len(body))
        if not chunk:
            break
        body += chunk
    sock.close()
    return body


def wire_header(resp):
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[0:12])
    return {
        "txid": txid,
        "rcode": flags & 0x000F,
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0002),
        "ancount": an,
        "nscount": ns,
        "arcount": ar,
    }


def _parse_opt(resp):
    """Read a trailing 11-byte OPT RR off the wire, or None."""
    if len(resp) < 11:
        return None
    tail = resp[-11:]
    if tail[0] != 0 or struct.unpack("!H", tail[1:3])[0] != 41:
        return None
    payload, ttl, rdlen = struct.unpack("!HIH", tail[3:11])
    return {"payload": payload, "ttl": ttl, "rdlen": rdlen}


def start_server(store=None, **kwargs):
    server = DNSServer(store or MockPeerStore(), port=0, **kwargs)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 3
    while not server.udp_address and time.time() < deadline:
        time.sleep(0.01)
    assert server.udp_address, "DNS server did not bind in time"
    return server, thread


def stop_server(server, thread):
    server.stop()
    thread.join(timeout=3)


# ---------------------------------------------------------------------------
# R3 §4.5 probe table, byte-level: NOERROR/NODATA on an existing peer name
# ---------------------------------------------------------------------------

class TestProbeTableByteLevel:
    def setup_method(self):
        self.server, self.thread = start_server()
        self.port = self.server.udp_address[1]

    def teardown_method(self):
        stop_server(self.server, self.thread)

    def test_a_existing_peer_positive(self):
        resp = raw_udp(self.port, raw_query("node-a.shomescale", qtype=1))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 0 and hdr["aa"] and hdr["ancount"] == 1

    def test_aaaa_existing_peer_is_nodata(self):
        resp = raw_udp(self.port, raw_query("node-a.shomescale", qtype=28))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 0, "AAAA on existing name must not be NXDOMAIN"
        assert hdr["ancount"] == 0
        assert hdr["aa"] is True

    def test_mx_existing_peer_is_nodata(self):
        resp = raw_udp(self.port, raw_query("node-a.shomescale", qtype=15))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 0
        assert hdr["ancount"] == 0
        assert hdr["aa"] is True

    def test_txt_existing_peer_is_nodata(self):
        resp = raw_udp(self.port, raw_query("node-a.shomescale", qtype=16))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 0
        assert hdr["ancount"] == 0
        assert hdr["aa"] is True

    def test_unknown_in_zone_is_authoritative_nxdomain(self):
        resp = raw_udp(self.port, raw_query("nope.shomescale", qtype=1))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 3 and hdr["aa"] and hdr["ancount"] == 0


# ---------------------------------------------------------------------------
# Name matching: trailing dot, multi-label, apex SOA
# ---------------------------------------------------------------------------

class TestNameMatching:
    def setup_method(self):
        self.server, self.thread = start_server()
        self.port = self.server.udp_address[1]

    def teardown_method(self):
        stop_server(self.server, self.thread)

    def test_trailing_dot_resolves_identically(self):
        """Regression (per t_05e161ce F14): trailing dot is inherent to wire
        encoding and already resolved at de20b84. Guard it, no fix-work."""
        plain = raw_udp(self.port, raw_query("node-a.shomescale"))
        absolute = raw_udp(self.port, raw_query("node-a.shomescale."))
        assert wire_header(plain)["rcode"] == 0
        assert wire_header(absolute)["rcode"] == 0
        assert wire_header(absolute)["ancount"] == 1
        # identical answers (same txid used, so responses match byte-for-byte)
        assert plain == absolute

    def test_multilabel_name_resolves(self):
        msg = dns.message.make_query("node-a.tailnet.shomescale", "A")
        resp = dns.query.udp(msg, "127.0.0.1", port=self.port, timeout=3)
        assert resp.rcode() == 0
        assert len(resp.answer) == 1
        assert "100.64.0.1" in resp.answer[0].to_text()

    def test_apex_soa_query(self):
        msg = dns.message.make_query("shomescale", "SOA")
        resp = dns.query.udp(msg, "127.0.0.1", port=self.port, timeout=3)
        assert resp.rcode() == 0
        assert resp.answer[0].rdtype == dns.rdatatype.SOA
        assert resp.flags & dns.flags.AA


# ---------------------------------------------------------------------------
# REFUSED out of zone; aa never set outside the zone
# ---------------------------------------------------------------------------

class TestOutOfZone:
    def setup_method(self):
        self.server, self.thread = start_server()
        self.port = self.server.udp_address[1]

    def teardown_method(self):
        stop_server(self.server, self.thread)

    def test_example_com_is_refused(self):
        resp = raw_udp(self.port, raw_query("example.com"))
        hdr = wire_header(resp)
        assert hdr["rcode"] == 5
        assert hdr["ancount"] == 0
        assert hdr["aa"] is False

    @pytest.mark.parametrize("qtype", [1, 28, 16, 15])
    def test_aa_never_set_outside_zone(self, qtype):
        for name in ("example.com", "www.example.com", "_dmarc.example.org"):
            resp = raw_udp(self.port, raw_query(name, qtype=qtype))
            hdr = wire_header(resp)
            assert hdr["rcode"] == 5, (name, qtype)
            assert hdr["aa"] is False, (name, qtype)


# ---------------------------------------------------------------------------
# Identity-stable records (real PeersStore, tmp file)
# ---------------------------------------------------------------------------

class TestIdentityStableRecords:
    def _store(self, tmp_path):
        return PeersStore(str(tmp_path / "peers.json"))

    def test_last_seen_stamped_on_register_and_hello(self, tmp_path):
        store = self._store(tmp_path)
        ok, res = store.register("laptop", "pub", "1.2.3.4:51820")
        assert ok
        info = store.peers[res["uuid"]]
        assert info["last_seen"] > 0
        stamped = info["last_seen"]
        time.sleep(0.01)
        store.hello("laptop", "1.2.3.4:51820")
        assert store.peers[res["uuid"]]["last_seen"] > stamped

    def test_offline_peer_resolves_within_retention(self, tmp_path):
        store = self._store(tmp_path)
        store.register("sleeper", "pub", "1.2.3.4:51820")
        store.register("awake", "pub", "1.2.3.5:51820")
        # Force 'sleeper' offline via the normal timeout path.
        for _uid, info in store.peers.items():
            if info["name"] == "sleeper":
                info["last_hello"] = time.time() - shared.HEARTBEAT_TIMEOUT - 1
        store.timeout_check()
        status = store.get_status()
        sleeper = [p for p in status["peers"] if p["name"] == "sleeper"][0]
        assert sleeper["online"] is False, "precondition: peer must be offline"

        # DNS must still serve it (identity-stable inside retention).
        server, thread = start_server(store=store)
        try:
            msg = dns.message.make_query("sleeper.shomescale", "A")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 0
            assert len(resp.answer) == 1
            assert sleeper["internal_ip"] in resp.answer[0].to_text()
        finally:
            stop_server(server, thread)

    def test_record_dropped_after_retention(self, tmp_path):
        store = self._store(tmp_path)
        ok, res = store.register("ghost", "pub", "1.2.3.4:51820")
        uid = res["uuid"]
        store.peers[uid]["last_seen"] = time.time() - shared.DNS_RECORD_RETENTION - 60
        assert "ghost" not in store.get_dns_records()

        server, thread = start_server(store=store)
        try:
            msg = dns.message.make_query("ghost.shomescale", "A")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 3  # truly gone -> authoritative NXDOMAIN
        finally:
            stop_server(server, thread)


# ---------------------------------------------------------------------------
# TTL, EDNS0, truncation, TCP fallback
# ---------------------------------------------------------------------------

class TestTtlAndSizing:
    def test_positive_ttl_honoured_over_two_queries(self):
        server, thread = start_server(ttl=111)
        try:
            port = server.udp_address[1]
            msg = dns.message.make_query("node-a.shomescale", "A")
            for _ in range(2):  # query twice through the stub resolver
                resp = dns.query.udp(msg, "127.0.0.1", port=port, timeout=3)
                assert resp.rcode() == 0
                assert resp.answer[0].ttl == 111
        finally:
            stop_server(server, thread)

    def test_negative_ttl_on_soa(self):
        server, thread = start_server(negative_ttl=17)
        try:
            msg = dns.message.make_query("missing.shomescale", "A")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 3
            soa = resp.authority[0]
            assert soa.rdtype == dns.rdatatype.SOA
            assert soa[0].minimum == 17
            assert soa.ttl <= 17
        finally:
            stop_server(server, thread)

    def test_nodata_carries_soa_authority(self):
        server, thread = start_server(negative_ttl=17)
        try:
            msg = dns.message.make_query("node-a.shomescale", "AAAA")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 0
            assert len(resp.answer) == 0
            assert resp.authority[0].rdtype == dns.rdatatype.SOA
        finally:
            stop_server(server, thread)

    def test_plain_a_response_fits_512(self):
        server, thread = start_server()
        try:
            resp = raw_udp(server.udp_address[1], raw_query("node-a.shomescale"))
            assert len(resp) <= 512
        finally:
            stop_server(server, thread)

    def test_big_answer_512_client_gets_tc_and_tcp_fallback(self):
        big_txt = "contact: hostmaster@example -- " + ("x" * 900)
        server, thread = start_server(apex_txt=big_txt)
        try:
            port = server.udp_address[1]
            q = raw_query("shomescale", qtype=16, udp_size=512)

            # 512-byte-limited UDP client receives TC=1, no answer.
            resp = raw_udp(port, q)
            hdr = wire_header(resp)
            assert hdr["tc"] is True
            assert hdr["ancount"] == 0
            assert hdr["arcount"] == 1  # OPT echoed on the truncated response

            # ... and succeeds over TCP: full answer, TC clear.
            resp_tcp = raw_tcp(port, q)
            hdr_tcp = wire_header(resp_tcp)
            assert hdr_tcp["tc"] is False
            assert hdr_tcp["ancount"] == 1
            msg = dns.message.from_wire(resp_tcp)
            assert "contact: hostmaster@example" in msg.answer[0].to_text()
        finally:
            stop_server(server, thread)

    def test_large_edns_client_no_tc_within_advertised_size(self):
        big_txt = "y" * 900
        server, thread = start_server(apex_txt=big_txt)
        try:
            port = server.udp_address[1]
            resp = raw_udp(port, raw_query("shomescale", qtype=16, udp_size=1232))
            hdr = wire_header(resp)
            assert hdr["tc"] is False
            assert hdr["ancount"] == 1
            assert len(resp) <= 1232
        finally:
            stop_server(server, thread)

    def test_opt_echo_advertises_capped_buffer(self):
        server, thread = start_server()
        try:
            # Client advertises 4096, but the server must not promise above
            # its own 1232-byte advertisement.
            resp = raw_udp(
                server.udp_address[1],
                raw_query("node-a.shomescale", udp_size=4096),
            )
            dns.message.from_wire(resp)  # must at least parse
            # OPT records are lifted into msg.options by dnspython; read the
            # additional RRs from the wire instead.
            opt = _parse_opt(resp)
            assert opt is not None
            assert opt["payload"] <= shared.DNS_MAX_UDP_SIZE
        finally:
            stop_server(server, thread)


# ---------------------------------------------------------------------------
# Dual-stack-correct behaviour (R4 comment: AAAA answers v6 when present)
# ---------------------------------------------------------------------------

class TestDualStack:
    def test_v6_record_answers_aaaa(self):
        server, thread = start_server()
        try:
            msg = dns.message.make_query("node-6.shomescale", "AAAA")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 0
            assert len(resp.answer) == 1
            assert "fd7a:117c::6" in resp.answer[0].to_text()
        finally:
            stop_server(server, thread)

    def test_v6_only_name_is_nodata_for_a(self):
        server, thread = start_server()
        try:
            msg = dns.message.make_query("node-6.shomescale", "A")
            resp = dns.query.udp(msg, "127.0.0.1", port=server.udp_address[1], timeout=3)
            assert resp.rcode() == 0
            assert len(resp.answer) == 0
            assert resp.flags & dns.flags.AA
        finally:
            stop_server(server, thread)


# ---------------------------------------------------------------------------
# G4: bind address and client source allow-list
# ---------------------------------------------------------------------------

class TestBindAndAllowList:
    def test_default_bind_is_loopback(self):
        # L0 assertion on the bind address
        store = MockPeerStore()
        assert DNSServer(store).bind == "127.0.0.1"

    @pytest.mark.parametrize("bad", ["0.0.0.0", "", None])
    def test_wildcard_bind_rejected(self, bad):
        with pytest.raises(ValueError):
            DNSServer(MockPeerStore(), bind=bad)

    def test_unconfigured_source_is_dropped(self):
        server = DNSServer(MockPeerStore())  # no allow-list
        query = raw_query("node-a.shomescale")
        assert server.handle_message(query, ("203.0.113.7", 5353)) is None
        # loopback still answers
        assert server.handle_message(query, ("127.0.0.1", 5353)) is not None

    def test_configured_source_is_allowed(self):
        server = DNSServer(MockPeerStore(), allow_clients="192.168.50.0/24,10.99.0.7")
        query = raw_query("node-a.shomescale")
        assert server.handle_message(query, ("192.168.50.42", 53)) is not None
        assert server.handle_message(query, ("10.99.0.7", 53)) is not None
        assert server.handle_message(query, ("10.99.0.8", 53)) is None

    def test_live_server_answers_loopback_only_by_default(self):
        server, thread = start_server()
        try:
            assert server.tcp_address[0] == "127.0.0.1"
            resp = raw_udp(server.udp_address[1], raw_query("node-a.shomescale"))
            assert wire_header(resp)["rcode"] == 0
        finally:
            stop_server(server, thread)
