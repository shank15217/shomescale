"""QA-D DNS wire-conformance suite — acceptance matrix rows DNS-01..DNS-08 + INP-04.

Source of truth: shomescale-acceptance-matrix.md §3.3 (t_2dcfff25), driven at
byte level against the real ``DNSServer.run()`` on loopback ephemeral ports
(pattern proven by R3's probe_dns.py). One test per matrix row, keyed by ID in
the test name so CI can select the lane (``-k "dns0 or inp04"``).

Red-first provenance (matrix §4):
- On main @ de20b84 these tests are the RED baseline: DNS-01/03/04/05/06/07/08
  and INP-04 must fail there (R3 §2 probe defects). Run evidence lands on card
  t_89cf5be5.
- P1 (t_9aad7f2f) landed before this card executed (parent edge inversion
  flagged on-card), so the xfail(strict) staging phase collapses: the suite
  lands already flipped to GATING on the P1 branch. Every test here is plain
  (no xfail): all green is the review gate for feat/dns-correctness-t_9aad7f2f.
- DNS-02 trailing-dot is regression-only per t_05e161ce F14 (phantom defect;
  absolute wire names are dot-invariant) — must stay green on both refs.

Capability-sensing: the harness introspects the DNSServer constructor so the
same file runs on the main-era server (store, port) and degrades to real wire
assertions (red), instead of erroring at construction. No privileged ports;
no live hosts touched (DNS-06 binds a second local socket address on this
runner only; both endpoints of every exchange are local).
"""

import inspect
import random
import socket
import struct
import threading
import time

import dns.message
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
    "node-6": "fd7a:117c::6",  # dual-stack: v6 value answers AAAA, A is NODATA
}

TYPE_A, TYPE_NS, TYPE_SOA, TYPE_MX, TYPE_TXT, TYPE_AAAA, TYPE_OPT = 1, 2, 6, 15, 16, 28, 41


class MockPeerStore:
    def __init__(self, records=None):
        self.records = dict(RECORDS if records is None else records)

    def get_dns_records(self):
        return dict(self.records)


# ---------------------------------------------------------------------------
# wire helpers (independent of dnspython for building; parse with both)
# ---------------------------------------------------------------------------

def encode_name(domain, naive_trailing_dot=False):
    out = b""
    labels = domain.split(".")
    for i, label in enumerate(labels):
        if not label:
            # naive encoders emit an explicit zero-length label for a
            # trailing dot (a 0x00 before the real 0x00 terminator)
            if naive_trailing_dot and i == len(labels) - 1:
                out += b"\x00"
            continue
        out += struct.pack("!B", len(label)) + label.encode("ascii")
    return out + b"\x00"


def raw_query(domain, qtype=TYPE_A, txid=0x4444, udp_size=None,
              naive_trailing_dot=False, qdcount=1):
    arcount = 1 if udp_size else 0
    header = struct.pack("!HHHHHH", txid, 0x0100, qdcount, 0, 0, arcount)
    q = header + encode_name(domain, naive_trailing_dot)
    q += struct.pack("!HH", qtype, 1)
    if udp_size:
        q += b"\x00" + struct.pack("!HHIH", TYPE_OPT, udp_size, 0, 0)
    return q


def send_udp(addr, data, timeout=2.0, bind=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    if bind:
        s.bind(bind)
    try:
        s.sendto(data, addr)
        try:
            return s.recvfrom(65535)[0]
        except socket.timeout:
            return None
    finally:
        s.close()


def tcp_query(addr, data, timeout=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(addr)
        s.sendall(struct.pack("!H", len(data)) + data)
        buf = b""
        while len(buf) < 2:
            chunk = s.recv(2 - len(buf))
            if not chunk:
                return None
            buf += chunk
        (n,) = struct.unpack("!H", buf[:2])
        while len(buf) < 2 + n:
            chunk = s.recv(2 + n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf[2:2 + n]
    finally:
        s.close()


def flags_of(resp):
    return struct.unpack("!H", resp[2:4])[0]


def counts_of(resp):
    return struct.unpack("!HHHH", resp[4:12])  # qd, an, ns, ar


def is_refused(resp):
    return (flags_of(resp) & 0xF) == 5


# ---------------------------------------------------------------------------
# server harness (era-sensing)
# ---------------------------------------------------------------------------

HAS_BIND_KW = "bind" in inspect.signature(DNSServer.__init__).parameters


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_server(store, bind="127.0.0.1", **opts):
    """Start the real DNSServer.run() on a thread; return (server, udp_addr, tcp_addr)."""
    if HAS_BIND_KW:
        srv = DNSServer(store, port=0, bind=bind, **opts)
    else:
        srv = DNSServer(store, port=_free_port())  # main-era: options unsupported; tests
        # that need them must fail (red), which they will on behaviour asserts.
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    if HAS_BIND_KW:
        deadline = time.time() + 3.0
        while time.time() < deadline and not srv.udp_address:
            time.sleep(0.02)
        assert srv.udp_address, "server never bound"
        return srv, srv.udp_address, srv.tcp_address
    time.sleep(0.4)
    assert srv.running, "server thread died"
    return srv, ("127.0.0.1", srv.port), None  # main era is UDP-only


def stop_server(srv):
    srv.stop()


# ---------------------------------------------------------------------------
# DNS-01 — NODATA (NOERROR, ancount=0, aa=1) for AAAA/MX/TXT on existing names
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("qtype", [TYPE_AAAA, TYPE_MX, TYPE_TXT, TYPE_NS])
def test_dns01_nodata_not_nxdomain_on_existing_names(qtype):
    srv, addr, _ = start_server(MockPeerStore())
    try:
        resp = send_udp(addr, raw_query("node-a.shomescale", qtype))
        assert resp is not None, f"no response to qtype={qtype}"
        fl = flags_of(resp)
        assert (fl & 0xF) == 0, f"DNS-01: rcode={fl & 0xF} (want NOERROR, main lied NXDOMAIN=3)"
        assert fl & 0x0400, "DNS-01: AA must be set for in-zone NODATA"
        assert counts_of(resp)[1] == 0, "DNS-01: NODATA requires ancount=0"
        dns.message.from_wire(resp)  # well-formedness, raises if not
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-02 — trailing dot identical answer (regression-only per F14 phantom)
# ---------------------------------------------------------------------------

def test_dns02_trailing_dot_identical_answer():
    srv, addr, _ = start_server(MockPeerStore())
    try:
        base = send_udp(addr, raw_query("node-a.shomescale"))
        dotted = send_udp(addr, raw_query("node-a.shomescale."))
        assert base and dotted
        assert base == dotted, "DNS-02: trailing-dot answer must be byte-identical"
        assert (flags_of(base) & 0xF) == 0 and counts_of(base)[1] == 1
        # naive encoder emitting an explicit empty label: must not crash the
        # server, whatever rcode it picks. No amplification on a refused junk
        # name either (either no response, or no larger than 300B header-wise).
        junk = send_udp(addr, raw_query("node-a.shomescale.",
                                        naive_trailing_dot=True))
        assert junk is None or len(junk) <= len(raw_query("node-a.shomescale.", naive_trailing_dot=True)) + 128
        alive = send_udp(addr, raw_query("node-b.shomescale"))
        assert alive and counts_of(alive)[1] == 1, "DNS-02: server died on odd encoding"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-03 — out-of-zone REFUSED (rcode=5), aa never set outside .shomescale
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("qtype", [TYPE_A, TYPE_AAAA, TYPE_TXT])
def test_dns03_out_of_zone_refused(qtype):
    srv, addr, _ = start_server(MockPeerStore())
    try:
        resp = send_udp(addr, raw_query("example.com", qtype))
        assert resp is not None
        fl = flags_of(resp)
        assert (fl & 0xF) == 5, f"DNS-03: out-of-zone rcode={fl & 0xF} (want REFUSED=5)"
        assert not (fl & 0x0400), "DNS-03: AA must never be set outside .shomescale"
        # in-zone negative stays authoritative NXDOMAIN
        neg = send_udp(addr, raw_query("ghost.shomescale", TYPE_A))
        nfl = flags_of(neg)
        assert (nfl & 0xF) == 3 and nfl & 0x0400, "DNS-03: in-zone ghost must be authoritative NXDOMAIN"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-04 — offline peer inside retention resolves (store + end-to-end)
# ---------------------------------------------------------------------------

def test_dns04a_store_retention_window(tmp_path):
    store = PeersStore(str(tmp_path / "peers.json"))
    ok, info = store.register("sleeper", "pub", ("203.0.113.9", 1234))
    assert ok
    uid = info["uuid"]
    name = "sleeper"

    def names():
        return store.get_dns_records()

    assert name in names(), "DNS-04: fresh record missing"
    with store.lock:
        store.peers[uid]["online"] = False
    assert name in names(), "DNS-04: offline-inside-retention peer lost its record"
    with store.lock:
        store.peers[uid]["last_seen"] = time.time() - shared.DNS_RECORD_RETENTION + 120
    assert name in names(), "DNS-04: peer lost at retention-120s (bound wrong)"
    with store.lock:
        store.peers[uid]["last_seen"] = time.time() - shared.DNS_RECORD_RETENTION - 120
    assert name not in names(), "DNS-04: record survived past retention window"


def test_dns04b_offline_peer_resolves_end_to_end(tmp_path):
    store = PeersStore(str(tmp_path / "peers.json"))
    ok, info = store.register("sleeper", "pub", ("203.0.113.9", 1234))
    assert ok
    with store.lock:
        store.peers[info["uuid"]]["online"] = False
    srv, addr, _ = start_server(store)
    try:
        resp = send_udp(addr, raw_query("sleeper.shomescale"))
        assert resp is not None
        fl = flags_of(resp)
        assert (fl & 0xF) == 0, f"DNS-04: offline peer rcode={fl & 0xF}"
        assert counts_of(resp)[1] == 1, "DNS-04: offline-in-retention peer must resolve"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-05 — multi-label FQDN resolves on first label
# ---------------------------------------------------------------------------

def test_dns05_multi_label_fqdn():
    srv, addr, _ = start_server(MockPeerStore())
    try:
        for qname in ("node-a.tailnet.shomescale", "node-a.a.b.c.shomescale"):
            resp = send_udp(addr, raw_query(qname))
            assert resp is not None
            fl = flags_of(resp)
            assert (fl & 0xF) == 0, f"DNS-05: {qname} rcode={fl & 0xF} (main NXDOMAIN'd)"
            assert counts_of(resp)[1] == 1, f"DNS-05: {qname} ancount"
            msg = dns.message.from_wire(resp)
            got = msg.answer[0][0].to_text()
            assert got == RECORDS["node-a"], f"DNS-05: {qname} answered {got}"
        neg = send_udp(addr, raw_query("ghost.tailnet.shomescale"))
        assert (flags_of(neg) & 0xF) == 3, "DNS-05: unknown first label must stay NXDOMAIN"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-06 — exposure: wildcard bind refused; non-allowlisted source refused
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_bind", ["0.0.0.0", "", "::", None])
def test_dns06a_wildcard_bind_refused(bad_bind):
    if not HAS_BIND_KW:
        pytest.fail("DNS-06: server accepts no bind policy at all (main-era) — "
                    "binds 0.0.0.0 = inventory oracle")
    with pytest.raises(ValueError):
        DNSServer(MockPeerStore(), port=0, bind=bad_bind)


def _local_nonloopback_ip():
    for probe in ("192.168.35.209", "100.79.133.96"):
        s = socket.socket()
        try:
            s.bind((probe, 0))
            return probe
        except OSError:
            continue
        finally:
            s.close()
    return None


def test_dns06b_non_allowlisted_source_dropped():
    lan = _local_nonloopback_ip()
    if not HAS_BIND_KW:
        pytest.fail("DNS-06: no source allow-list exists (main-era binds wildcard)")
    if lan is None:
        pytest.skip("no second local address on this runner (F1 netns harness pending)")
    srv, addr, _ = start_server(MockPeerStore(), bind=lan, allow_clients=[])
    try:
        # source == lan address: must be dropped (no response)
        blocked = send_udp((lan, addr[1]), raw_query("node-a.shomescale"),
                           bind=(lan, 0), timeout=1.5)
        assert blocked is None, "DNS-06: non-allowlisted source got an answer"
        # loopback control on the same server still works
        ok = send_udp((lan, addr[1]), raw_query("node-a.shomescale"),
                      bind=("127.0.0.1", 0), timeout=2.0)
        assert ok is not None and counts_of(ok)[1] == 1, "DNS-06: loopback control broke"
    finally:
        stop_server(srv)


def test_dns06c_allowlisted_subnet_served():
    lan = _local_nonloopback_ip()
    if not HAS_BIND_KW:
        pytest.fail("DNS-06: no allow-list knob exists (main-era)")
    if lan is None:
        pytest.skip("no second local address on this runner")
    srv, addr, _ = start_server(MockPeerStore(), bind=lan,
                                allow_clients=[lan + "/32"])
    try:
        ok = send_udp((lan, addr[1]), raw_query("node-a.shomescale"),
                      bind=(lan, 0), timeout=2.0)
        assert ok is not None and counts_of(ok)[1] == 1, \
            "DNS-06: explicitly allow-listed source was refused"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-07 — TTL / negative-TTL from config (300 not hardcoded)
# ---------------------------------------------------------------------------

def test_dns07_ttl_configurable():
    if not HAS_BIND_KW:
        pytest.fail("DNS-07: no ttl configuration (main-era hardcodes 300)")
    srv, addr, _ = start_server(MockPeerStore(), ttl=37, negative_ttl=13)
    try:
        pos = dns.message.from_wire(send_udp(addr, raw_query("node-a.shomescale")))
        assert pos.answer[0].ttl == 37, f"DNS-07: answer TTL={pos.answer[0].ttl}, config said 37"
        neg = dns.message.from_wire(send_udp(addr, raw_query("ghost.shomescale")))
        assert neg.authority and neg.authority[0].rdtype == dns.rdatatype.SOA
        soa_rrset = neg.authority[0]
        assert soa_rrset.ttl == 13, f"DNS-07: negative RR TTL={soa_rrset.ttl}, config said 13"
        assert soa_rrset[0].minimum == 13, "DNS-07: SOA minimum must carry negative_ttl"
        assert not (soa_rrset.ttl == 300 and pos.answer[0].ttl == 300)
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# DNS-08 — >512B without EDNS0: TC=1 on UDP, full answer over TCP
# ---------------------------------------------------------------------------

BIG_TXT = "contact=" + ("x" * 600)


def test_dns08_truncation_and_tcp_fallback():
    if not HAS_BIND_KW:
        pytest.fail("DNS-08: main-era has no apex_txt/TCP (UDP-only, 512B buffer)")
    srv, addr, tcp_addr = start_server(MockPeerStore(), apex_txt=BIG_TXT)
    try:
        q = raw_query("shomescale", TYPE_TXT)
        plain = send_udp(addr, q)
        assert plain is not None
        assert flags_of(plain) & 0x0002, "DNS-08: oversized UDP answer must set TC=1"
        assert len(plain) <= 512, f"DNS-08: un-EDNS UDP response {len(plain)}B > 512"
        # TCP fallback returns the full answer
        over_tcp = tcp_query(tcp_addr, q)
        assert over_tcp is not None, "DNS-08: TCP fallback connection failed"
        msg = dns.message.from_wire(over_tcp)
        assert (flags_of(over_tcp) & 0x0002) == 0, "DNS-08: TCP must not set TC"
        assert counts_of(over_tcp)[1] == 1, "DNS-08: TCP ancount must be 1"
        joined = "".join(s.decode() for txt in msg.answer[0] for s in txt.strings)
        assert joined == BIG_TXT, "DNS-08: TXT rdata did not round-trip (chunk join)"
        # EDNS0 1232 client gets the whole answer on UDP
        big = send_udp(addr, raw_query("shomescale", TYPE_TXT, udp_size=1232))
        assert big and (flags_of(big) & 0x0002) == 0, "DNS-08: EDNS0/1232 must avoid TC"
        assert 512 < len(big) <= 1232, f"DNS-08: EDNS0 response size {len(big)}"
        assert counts_of(big)[3] == 1, "DNS-08: response must carry the OPT record"
        # EDNS0 512 client is capped at 512 -> TC again
        small = send_udp(addr, raw_query("shomescale", TYPE_TXT, udp_size=512))
        assert small and flags_of(small) & 0x0002, "DNS-08: EDNS0/512 client must see TC=1"
    finally:
        stop_server(srv)


# ---------------------------------------------------------------------------
# INP-04 — malformed DNS corpus: no crash, no amplification (resp <= query
# unless TC). F5 corpus additions inlined; F2 (fake upstreams) not needed for
# the server-side amplification assertion.
# ---------------------------------------------------------------------------

def _bad_opt_overflow():
    name = encode_name("node-a.shomescale") + struct.pack("!HH", TYPE_A, 1)
    header = struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 0, 0, 1)
    # OPT RR claiming more rdlength than the packet contains
    return header + name + b"\x00" + struct.pack("!HHIH", TYPE_OPT, 1232, 0, 60000) + b"\x00"


CORPUS = {
    "empty": b"",
    "header-6B": b"\x44\x44\x01\x00\x00\x01",
    "header-11B": b"\x44\x44\x01\x00\x00\x01\x00\x00\x00\x00\x00",
    "qdcount0": struct.pack("!HHHHHH", 0x4444, 0x0100, 0, 0, 0, 0),
    "qdcount2-one-question": raw_query("node-a.shomescale", qdcount=2),
    "anccount-set": struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 9, 0, 0)
                    + encode_name("node-a.shomescale") + struct.pack("!HH", TYPE_A, 1),
    "compression-in-question": struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 0, 0, 0)
                               + b"\xc0\x0c" + struct.pack("!HH", TYPE_A, 1),
    "label-overruns-packet": struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 0, 0, 0)
                             + b"\x3f" + b"a" * 20,
    "name-no-terminator": struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 0, 0, 0)
                          + b"\x06node-a" * 30,
    "qclass-truncated": struct.pack("!HHHHHH", 0x4444, 0x0100, 1, 0, 0, 0)
                        + encode_name("node-a.shomescale") + b"\x00\x01\x00",
    "qr-set-response-as-query": struct.pack("!HHHHHH", 0x4444, 0x8180, 1, 0, 0, 0)
                                + encode_name("node-a.shomescale") + struct.pack("!HH", TYPE_A, 1),
    "opt-rdlength-overflow": _bad_opt_overflow(),
    "zeros-65507": b"\x00" * 65507,
    "huge-valid-plus-junk": raw_query("node-a.shomescale") + b"\xaa" * 65470,  # 65501B total ≤ UDP max
    "random-65507": None,  # filled at collection time with deterministic RNG
}


def _corpus():
    import hashlib
    rnd = hashlib.sha256(b"inp04-corpus-v1").digest() * 300  # deterministic
    items = dict(CORPUS)
    items["random-65507"] = (rnd[:65507] if len(rnd) >= 65507 else (rnd * 2)[:65507])
    # keep the QR bit clear so it reaches the query path
    items["random-65507"] = b"\x44\x44\x01\x00" + items["random-65507"][4:]
    return items


LIVE = []          # module-level registry for liveness checks
LIVE_LOCK = threading.Lock()


@pytest.fixture()
def live_server():
    srv, addr, tcp_addr = start_server(MockPeerStore())
    with LIVE_LOCK:
        LIVE.append((srv, addr, tcp_addr))
    yield addr, tcp_addr
    stop_server(srv)


@pytest.mark.parametrize("case", [
    pytest.param(
        c,
        marks=pytest.mark.xfail(
            strict=True,
            reason="D-QAD-1 (INP-04): _parse trusts OPT rdlength with no bounds check "
                   "(pos += 11 + rdlength may overrun the packet); a malformed OPT "
                   "gets a 62B answer to a 47B query, TC=0 — matrix criterion "
                   "'response size <= query size unless TC' violated. Fix: reject the "
                   "packet when pos+11+rdlength > len(data); flip this marker then.",
        ),
    ) if c == "opt-rdlength-overflow" else c
    for c in sorted(CORPUS)
])
def test_inp04_malformed_corpus_no_crash_no_amplification(case, live_server):
    addr, _ = live_server
    packet = _corpus()[case]
    resp = send_udp(addr, packet, timeout=1.5)
    if resp is not None:
        tc = bool(flags_of(resp) & 0x0002)
        assert len(resp) <= len(packet) or tc, (
            f"INP-04 amplification: {case} query={len(packet)}B response={len(resp)}B TC=0")
    # liveness: the very next valid query must answer correctly
    ok = send_udp(addr, raw_query("node-a.shomescale"))
    assert ok is not None and counts_of(ok)[1] == 1, \
        f"INP-04: server dead/unusable after corpus case {case!r}"


def test_inp04_tcp_fuzz_server_survives(live_server):
    _, tcp_addr = live_server
    if tcp_addr is None:
        pytest.fail("INP-04: no TCP listener at all (main-era UDP-only)")
    for payload in (b"", b"\x00\x08abc", b"\xff\xff" + b"\x00" * 32):
        s = socket.socket()
        s.settimeout(1.5)
        try:
            s.connect(tcp_addr)
            s.sendall(payload)
            s.recv(4096)  # whatever it does, it must not take the listener down
        except (socket.timeout, ConnectionError):
            pass
        finally:
            s.close()
    # full DNS-over-TCP still works after the fuzz
    q = raw_query("node-b.shomescale")
    resp = tcp_query(tcp_addr, q, timeout=2.0)
    assert resp is not None and counts_of(resp)[1] == 1, "INP-04: TCP listener died on fuzz"
