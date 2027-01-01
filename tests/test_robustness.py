"""Robustness tests for untrusted input: malformed DNS packets, hostile TCP
framing, invalid field types, and socket-timeout behaviour.

Every test drives the REAL product path:
  - DNSServer.run() in a live thread (not the re-implementation in test_dns.py)
  - server.handle_client() on a real socketpair
  - shomescale_protocol.recv_json/send_json framing

The invariant asserted throughout: malformed input must never kill a handler
thread or wedge it, and the server loop must stay responsive afterwards.
"""

import os
import random
import socket
import struct
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_dns import DNSServer
from shomescale_protocol import recv_json, send_json
import server as server_mod

try:
    import dns.message as _dns_message
    HAVE_DNSPYTHON = True
except ImportError:
    _dns_message = None
    HAVE_DNSPYTHON = False

MOCK_IP_BYTES = socket.inet_aton("100.64.0.1")  # b'\x64\x40\x00\x01'


class MockStore:
    """Minimal store for handler/DNS robustness tests.

    register() raises TypeError for non-str names to emulate a store blowing
    up on hostile types: the HANDLER must still survive.
    """

    def __init__(self, records=None):
        self.records = records if records is not None else {"node-a": "100.64.0.1"}

    def get_dns_records(self):
        return dict(self.records)

    def get_store(self):
        # S6 HA protocol: run_timeout_checker(api) resolves the store
        # per pass; a bare store test double is its own provider.
        return self

    def register(self, name, pubkey, endpoint, local_endpoint=None):
        if not isinstance(name, str):
            raise TypeError(f"name must be str, got {type(name).__name__}")
        return True, {"status": "ok", "uuid": "u" * 32}

    def hello(self, name_or_uuid, endpoint, local_endpoint=None):
        return True, {"status": "ok"}

    def timeout_check(self):
        # Real store protocol (main @ de20b84): run_timeout_checker calls
        # store.timeout_check() every pass. No-op here.
        pass

    def get_peers(self, source_name=None, include_self=False):
        return []

    def get_peer_keys(self, uid):
        return None

    def rotate_keys(self):
        return []

    def reload_acls(self):
        pass

    def get_status(self):
        return {}


def build_query(name=b"node-a.shomescale", qtype=1, qclass=1, txid=0x1234,
                rd=True):
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    q = b""
    for label in name.split(b"."):
        q += struct.pack("!B", len(label)) + label
    q += b"\x00" + struct.pack("!HH", qtype, qclass)
    return header + q


def ancount_of(resp):
    return struct.unpack("!H", resp[6:8])[0]


def rcode_of(resp):
    return struct.unpack("!H", resp[2:4])[0] & 0x000F


# --------------------------------------------------------------------------
# Live DNS server (real DNSServer.run)
# --------------------------------------------------------------------------

class LiveDNS:
    def __init__(self, records=None):
        self.store = MockStore(records)
        self.srv = None
        self.thread = None
        self.port = None
        for _attempt in range(10):
            port = random.randint(20000, 60000)
            srv = DNSServer(self.store, port=port)
            t = threading.Thread(target=srv.run, daemon=True)
            t.start()
            time.sleep(0.15)
            if not t.is_alive():
                continue  # bind failure; retry another port
            # probe: server may not be bound yet; try valid query
            if self._probe(port):
                self.srv, self.thread, self.port = srv, t, port
                return
            # probe failed but thread alive: give it another beat
            if self._probe(port):
                self.srv, self.thread, self.port = srv, t, port
                return
        raise RuntimeError("could not start live DNS server on a free port")

    @staticmethod
    def _probe(port, timeout=1.0):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(timeout)
        try:
            c.sendto(build_query(), ("127.0.0.1", port))
            data, _ = c.recvfrom(512)
            return len(data) >= 12 and ancount_of(data) == 1
        except Exception:
            return False
        finally:
            c.close()

    def ask(self, payload, timeout=0.5):
        """Send one raw datagram; return response bytes or None (timeout)."""
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(timeout)
        try:
            c.sendto(payload, ("127.0.0.1", self.port))
            data, _ = c.recvfrom(2048)
            return data
        except socket.timeout:
            return None
        finally:
            c.close()

    def assert_healthy(self, timeout=2.0):
        assert self.thread.is_alive(), "DNS server thread DIED on malformed input"
        resp = self.ask(build_query(), timeout=timeout)
        assert resp is not None, "DNS server stopped answering valid queries"
        assert ancount_of(resp) == 1 and MOCK_IP_BYTES in resp

    def stop(self):
        if self.srv:
            self.srv.stop()
            self.thread.join(timeout=3)


MALFORMED_DNS = [
    ("empty_datagram", b""),
    ("five_bytes", b"\x00" * 5),
    ("header_minus_one", b"\x00" * 11),
    ("header_only", b"\x00" * 12),
    ("header_zero_qdcount_no_qname", b"\x00" * 6 + b"\x00" + b"\x00" * 5),
    ("truncated_qtype",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x06node-a\x09shomescale\x00\x00"),
    ("truncated_qclass",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x06node-a\x09shomescale\x00\x00\x01"),
    ("label_length_overrun",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xff" + b"A" * 20),
    ("non_ascii_label_0x80",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x06no\x80de\x09shomescale\x00\x00\x01\x00\x01"),
    ("non_ascii_label_0xff",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x06no\xffde\x09shomescale\x00\x00\x01\x00\x01"),
    ("all_0xff_body",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xff" * 40),
    ("compression_pointer_self",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"),
    ("compression_pointer_far",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\xff\x00\x01\x00\x01"),
    ("0xc0_inside_label",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x06no\xc0\x80de\x09shomescale\x00\x00\x01\x00\x01"),
    ("root_query",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01"),
    ("label_63_exact",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x3f" + b"a" * 63 + b"\x00\x00\x01\x00\x01"),
    ("label_65_over_rfc",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x41" + b"a" * 65 + b"\x00\x00\x01\x00\x01"),
    ("embedded_dot_in_label",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x12node-a.shomescale\x00\x00\x01\x00\x01"),
    ("nul_in_label",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x08no\x00de.a\x09shomescale\x00\x00\x01\x00\x01"),
    ("qdcount_65535",
     struct.pack("!HHHHHH", 1, 0x0100, 65535, 0, 0, 0) + b"\x06node-a\x09shomescale\x00\x00\x01\x00\x01"),
    ("ancount_nonzero_on_query",
     struct.pack("!HHHHHH", 1, 0x0100, 1, 9, 0, 0) + b"\x06node-a\x09shomescale\x00\x00\x01\x00\x01"),
    ("qtype_0", build_query(qtype=0)),
    ("qtype_28_aaaa", build_query(qtype=28)),
    ("qtype_255_any", build_query(qtype=255)),
    ("qtype_65535", build_query(qtype=65535)),
    ("oversized_600B", build_query(
        name=b".".join([b"x" * 5] * 100) + b".shomescale")),  # >512: UDP-truncated
]


@pytest.fixture(scope="module")
def dns():
    d = LiveDNS()
    yield d
    d.stop()


class TestDNSMalformedInput:
    def test_valid_query_baseline(self, dns):
        resp = dns.ask(build_query())
        assert resp is not None
        assert rcode_of(resp) == 0
        assert ancount_of(resp) == 1
        assert MOCK_IP_BYTES in resp

    @pytest.mark.parametrize("name,payload", MALFORMED_DNS,
                             ids=[n for n, _ in MALFORMED_DNS])
    def test_malformed_packet_never_kills_server(self, dns, name, payload):
        # Must not raise in the client, must not kill the server loop,
        # and the server must still resolve a good query afterwards.
        dns.ask(payload)          # tolerate response OR silent drop
        dns.assert_healthy()

    def test_many_labels(self, dns):
        payload = build_query(name=b".".join([b"a"] * 200) + b".shomescale")
        dns.ask(payload)
        dns.assert_healthy()

    def test_random_fuzz_battery(self, dns):
        rng = random.Random(20261218)
        base = bytearray(build_query())
        for i in range(300):
            m = bytearray(base)
            for _ in range(rng.randint(1, 6)):
                pos = rng.randrange(len(m))
                m[pos] = rng.randrange(256)
            if rng.random() < 0.2:  # append random tail
                m += bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
            dns.ask(bytes(m), timeout=0.05)  # short wait; drops are fine
            if i % 25 == 0:
                dns.assert_healthy()
        for _ in range(100):
            dns.ask(bytes(rng.randrange(256) for _ in range(rng.randint(0, 600))),
                    timeout=0.05)
        dns.assert_healthy()

    def test_datagram_storm(self, dns):
        """Empty datagrams must not kill the server or deafen it permanently.

        Each empty/1-byte datagram hits struct.error in the handler and logs
        a full traceback (log amplification). Under pytest the capture layer
        makes recovery slower than the 0.01-0.11 s measured standalone, so we
        require eventual recovery (<=30 s) + thread survival, and report the
        recovery latency explicitly.
        """
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t0 = time.time()
        for _ in range(500):
            c.sendto(b"", ("127.0.0.1", dns.port))
        c.close()
        assert dns.thread.is_alive()
        recovered = False
        deadline = t0 + 30
        while time.time() < deadline and not recovered:
            recovered = dns.ask(build_query(), timeout=0.5) is not None
        recovery = time.time() - t0
        print(f"\n[storm] 500 empty datagrams; recovery={recovery:.2f}s")
        assert recovered, "server never recovered from empty-datagram storm"

    def test_compression_pointer_query_is_dropped_or_answered_not_malformed(self, dns):
        """If we answer at all, the bytes must be parseable wire format."""
        payload = MALFORMED_DNS[11][1]  # compression_pointer_self
        resp = dns.ask(payload)
        if resp is not None and HAVE_DNSPYTHON:
            _dns_message.from_wire(resp)  # raises on malformed wire

    def test_nxdomain_response_wellformed(self, dns):
        resp = dns.ask(build_query(name=b"nosuch.shomescale"))
        assert resp is not None and rcode_of(resp) == 3
        if HAVE_DNSPYTHON:
            _dns_message.from_wire(resp)

    def test_root_query_response_wellformed(self, dns):
        """D-3 CLEARED in P1 (t_9aad7f2f): the response echoes the question
        section verbatim instead of re-encoding it, so the root query no
        longer produces a double root label. Permanent regression guard."""
        resp = dns.ask(MALFORMED_DNS[14][1])  # root_query
        assert resp is not None
        assert rcode_of(resp) == 5  # root is out of zone -> REFUSED
        if HAVE_DNSPYTHON:
            _dns_message.from_wire(resp)  # must parse cleanly
        else:
            raise AssertionError("dnspython required to judge wire validity")


# --------------------------------------------------------------------------
# TCP framing / handle_client
# --------------------------------------------------------------------------

def frame(obj_bytes):
    return len(obj_bytes).to_bytes(4, "big") + obj_bytes


def drive_handler(payload, store=None, io_timeout=2.0, half_close=False):
    """Run server.handle_client on a socketpair thread with hostile bytes.

    half_close=True shuts the write half after sending: correct way to test
    "client promises N bytes and stops" (handler sees EOF instead of blocking
    on a still-open socket).

    Returns (response_dict_or_None, escaped_exception_or_None,
             thread_still_alive).
    """
    a, b = socket.socketpair()
    box = {"exc": None, "resp": None}

    def target():
        try:
            server_mod.handle_client(b, ("203.0.113.7", 41234),
                                     store or MockStore())
        except BaseException as e:  # noqa: BLE001 - this is the assertion
            box["exc"] = e

    t = threading.Thread(target=target)
    t.start()
    a.settimeout(io_timeout)
    try:
        if payload:
            a.sendall(payload)
        if half_close:
            a.shutdown(socket.SHUT_WR)
        # read until peer close (handle_client always closes)
        buf = b""
        while True:
            try:
                chunk = a.recv(4096)
            except socket.timeout:
                box["exc"] = box["exc"] or TimeoutError(
                    "handler never closed the connection (wedged)")
                break
            except ConnectionError:
                # reset after reject with unread bytes in flight = clean reject
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) >= 4:
                n = int.from_bytes(buf[:4], "big")
                if len(buf) >= 4 + n:
                    try:
                        box["resp"] = __import__("json").loads(buf[4:4 + n])
                    except Exception as e:
                        box["exc"] = box["exc"] or e
                    break
    finally:
        a.close()
    t.join(io_timeout)
    return box["resp"], box["exc"], t.is_alive()


class TestProtocolFraming:
    def test_roundtrip_baseline(self):
        a, b = socket.socketpair()
        send_json(a, {"action": "get_status", "x": [1, 2, 3]})
        assert recv_json(b) == {"action": "get_status", "x": [1, 2, 3]}
        a.close()
        b.close()

    def test_size_limit_just_over_10mb_rejected(self):
        resp, exc, alive = drive_handler(
            (10 * 1024 * 1024 + 1).to_bytes(4, "big") + b"x")
        assert not alive and exc is None and resp is None

    def test_size_limit_at_10mb_boundary_truncated_body(self):
        # exactly 10 MB declared; body never sent, client half-closes:
        # handler must die cleanly on truncated body, not hang.
        payload = (10 * 1024 * 1024).to_bytes(4, "big") + b"{}"
        resp, exc, alive = drive_handler(payload, half_close=True)
        assert not alive and exc is None

    def test_garbage_body_invalid_utf8(self):
        resp, exc, alive = drive_handler(frame(b"\xff\xfe not json"))
        assert not alive and exc is None

    def test_garbage_body_malformed_json(self):
        resp, exc, alive = drive_handler(frame(b"{not json,,,}"))
        assert not alive and exc is None

    def test_truncated_body_then_close(self):
        resp, exc, alive = drive_handler(
            (50).to_bytes(4, "big") + b"partial", half_close=True)
        assert not alive and exc is None

    def test_header_only_then_close(self):
        resp, exc, alive = drive_handler(
            (999).to_bytes(4, "big"), half_close=True)
        assert not alive and exc is None

    @pytest.mark.parametrize("body", [b"null", b"42", b'"a string"', b"[1,2]",
                                      b"true"])
    def test_json_non_object_top_level_types(self, body):
        # json.loads succeeds; req.get on non-dict must not escape handle_client
        resp, exc, alive = drive_handler(frame(body))
        assert not alive and exc is None
        if resp is not None:  # current code sends {"status": "error", ...}
            assert resp.get("status") == "error"

    def test_register_missing_port(self):
        resp, exc, alive = drive_handler(
            frame(b'{"action":"register","name":"n1","pubkey":"k"}'))
        assert not alive and exc is None and resp["status"] == "error"

    def test_register_unknown_action(self):
        resp, exc, alive = drive_handler(frame(b'{"action":"bogus"}'))
        assert not alive and exc is None and resp["status"] == "error"

    def test_register_port_wrong_type_dict(self):
        resp, exc, alive = drive_handler(frame(
            b'{"action":"register","name":"n2","pubkey":"k","port":{"a":[1,2]}}'))
        assert not alive and exc is None  # error or ok both tolerated; no crash

    def test_register_name_non_str_store_raises(self):
        resp, exc, alive = drive_handler(
            frame(b'{"action":"register","name":{"evil":1},"pubkey":"k","port":1}'))
        assert not alive and exc is None and resp["status"] == "error"

    def test_register_port_non_numeric_str(self):
        resp, exc, alive = drive_handler(
            frame(b'{"action":"register","name":"n3","pubkey":"k","port":"not-a-port"}'))
        assert not alive and exc is None

    def test_deeply_nested_json_recursion(self):
        deep = b"[" * 100000 + b"]" * 100000
        resp, exc, alive = drive_handler(frame(deep), io_timeout=5.0)
        # json.loads raises RecursionError -> must be caught by handle_client
        assert not alive and exc is None

    def test_unknown_action_with_all_field_types(self):
        # Train semantics: get_peers moved behind the peer-auth envelope, so
        # the hostile-type sweep rides an *unknown* action (dispatched
        # without auth); the routed-path equivalent must fail closed with a
        # clean auth rejection, never a crash. Both arms assert the handler
        # survives every field carrying a hostile type.
        weird = (b'{"action":"no_such_action","name":123,"uuid":[],"port":null}')
        resp, exc, alive = drive_handler(frame(weird))
        assert not alive and exc is None and resp["status"] == "error"
        assert "Unknown action" in resp["msg"]

        gated = (b'{"action":"get_peers","name":123,"uuid":[],"port":null}')
        resp, exc, alive = drive_handler(frame(gated))
        assert not alive and exc is None and resp["status"] == "error"
        assert resp.get("code") == "auth_required"


# --------------------------------------------------------------------------
# Slowloris / stalled-client regression pins (t_7ff6ab5e)
#
# History: these were one strict-xfail DEFECT pin — accepted TCP
# connections carried no timeout at socket creation and a client that sent
# the 4-byte length prefix (or nothing) held the handler thread in
# recv_json until the legacy SOCKET_TIMEOUT expired per recv (measured
# 15.06 s on base 6ffee21 — bounded, but not the configured read
# deadline). accept()/handle_client now apply
# shared.SOCKET_READ_TIMEOUT_SECONDS and recv_json converts a stalled
# recv into ReadTimeoutError, so per the pin's own instructions the
# marker was removed and the guard kept as a permanent regression.
# --------------------------------------------------------------------------

def _stalled_client_reclaim_seconds():
    """Test-local read deadline: small enough for a snappy suite, and the
    handler must honour whatever shared.SOCKET_READ_TIMEOUT_SECONDS says at
    call time (it reads the attribute per connection, never a frozen copy).
    """
    return 1.0


def test_slow_client_cannot_pin_handler_thread(monkeypatch):
    """Client sends ONLY the 4-byte header promising 10 MB, then stalls.

    The socketpair stays OPEN: nothing but a product-side read timeout can
    free the handler. Requirement (DEFECT fixed in t_7ff6ab5e): the thread
    must be gone within the timeout window.
    """
    monkeypatch.setattr(server_mod.shared, "SOCKET_READ_TIMEOUT_SECONDS",
                        _stalled_client_reclaim_seconds())
    a, b = socket.socketpair()
    t = threading.Thread(
        target=lambda: server_mod.handle_client(
            b, ("203.0.113.7", 41234), MockStore()),
        daemon=True)
    t.start()
    a.sendall((10 * 1024 * 1024).to_bytes(4, "big"))
    t.join(2.0)
    wedged = t.is_alive()
    a.close()
    assert not wedged, "handler thread pinned by stalled client"


def test_partial_body_stall_cannot_pin_handler_thread(monkeypatch):
    """Header + PARTIAL body, then stall: the second recv loop must be
    bounded too (the original defect covers both loops of recv_json)."""
    monkeypatch.setattr(server_mod.shared, "SOCKET_READ_TIMEOUT_SECONDS",
                        _stalled_client_reclaim_seconds())
    a, b = socket.socketpair()
    t = threading.Thread(
        target=lambda: server_mod.handle_client(
            b, ("203.0.113.7", 41235), MockStore()),
        daemon=True)
    t.start()
    a.sendall((10 * 1024 * 1024).to_bytes(4, "big") + b'{"partial": tr')
    t.join(2.0)
    wedged = t.is_alive()
    a.close()
    assert not wedged, "handler thread pinned by partial-frame client"


def test_client_that_never_sends_cannot_pin_handler_thread(monkeypatch):
    """Zero bytes ever: bounded by the same per-recv deadline on the
    header loop."""
    monkeypatch.setattr(server_mod.shared, "SOCKET_READ_TIMEOUT_SECONDS",
                        _stalled_client_reclaim_seconds())
    a, b = socket.socketpair()
    t = threading.Thread(
        target=lambda: server_mod.handle_client(
            b, ("203.0.113.7", 41236), MockStore()),
        daemon=True)
    t.start()
    t.join(2.0)
    wedged = t.is_alive()
    a.close()
    assert not wedged, "handler thread pinned by silent client"


def test_accept_loop_bounds_and_reclaims_stalled_client(monkeypatch):
    """End-to-end at the accept-loop level (the exact slowloris posture of
    the defect): a real listening socket, a stalled partial-frame client,
    and proof that (a) the handler thread spawned for it is reclaimed
    within the timeout window (limiter released, thread joined) and (b)
    the listener keeps serving well-formed connections afterwards.
    """
    monkeypatch.setattr(server_mod.shared, "SOCKET_READ_TIMEOUT_SECONDS",
                        _stalled_client_reclaim_seconds())
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    limiter = server_mod.ConnLimiter(4)
    before = set(threading.enumerate())
    acceptor = threading.Thread(
        target=server_mod.accept_loop,
        args=(listener, MockStore(), limiter), daemon=True)
    acceptor.start()
    try:
        victim = socket.create_connection(listener.getsockname(), timeout=5)
        victim.sendall((10 * 1024 * 1024).to_bytes(4, "big"))  # header only

        # Identify the handler thread by set-difference (robust against
        # unrelated daemon threads coming and going in a full-suite run).
        # ident is None until start(), so a thread caught mid-construction
        # inside accept_loop is skipped until it has actually started.
        handlers = []
        deadline = time.time() + 2.0
        while not handlers and time.time() < deadline:
            handlers = [t for t in threading.enumerate()
                        if t not in before and t is not acceptor
                        and t.ident is not None]
            if not handlers:
                time.sleep(0.05)
        assert handlers, "accept_loop never spawned a handler"

        # The stalled client's handler must be reclaimed: join within the
        # read deadline plus generous slack (one timeout is the SLA; 3 s
        # wall here only catches regressions, it is not the bound itself).
        for h in handlers:
            h.join(3.0)
            assert not h.is_alive(), \
                "stalled client pinned a handler thread past the read deadline"

        # Limiter slot was released (handler returned via the finally).
        assert limiter.try_acquire(), "connection limiter slot leaked"
        limiter.release()

        # Listener still healthy: a well-formed request gets a framed reply
        # (unknown action -> clean error response per protocol).
        good = socket.create_connection(listener.getsockname(), timeout=5)
        body = b'{"action":"bogus"}'
        good.sendall(len(body).to_bytes(4, "big") + body)
        good.settimeout(5)
        resp = recv_json(good)
        assert resp["status"] == "error" and "Unknown action" in resp["msg"]
        good.close()
        victim.close()
    finally:
        listener.close()
        acceptor.join(3.0)


def test_timeout_checker_thread_survives():
    """REGRESSION (D-1, FIXED on main @ de20b84): the offline-detection
    thread must survive its first pass.

    History: at e5a0e17 server.py called time.sleep without importing time,
    so this thread died of NameError after one pass and stale peers were
    never marked offline. The import has since landed; MockStore now
    implements timeout_check() to match the current store protocol.
    """
    errs = []

    def target():
        try:
            server_mod.run_timeout_checker(MockStore())
        except BaseException as e:
            errs.append(e)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    time.sleep(1.5)
    assert t.is_alive(), "timeout-checker thread died"
    assert not errs, f"timeout-checker raised: {errs[0]!r}"


def test_timeout_checker_imports_time_shim():
    """Static guard (D-1 tripwire): the module must carry a `time` binding.

    Pinned as xfail at e5a0e17 (server.py used time.sleep without importing
    time); the import landed on main, so per the pin's own instructions the
    marker was removed and the guard kept as a permanent tripwire.
    """
    import inspect
    src = inspect.getsource(server_mod)
    assert "import time" in src, (
        "server.py references time.sleep but never imports time "
        "(run_timeout_checker will NameError at runtime)")
