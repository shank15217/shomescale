"""R6.2a acceptance tests — ADR option B UDP relay + loopback shim.

Card scenarios (t_a14951db):
  1. valid pair: two bound nodes exchange WG-shaped payloads byte-identical
     through the relay, injected with kernel-acceptable source ports;
  2. spoofed VNI drop + counter: forged vni / forged pair on a real vni
     drop with the spoofed-header/VNI counter family incremented;
  3. roaming tuple keeps allocation: the source tuple moves mid-session,
     delivery follows the new tuple and the GRANT is untouched;
  4. blocked dest refused: forwarding to a destination outside the granted
     pair is refused (G13) with nothing emitted;
  5. restart survives: grants + active bindings reload from the state
     file, traffic resumes without re-grant.

Plus codec unit rows, per-source rate limit, per-peer queue bound,
bind handshake (challenge must come via the control channel; wrong answer
refused; ungranted bind refused), ungrant revocation, and the AC6-style
"relay never holds keys" construction check.

A ``_FakeWG`` stands in for the kernel WG socket: it listens on one
loopback port W per node, peers' Endpoints are the shim injection ports,
and every receive asserts the datagram arrived FROM the peer's injection
port — the exact tuple kernel WG requires. All sockets are loopback
(G4-clean); the netns/kernel-WG leg is tests/test_netns_relayb.py.
"""

import os
import select
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import shomescale_relayb as rb

PUB_A = b"\x11" * 32
PUB_B = b"\x22" * 32
PUB_C = b"\x33" * 32
VNI = 0x0A0B0C


def _fetch_from(server):
    """Production stand-in: the node's authenticated control channel."""
    return lambda vni, my, peer: server.challenge_for(vni, my)


class _FakeWG:
    """Kernel-WG stand-in: one loopback listen socket per node."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def send_for_peer(self, inject_port: int, payload: bytes) -> None:
        """Kernel WG writing for a peer whose Endpoint is inject_port."""
        self.sock.sendto(payload, ("127.0.0.1", inject_port))

    def recv(self, timeout: float = 3.0):
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            raise TimeoutError("no WG datagram within %ss" % timeout)
        return self.sock.recvfrom(HEADER_MAX)

    def close(self):
        self.sock.close()


HEADER_MAX = rb.HEADER_LEN + rb.MAX_PAYLOAD


class _Pair:
    """Relay + two bound nodes (shim + fake WG each), loopback ephemerals."""

    def __init__(self, tmp_path=None, **server_kw):
        state = str(tmp_path / "relayb.json") if tmp_path else None
        self.server = rb.RelayBServer(port=0, state_path=state, **server_kw)
        self.server.start()
        self.wg_a = _FakeWG()
        self.wg_b = _FakeWG()
        self.a = rb.ShimB((self.server.host, self.server.port), PUB_A,
                          _fetch_from(self.server), local_wg_port=self.wg_a.port)
        self.b = rb.ShimB((self.server.host, self.server.port), PUB_B,
                          _fetch_from(self.server), local_wg_port=self.wg_b.port)
        self.server.grant(VNI, PUB_A, PUB_B)
        self.a.add_peer(PUB_B, VNI)
        self.b.add_peer(PUB_A, VNI)
        assert self.a.bind_peer(PUB_B), "shim A bind failed"
        assert self.b.bind_peer(PUB_A), "shim B bind failed"

    def teardown(self):
        self.a.close()
        self.b.close()
        self.server.stop()
        self.wg_a.close()
        self.wg_b.close()

    def drain(self, shim):
        """One-shot non-blocking read on a fake WG (returns None if empty)."""
        r, _, _ = select.select([shim.sock], [], [], 0)
        if not r:
            return None
        return shim.sock.recvfrom(HEADER_MAX)

    def exchange(self, payload=b"\x04\x00\x00\x00fake-wg-datagram",
                 src="a"):
        """Send from node `src`'s kernel-WG toward the other node."""
        fwg, shim = (self.wg_a, self.a) if src == "a" else (self.wg_b, self.b)
        peer = PUB_B if src == "a" else PUB_A
        other_fwg = self.wg_b if src == "a" else self.wg_a
        inject = shim.peer_inject_port(peer)
        fwg.send_for_peer(inject, payload)
        data, addr = other_fwg.recv(timeout=3.0)
        # kernel acceptance semantics: the datagram must arrive FROM the
        # sender's injection port on OUR node (== [Peer].Endpoint we set)
        expect_port = ((self.b if src == "a" else self.a)
                       .peer_inject_port(PUB_A if src == "a" else PUB_B))
        assert addr[1] == expect_port
        return data


# ---------------------------------------------------------------------------
# Codec (pure)
# ---------------------------------------------------------------------------

class TestCodec:
    def test_header_is_exactly_70_bytes(self):
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"x")
        assert len(frame) == 70 + 1
        assert rb.HEADER_LEN == 70
        assert frame[:2] == b"\x53\x48"  # ADR magic 0x5348

    def test_roundtrip(self):
        payload = bytes(range(256)) * 4
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, payload)
        vni, src, dst, out = rb.parse_data_frame(frame)
        assert (vni, src, dst, out) == (VNI, PUB_A, PUB_B, payload)

    def test_vni_is_24bit_big_endian(self):
        frame = rb.encode_data_frame(0x010203, PUB_A, PUB_B, b"z")
        assert frame[3:6] == b"\x01\x02\x03"  # magic 0-1, ver 2, vni 3-5

    @pytest.mark.parametrize("bad_kw", [
        {"vni": -1}, {"vni": 0x1000000},
        {"src_pub": PUB_A[:31]}, {"dst_pub": PUB_B + b"\x00"},
    ])
    def test_encode_rejects(self, bad_kw):
        args = {"vni": VNI, "src_pub": PUB_A, "dst_pub": PUB_B,
                "payload": b"p"}
        args.update(bad_kw)
        with pytest.raises(rb.HeaderError):
            rb.encode_data_frame(**args)

    @pytest.mark.parametrize("mutate", [
        lambda f: b"\x00\x00" + f[2:],                 # wrong magic
        lambda f: f[:2] + b"\x09" + f[3:],             # wrong version
        lambda f: f[:69],                              # truncated
        lambda f: f[:60],                              # way truncated
    ])
    def test_parse_rejects_spoofed_frames(self, mutate):
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"payload")
        with pytest.raises(rb.HeaderError):
            rb.parse_data_frame(mutate(frame))

    def test_control_and_data_magics_differ(self):
        assert rb.CTRL_MAGIC != rb.DATA_MAGIC
        data = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"x")
        with pytest.raises(rb.HeaderError):
            rb.parse_control_frame(data)


# ---------------------------------------------------------------------------
# 1 — valid pair
# ---------------------------------------------------------------------------

class TestValidPair:
    def test_bound_pair_exchanges_byte_identical(self, pair):
        payload = b"\x04" + bytes(range(60))
        assert pair.exchange(payload) == payload

    def test_bidirectional(self, pair):
        assert pair.exchange(b"from-b", src="b") == b"from-b"

    def test_each_peer_has_own_injection_port(self, pair):
        # loopback-only shim: distinct per-peer port, 127.0.0.1-routable
        p1 = pair.a.peer_inject_port(PUB_B)
        assert 1024 < p1 < 65536
        # adding a second peer yields a DIFFERENT socket/port
        pair.server.grant(0x0000FE, PUB_A, PUB_C)
        p2 = pair.a.add_peer(PUB_C, 0x0000FE)
        assert p2 != p1

    def test_fwd_counter_moves(self, pair):
        before = pair.server.stats()
        pair.exchange(b"tick")
        after = pair.server.stats()
        assert after.get("fwd", 0) == before.get("fwd", 0) + 1


# ---------------------------------------------------------------------------
# 2 — spoofed VNI drop + counter
# ---------------------------------------------------------------------------

class TestSpoofedVni:
    def _send_raw(self, pair, frame):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.sendto(frame, (pair.server.host, pair.server.port))
        time.sleep(0.15)
        s.close()

    def test_forged_vni_drops_and_counts(self, pair):
        before = pair.server.stats()
        forged = rb.encode_data_frame(0xF00001, PUB_A, PUB_B, b"evil")
        self._send_raw(pair, forged)
        after = pair.server.stats()
        assert after.get("spoofed_vni", 0) == before.get("spoofed_vni", 0) + 1
        assert after.get("fwd", 0) == before.get("fwd", 0)

    def test_wrong_pair_on_real_vni_counts_ungranted(self, pair):
        before = pair.server.stats()
        forged = rb.encode_data_frame(VNI, PUB_A, PUB_C, b"pivot")
        self._send_raw(pair, forged)
        after = pair.server.stats()
        assert (after.get("ungranted_tuple", 0)
                == before.get("ungranted_tuple", 0) + 1)
        assert after.get("fwd", 0) == before.get("fwd", 0)

    def test_garbage_header_counts_spoofed_header(self, pair):
        before = pair.server.stats()
        self._send_raw(pair, b"\xde\xad" + b"\x00" * 100)
        after = pair.server.stats()
        assert (after.get("spoofed_header", 0)
                == before.get("spoofed_header", 0) + 1)

    def test_spoofed_frame_never_reaches_node(self, pair):
        forged = rb.encode_data_frame(0xF00002, PUB_A, PUB_B, b"evil")
        self._send_raw(pair, forged)
        assert pair.drain(pair.wg_b) is None

    def test_shim_drops_unknown_src_and_vni_mismatch(self, pair):
        # a rogue host sending US a data frame with a vni we never shared
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(("127.0.0.1", 0))
        # src unknown to B (PUB_C), dst = B
        raw.sendto(rb.encode_data_frame(VNI, PUB_C, PUB_B, b"liar"),
                   (pair.b._underlay.getsockname()[0],
                    pair.b._underlay.getsockname()[1]))
        time.sleep(0.15)
        # vni mismatch: src known (A) but wrong vni for this shim
        raw.sendto(rb.encode_data_frame(0x010101, PUB_A, PUB_B, b"wrong-vni"),
                   pair.b._underlay.getsockname())
        time.sleep(0.15)
        raw.close()
        st = pair.b.stats()
        assert st.get("spoofed_dropped", 0) >= 1
        assert st.get("spoofed_vni_dropped", 0) >= 1


# ---------------------------------------------------------------------------
# 3 — roaming tuple keeps allocation
# ---------------------------------------------------------------------------

class TestRoaming:
    def test_roam_keeps_allocation_and_follows_new_tuple(self, pair):
        alloc_before = pair.server.allocation(VNI)
        assert pair.exchange(b"pre-roam") == b"pre-roam"

        # A roams: new underlay source tuple, as WG does when its socket
        # or endpoint migrates mid-session.
        pair.a.rebind_underlay()
        # first frame from the new tuple re-learns it at the relay
        assert pair.exchange(b"roamed", src="a") == b"roamed"
        # and the return path follows without any re-grant
        assert pair.exchange(b"back", src="b") == b"back"

        alloc_after = pair.server.allocation(VNI)
        assert alloc_after is alloc_before      # same grant object
        assert alloc_after.covers(PUB_A, PUB_B)
        assert pair.a.peer_state(PUB_B) == "bound"
        # no new bind/handshake was needed for the roam itself:
        assert pair.server.stats().get("binds_active", 0) == 2

    def test_roam_uses_new_source_port(self, pair):
        old = pair.a._underlay.getsockname()
        pair.a.rebind_underlay()
        assert pair.a._underlay.getsockname() != old
        assert pair.exchange(b"a1") == b"a1"


# ---------------------------------------------------------------------------
# 4 — blocked / ungranted destination refused (G13)
# ---------------------------------------------------------------------------

class TestBlockedDest:
    def test_shim_cannot_frame_to_unregistered_node(self, pair):
        # destination identity is the SOCKET; there is no socket for C,
        # so the node cannot even address it.
        with pytest.raises(KeyError):
            pair.a.peer_inject_port(PUB_C)

    def test_frame_to_ungranted_destination_refused(self, pair):
        # relay-side view: craft what a compromised A *would* send to
        # pivot via the relay to C. Ordered tuple (VNI, A, C) ungranted.
        before = pair.server.stats()
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(("127.0.0.1", 0))
        raw.sendto(rb.encode_data_frame(VNI, PUB_A, PUB_C, b"to-c"),
                   (pair.server.host, pair.server.port))
        time.sleep(0.15)
        raw.close()
        after = pair.server.stats()
        assert (after.get("ungranted_tuple", 0)
                >= before.get("ungranted_tuple", 0) + 1)
        assert after.get("fwd", 0) == before.get("fwd", 0)

    def test_unbound_destination_drops_with_counter(self, pair):
        # a GRANTED pair whose destination has never bound: A↔C granted,
        # C never binds — the relay has no tuple to forward toward.
        pair.server.grant(0x00C0C0, PUB_A, PUB_C)
        before = pair.server.stats()
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(("127.0.0.1", 0))
        raw.sendto(rb.encode_data_frame(0x00C0C0, PUB_A, PUB_C, b"hi-c"),
                   (pair.server.host, pair.server.port))
        time.sleep(0.15)
        raw.close()
        after = pair.server.stats()
        assert (after.get("unknown_dest", 0)
                >= before.get("unknown_dest", 0) + 1)
        assert after.get("fwd", 0) == before.get("fwd", 0)

    def test_ungrant_revokes_in_flight(self, pair):
        assert pair.exchange(b"live") == b"live"
        assert pair.server.ungrant(VNI) is True
        pair.wg_a.send_for_peer(pair.a.peer_inject_port(PUB_B), b"post-revoke")
        time.sleep(0.3)
        assert pair.drain(pair.wg_b) is None
        assert pair.server.stats().get("spoofed_vni", 0) >= 1


# ---------------------------------------------------------------------------
# 5 — restart survives
# ---------------------------------------------------------------------------

class TestRestart:
    def test_grants_and_bindings_reload(self, tmp_path):
        state = str(tmp_path / "relayb.json")
        srv = rb.RelayBServer(port=0, state_path=state)
        srv.start()
        addr = (srv.host, srv.port)
        wg_a, wg_b = _FakeWG(), _FakeWG()
        a = rb.ShimB(addr, PUB_A, _fetch_from(srv), local_wg_port=wg_a.port)
        b = rb.ShimB(addr, PUB_B, _fetch_from(srv), local_wg_port=wg_b.port)
        srv.grant(VNI, PUB_A, PUB_B)
        a.add_peer(PUB_B, VNI)
        b.add_peer(PUB_A, VNI)
        assert a.bind_peer(PUB_B) and b.bind_peer(PUB_A)
        a_addr = a.peer_inject_port(PUB_B)
        wg_a.send_for_peer(a_addr, b"before-restart")
        data, _ = wg_b.recv(timeout=3)
        assert data == b"before-restart"

        srv.stop()  # persists grants + active bindings
        srv2 = rb.RelayBServer(host=addr[0], port=addr[1], state_path=state)
        srv2.start()
        try:
            # grant reloaded from control-plane state
            alloc = srv2.allocation(VNI)
            assert alloc is not None and alloc.covers(PUB_A, PUB_B)
            # bindings reloaded: traffic resumes WITHOUT re-bind/re-grant
            wg_a.send_for_peer(a_addr, b"after-restart")
            data, _ = wg_b.recv(timeout=3)
            assert data == b"after-restart"
        finally:
            a.close()
            b.close()
            srv2.stop()
            wg_a.close()
            wg_b.close()

    def test_corrupt_state_file_is_ignored(self, tmp_path):
        p = tmp_path / "relayb.json"
        p.write_text("{not json")
        srv = rb.RelayBServer(port=0, state_path=str(p))
        assert srv.stats().get("allocations", 0) == 0
        srv.start()
        srv.stop()


# ---------------------------------------------------------------------------
# Limits & counters
# ---------------------------------------------------------------------------

class TestLimits:
    def test_per_source_rate_limit(self):
        srv = rb.RelayBServer(port=0, rate_pps=50.0, rate_burst=5.0)
        srv.start()
        srv.grant(VNI, PUB_A, PUB_B)
        # bind B manually via raw control so a dest tuple exists
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", 0))
        bs.settimeout(2.0)
        bs.sendto(rb._pack_ctrl(rb.BIND, rb._B_BIND.pack(
            VNI.to_bytes(3, "big"), PUB_B, PUB_A)),
            (srv.host, srv.port))
        buf, _ = bs.recvfrom(4096)
        _ct, body = rb.parse_control_frame(buf)
        chal = rb._B_CHALLENGE.unpack(body)[2]
        bs.sendto(rb._pack_ctrl(rb.ANSWER, rb._B_ANSWER.pack(
            VNI.to_bytes(3, "big"), PUB_B, chal)), (srv.host, srv.port))
        buf, _ = bs.recvfrom(4096)  # ACK
        flood = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        flood.bind(("127.0.0.1", 0))
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"f" * 64)
        for _ in range(300):
            flood.sendto(frame, (srv.host, srv.port))
        deadline = time.time() + 1.5
        while (time.time() < deadline
               and srv.stats().get("rate_limited", 0) == 0):
            time.sleep(0.05)
        assert srv.stats().get("rate_limited", 0) >= 1
        flood.close()
        bs.close()
        srv.stop()

    def test_queue_bound_drop_oldest(self):
        # Deterministic shape of the per-destination policy: bound N,
        # overflow drops OLDEST, newest survive. (The wedged-peer flood
        # that fills the queue under load belongs to the netns L2 leg:
        # loopback UDP sendto has no backpressure to model here.)
        dq = rb._DestQueue(3)
        dropped = 0
        for i in range(8):
            if dq.push(("127.0.0.1", 1000 + i), b"f%d" % i):
                dropped += 1
        assert dropped == 5
        assert [f for (_t, f) in list(dq.q)] == [b"f5", b"f6", b"f7"]

    def test_server_survives_flood_without_crash(self):
        srv = rb.RelayBServer(port=0, rate_pps=50.0, rate_burst=5.0)
        srv.start()
        srv.grant(VNI, PUB_A, PUB_B)
        flood = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        flood.bind(("127.0.0.1", 0))
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"q" * 64)
        for _ in range(300):
            flood.sendto(frame, (srv.host, srv.port))
        for _ in range(20):  # spoofed-header path under load
            flood.sendto(b"\xde\xad" + b"\x00" * 90, (srv.host, srv.port))
        time.sleep(0.3)
        stats = srv.stats()
        assert stats.get("rx_data", 0) >= 300
        assert stats.get("spoofed_header", 0) >= 20
        flood.close()
        srv.stop()  # clean shutdown proves the loop never wedged


# ---------------------------------------------------------------------------
# Handshake integrity
# ---------------------------------------------------------------------------

class TestHandshake:
    def _bind_raw(self, srv, my, peer, vni=None):
        vni = VNI if vni is None else vni
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind(("127.0.0.1", 0))
        c.settimeout(2.0)
        c.sendto(rb._pack_ctrl(rb.BIND, rb._B_BIND.pack(
            vni.to_bytes(3, "big"), my, peer)), (srv.host, srv.port))
        buf, _ = c.recvfrom(4096)
        return c, buf

    def test_bind_without_grant_refused(self):
        srv = rb.RelayBServer(port=0)
        srv.start()
        c, buf = self._bind_raw(srv, PUB_A, PUB_B)
        ctype, body = rb.parse_control_frame(buf)
        assert ctype == rb.ERR
        assert rb._B_ERR.unpack(body)[2] == rb.ERR_NO_GRANT
        assert srv.stats().get("bind_no_grant", 0) == 1
        c.close()
        srv.stop()

    def test_wrong_challenge_refused(self):
        srv = rb.RelayBServer(port=0)
        srv.grant(VNI, PUB_A, PUB_B)
        srv.start()
        c, buf = self._bind_raw(srv, PUB_A, PUB_B)
        _ct, body = rb.parse_control_frame(buf)
        c.sendto(rb._pack_ctrl(rb.ANSWER, rb._B_ANSWER.pack(
            VNI.to_bytes(3, "big"), PUB_A, b"\x00" * 16)),
            (srv.host, srv.port))
        buf, _ = c.recvfrom(4096)
        ctype, body = rb.parse_control_frame(buf)
        assert ctype == rb.ERR
        assert rb._B_ERR.unpack(body)[2] == rb.ERR_BAD_ANSWER
        view = srv.binding_view(VNI, PUB_A)
        assert view is None or not view["active"]
        c.close()
        srv.stop()

    def test_shim_refuses_bind_without_control_channel(self):
        srv = rb.RelayBServer(port=0)
        srv.grant(VNI, PUB_A, PUB_B)
        srv.start()
        wg = _FakeWG()
        shim = rb.ShimB((srv.host, srv.port), PUB_A,
                        lambda vni, my, peer: None,
                        local_wg_port=wg.port)  # no control channel
        shim.add_peer(PUB_B, VNI)
        assert shim.bind_peer(PUB_B, timeout=1.5) is False
        assert shim.stats().get("bind_no_control_channel", 0) == 1
        shim.close()
        wg.close()
        srv.stop()

    def test_grant_vni_collision_rejected(self):
        srv = rb.RelayBServer(port=0)
        srv.grant(VNI, PUB_A, PUB_B)
        with pytest.raises(rb.GrantError, match="different pair"):
            srv.grant(VNI, PUB_A, PUB_C)
        # regeneration of the SAME pair is allowed (generation rotation)
        srv.grant(VNI, PUB_A, PUB_B, generation=2)
        srv.stop()

    def test_grant_lookup_refuses_revoked(self):
        srv = rb.RelayBServer(port=0, grant_lookup=lambda v, s, d: False)
        srv.grant(VNI, PUB_A, PUB_B)
        srv.start()
        c, buf = self._bind_raw(srv, PUB_A, PUB_B)
        ctype, body = rb.parse_control_frame(buf)
        assert ctype == rb.ERR and rb._B_ERR.unpack(body)[2] == rb.ERR_REVOKED
        c.close()
        srv.stop()


# ---------------------------------------------------------------------------
# Construction: relay never holds keys (AC6-style, S5a precedent)
# ---------------------------------------------------------------------------

class TestNoKeys:
    def test_module_imports_no_key_material(self):
        src = open(rb.__file__).read()
        for banned in ("shomescale_store", "client_wireguard",
                       "generate_private", "genkey", "private_psk",
                       "base64.b64decode"):
            assert banned not in src, "relayb must never touch %r" % banned

    def test_relayed_payload_byte_identical_end_to_end(self, pair):
        payload = os.urandom(809)
        assert pair.exchange(payload) == payload


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def pair(request, tmp_path):
    p = _Pair(tmp_path)
    yield p
    p.teardown()
