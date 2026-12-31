"""R8-P1D — framed relay allocation-auth + peer-table bounds.

Review findings exercised here:
  * any admitted peer could SEND_PACKET to INVENTED destination ids
    (``_deliver`` -> ``_peer(dest, create=True)``): unbounded _Peer objects
    + writer threads + queues, and enqueues to arbitrary peers WITHOUT an
    allocation;
  * any peer could CLOSE_PEER any connection (disconnect-DoS);
  * ``unregister_key`` dropped allocations but left live connections
    forwarding.

Fix contract tested: private mode (control plane wired, or
``require_allocations=True``) gates the framed lane on
``dest in _registered`` AND an active allocation pair; ClosePeer is scoped
to self or a live pair; revoke disconnects + evicts; the peer table is
capped by ``max_peers`` and idle peers are GC-evicted with their writers.
"""
import threading
import time

import pytest

import shomescale_relay as relay


def _public_server(**kw):
    return relay.RelayServer(**kw).start()


def _private_server(**kw):
    kw.setdefault("verify_client", lambda peer_id, source_ip: True)
    return relay.RelayServer(**kw).start()


class _Harness:
    def setup_method(self):
        self.server = None
        self.clients = []

    def teardown_method(self):
        for c in self.clients:
            try:
                c.close()
            except Exception:
                pass
        if self.server is not None:
            self.server.stop()
            self.server = None

    def client(self, peer_id):
        c = relay.RelayClient(self.server)
        c.connect(peer_id)
        self.clients.append(c)
        return c

    @staticmethod
    def stat(server, key, want=1, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if server.stats[key] >= want:
                return True
            time.sleep(0.02)
        return False


class TestPrivateLane(_Harness):

    def test_send_to_unregistered_dest_denied(self):
        self.server = _private_server()
        a = self.client("pk-a")
        self.client("pk-b")
        a.send("pk-b", b"no-alloc-no-forward")
        assert self.stat(self.server, "denied_unregistered_dest")
        # and the packet is NOT delivered
        b_cl = [c for c in self.clients if c.peer_id == "pk-b"][0]
        assert b_cl.wait_payload(timeout=0.3) is None

    def test_send_registered_but_unpaired_denied_then_pair_allows(self):
        self.server = _private_server()
        a = self.client("pk-a")
        b = self.client("pk-b")
        self.server.register_key("pk-a")
        self.server.register_key("pk-b")
        a.send("pk-b", b"registered-but-unpaired")
        assert self.stat(self.server, "denied_off_pair")
        assert b.wait_payload(timeout=0.3) is None
        # allocation pending challenge: still denied
        alloc = self.server.allocate("pk-a", "pk-b")
        chal = self.server.challenge_for(alloc)
        assert self.server.echo(alloc, "pk-a", chal)
        a.send("pk-b", b"pending-challenge")
        assert self.stat(self.server, "denied_off_pair", 2)
        assert b.wait_payload(timeout=0.3) is None
        # both halves echoed: the pair is live, framed lane forwards
        assert self.server.echo(alloc, "pk-b", chal)
        a.send("pk-b", b"pair-active")
        assert b.wait_payload(timeout=5) == b"pair-active"

    def test_invented_dest_flood_creates_no_peers_private(self):
        self.server = _private_server()
        a = self.client("pk-a")
        for i in range(150):
            a.send("pk-invented-%d" % i, b"doS")
        assert self.stat(self.server, "denied_unregistered_dest", 150)
        # NOT one _Peer was created for an invented id: only pk-a exists
        assert set(self.server._peers) == {"pk-a"}


class TestClosePeerScoping(_Harness):

    def _live_conns(self, peer_id):
        return [c for c in list(self.server._conns.values())
                if c.peer_id == peer_id and not c.closing]

    def test_public_close_peer_requires_relationship(self):
        self.server = _public_server()
        a = self.client("pk-a")
        b = self.client("pk-b")
        # unrelated third party: refused
        a.close_peer("pk-b")
        assert self.stat(self.server, "close_peer_denied")
        assert self._live_conns("pk-b"), "unpaired ClosePeer killed the victim"
        # unknown id: refused
        a.close_peer("pk-ghost")
        assert self.stat(self.server, "close_peer_denied", 2)
        # b still servable
        a.send("pk-b", b"still-here")
        assert b.wait_payload(timeout=5) == b"still-here"
        # self-close is always allowed (DERP ClosePeer semantics)
        a.close_peer("pk-a")
        assert self.stat(self.server, "close_peer")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self._live_conns("pk-a"):
            time.sleep(0.02)
        assert not self._live_conns("pk-a")

    def test_private_close_peer_partner_allowed_third_denied(self):
        self.server = _private_server()
        a = self.client("pk-a")
        b = self.client("pk-b")
        c = self.client("pk-c")
        for pk in ("pk-a", "pk-b"):
            self.server.register_key(pk)
        alloc = self.server.allocate("pk-a", "pk-b")
        chal = self.server.challenge_for(alloc)
        self.server.echo(alloc, "pk-a", chal)
        self.server.echo(alloc, "pk-b", chal)
        c.close_peer("pk-b")  # third party, even though a-b are paired
        assert self.stat(self.server, "close_peer_denied")
        assert self._live_conns("pk-b")
        a.close_peer("pk-b")  # live pair partner: allowed
        assert self.stat(self.server, "close_peer")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self._live_conns("pk-b"):
            time.sleep(0.02)
        assert not self._live_conns("pk-b")


class TestRevokeDisconnects(_Harness):

    def test_unregister_key_evicts_connection_and_state(self):
        self.server = _public_server()
        self.server.register_key("pk-a")
        a = self.client("pk-a")
        b = self.client("pk-b")
        a.send("pk-b", b"path-probe")   # gives b a reverse path to a
        assert self.server.reverse_path_exists("pk-b", "pk-a")
        self.server.unregister_key("pk-a")
        assert self.stat(self.server, "revoked_evictions")
        # live connection is GONE (this was the hole: allocations dropped,
        # connections persisted)
        deadline = time.monotonic() + 5
        live = lambda: [c for c in list(self.server._conns.values())
                        if c.peer_id == "pk-a" and not c.closing]
        while time.monotonic() < deadline and live():
            time.sleep(0.02)
        assert not live(), "unregistered key kept a live connection"
        # peer object + queue evicted; path table cleaned
        assert "pk-a" not in self.server._peers
        assert not self.server.reverse_path_exists("pk-b", "pk-a")
        # the partner learns about it
        assert b.wait_peer_gone(timeout=5) == "pk-a"


def _shr_peer_threads():
    return [t for t in threading.enumerate()
            if t.name == "shr-peer" and t.is_alive()]


class TestPeerBoundsAndGc:

    def test_flood_bounded_by_max_peers_public(self):
        # Public mode keeps DERP default-allow, so bounds — not auth — must
        # cap the invented-dest DoS: hard max_peers cap.
        server = _public_server(max_peers=6,
                                bucket_frames_fps=1e9,
                                bucket_frames_burst=100000,
                                bucket_bytes_bps=100 * 1024 * 1024,
                                bucket_bytes_burst=100 * 1024 * 1024)
        try:
            a = relay.RelayClient(server)
            a.connect("pk-atk")
            try:
                for i in range(60):
                    a.send("pk-flood-%d" % i, b"x", barrier=False)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline \
                        and server.stats["peer_table_full"] < 1:
                    time.sleep(0.02)
                assert server.stats["peer_table_full"] >= 1, \
                    "invented dests grew the peer table past max_peers"
                assert len(server._peers) <= 6
                # still alive for honest traffic (self-send to a known peer)
                a.send("pk-atk", b"relay-alive")
                assert a.wait_payload(timeout=5) == b"relay-alive"
            finally:
                a.close()
        finally:
            server.stop()

    def test_idle_peer_gc_retires_writer(self):
        base = len(_shr_peer_threads())
        server = _public_server(peer_idle_ttl=0.2, peer_gc_interval=0.05)
        try:
            a = relay.RelayClient(server)
            a.connect("pk-a")
            try:
                a.send("pk-ghost", b"queued-for-nobody")
                assert "pk-ghost" in server._peers
                assert len(_shr_peer_threads()) >= base + 1
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline \
                        and server.stats["peer_evictions"] < 1:
                    time.sleep(0.02)
                assert server.stats["peer_evictions"] >= 1
                assert "pk-ghost" not in server._peers
                # the writer thread RETIRED (thread ends; not parked forever)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline \
                        and len(_shr_peer_threads()) > base + 1:
                    time.sleep(0.05)
                assert len(_shr_peer_threads()) <= base + 1
                # the LIVE peer (has a connection) is never evicted
                assert "pk-a" in server._peers
            finally:
                a.close()
        finally:
            server.stop()
