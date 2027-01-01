"""R6.2b (t_6de6296b) — relay tiers B/C wired into the ladder + exit interplay.

Card acceptance rows, all at L1 (real UDP/TCP loopback sockets; the
netns/kernel-WG leg stays with the L2 suites):

  1. direct DROP -> B:  a pair whose direct path goes dark demotes one
     rung at a time and lands on RELAY_UDP while a REAL option-B relay
     carries the pair's bytes through the drop window;
  2. UDP blocked -> C:  a pair on RELAY_UDP whose UDP path dies demotes
     onto RELAY_TLS (option C, S5a framed relay) while a REAL C relay
     delivers; a node that cannot bind B at all (blocked/timeout) simply
     never gets the rung;
  3. relay restart survives: the B relay restarts and traffic resumes
     with no re-grant/re-bind, and the bridge still reports the peer to
     the ladder; the C relay restarts and re-registers clean;
  4. exit over relay: wg-exit0 MTU is 1420-70-8 = 1342 on both B and C
     (1412 direct, None on the stub/BLOCKED rungs), the 70 is the real
     shomescale_relayb.HEADER_LEN, a 1342-byte inner datagram framed by
     B fits the 1420 budget, and diag LABELS the exit path;
  5. spoofed VNI drop: a forged frame at a live B relay serving a
     ladder path is dropped + counted and changes NOTHING — the granted
     exchange still passes byte-identical and the ladder tier/evidence
     are untouched.

Plus: ladder v3 exports (order, aliases, relay-tier set), demotion on
recheck (a B binding that vanishes demotes via the ladder's existing
rung-fallback), relay-first bring-up onto the TLS rung, the
RelayBBridge candidate filter (bound-only, fail-closed without a
control channel), and the peer_contexts(relay_b=...) wiring.
"""

import base64
import os
import select
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import client_path as cp
import shomescale_relay as relayC
import shomescale_relayb as rb
from client_relayb import RelayBBridge

PUB_RAW_A = b"\x11" * 32
PUB_RAW_B = b"\x22" * 32
PUB_A = base64.b64encode(PUB_RAW_A).decode()
PUB_B = base64.b64encode(PUB_RAW_B).decode()
VNI = 0x0A0B0C

LAN_EP = "192.168.35.9:51820"
WAN_EP = "71.1.1.1:40000"
B_EP = "198.51.100.7:45001"          # option B relay endpoint (ladder view)
C_EP = "198.51.100.7:443"            # option C relay endpoint (ladder view)

#: bench timers (like test_nat_path's): production stays module-default.
#: The test clock doubles as the wall clock (wg staleness is wall-based),
#: so a frozen handshake goes stale after handshake_max_age simulated
#: seconds regardless of how fast the test itself runs.
BENCH = dict(probe_interval=1.0, demote_after=3, promote_hold=1.0,
             handshake_max_age=2.0, cooldown=2.0)
WALL_START = 1_700_000_000.0


# ---------------------------------------------------------------------------
# fakes + fixtures
# ---------------------------------------------------------------------------

class FakeWG:
    """Scriptable `wg show` backend (aim-aware enough for these rows)."""

    def __init__(self, pub):
        self.pub = pub
        self.ts = None          # latest-handshake wall ts (None => never)
        self.rx = 0

    def alive(self, wall):
        self.ts = int(wall)
        self.rx += 1000

    def dead(self):
        self.ts = None if self.ts is None else self.ts  # freeze: age grows

    def runner(self, argv):
        assert argv[:3] == ["wg", "show", "wg0"], argv
        what = argv[3] if len(argv) > 3 else ""
        if what == "latest-handshakes":
            line = "%s\t%s" % (self.pub, "none" if self.ts is None else self.ts)
            return 0, line + "\n"
        if what == "transfer":
            return 0, "%s\t%d\t%d\n" % (self.pub, self.rx, self.rx)
        if what == "endpoints":
            return 0, "%s\tnone\n" % self.pub
        return 1, ""


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def pair_ctx(pub=PUB_B, wan=WAN_EP, b=B_EP, tls=C_EP, lan=None):
    """One peer context dict (ladder rungs = the non-None candidates)."""
    return {"name": "b", "pubkey": pub, cp.LAN_DIRECT: lan,
            cp.OBSERVED_DIRECT: wan, cp.RELAY_UDP: b, cp.RELAY_TLS: tls,
            cp.PEER_RELAY: None}


def drive_to(mgr, wg, clock, ticks=12):
    """Tick with healthy evidence until the machine stops climbing."""
    out = []
    for _ in range(ticks):
        wg.alive(clock())
        clock.advance(mgr.probe_interval)
        out.extend(mgr.tick())
    return out


def kill_for(mgr, wg, clock, ticks=None):
    """Freeze evidence (silent path) long enough to stale + demote."""
    out = []
    n = ticks if ticks is not None else mgr.demote_after + 3
    for _ in range(n):
        clock.advance(mgr.probe_interval)
        out.extend(mgr.tick())
    return out


# --- real option-B machinery (mirrors R6.2a's _Pair, ladder-aware) ---------

def _fetch_from(server):
    return lambda vni, my, peer: server.challenge_for(vni, my)


class FakeKernelWG:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def send_for_peer(self, inject_port, payload):
        self.sock.sendto(payload, ("127.0.0.1", inject_port))

    def recv(self, timeout=3.0):
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            raise TimeoutError("no WG datagram within %ss" % timeout)
        return self.sock.recvfrom(rb.HEADER_LEN + rb.MAX_PAYLOAD)[0]

    def close(self):
        self.sock.close()


class RelayBPair:
    """Real B relay + two bound node shims (loopback ephemerals)."""

    def __init__(self, tmp_path=None):
        state = str(tmp_path / "relayb.json") if tmp_path else None
        self.state = state
        self.server = rb.RelayBServer(port=0, state_path=state)
        self.server.start()
        self.addr = (self.server.host, self.server.port)
        self.endpoint = "%s:%d" % self.addr
        self.wg_a, self.wg_b = FakeKernelWG(), FakeKernelWG()
        self.restarted_server = None
        self._start_shims()
        self.server.grant(VNI, PUB_RAW_A, PUB_RAW_B)
        self.a.add_peer(PUB_RAW_B, VNI)
        self.b.add_peer(PUB_RAW_A, VNI)
        assert self.a.bind_peer(PUB_RAW_B), "shim A bind failed"
        assert self.b.bind_peer(PUB_RAW_A), "shim B bind failed"

    def _start_shims(self):
        srv = self.active_server
        self.a = rb.ShimB(self.addr, PUB_RAW_A, _fetch_from(srv),
                          local_wg_port=self.wg_a.port)
        self.b = rb.ShimB(self.addr, PUB_RAW_B, _fetch_from(srv),
                          local_wg_port=self.wg_b.port)

    @property
    def active_server(self):
        return self.restarted_server or self.server

    def restart_server(self):
        """Stop the relay and bring it back on the SAME address/state."""
        self.server.stop()
        if self.restarted_server is not None:
            self.restarted_server.stop()
        self.restarted_server = rb.RelayBServer(host=self.addr[0],
                                                port=self.addr[1],
                                                state_path=self.state)
        self.restarted_server.start()
        # shims keep their underlay socket: bindings were persisted, so
        # forwarding resumes without re-handshake (R6.2a restart semantics)

    def exchange(self, payload=b"\x04\x00\x00\x00wg-shaped", src="a"):
        fwg, shim = (self.wg_a, self.a) if src == "a" else (self.wg_b, self.b)
        peer = PUB_RAW_B if src == "a" else PUB_RAW_A
        other = self.wg_b if src == "a" else self.wg_a
        fwg.send_for_peer(shim.peer_inject_port(peer), payload)
        return other.recv(timeout=3.0)

    def teardown(self):
        for closer in (self.a.close, self.b.close):
            try:
                closer()
            except Exception:
                pass
        for srv in (self.server, self.restarted_server):
            if srv is not None:
                try:
                    srv.stop()
                except Exception:
                    pass
        self.wg_a.close()
        self.wg_b.close()


@pytest.fixture()
def bpair(tmp_path):
    p = RelayBPair(tmp_path)
    yield p
    p.teardown()


# ---------------------------------------------------------------------------
# 0 — ladder v3 exports
# ---------------------------------------------------------------------------

class TestLadderV3Exports:
    def test_order_is_the_card_order(self):
        # R10 (t_622988db): PUBLIC_DIRECT split out of the RELAY_TLS slot
        # (decision t_3c1ed27c D1); RELAY_TLS stays in the order as the
        # reserved Option-C rung (never materialises until t_78be214a).
        assert cp.PATH_ORDER == ("LAN_DIRECT", "OBSERVED_DIRECT",
                                 "PUBLIC_DIRECT", "PEER_RELAY", "RELAY_UDP",
                                 "RELAY_TLS", "BLOCKED")

    def test_v2_names_are_aliases_carrying_new_values(self):
        assert cp.DIRECT_LAN == cp.LAN_DIRECT == "LAN_DIRECT"
        assert cp.DIRECT_WAN == cp.OBSERVED_DIRECT == "OBSERVED_DIRECT"
        assert cp.DERP_RELAY == cp.RELAY_TLS == "RELAY_TLS"

    def test_relay_tier_set(self):
        assert cp.RELAY_TIERS == ("PEER_RELAY", "RELAY_UDP", "RELAY_TLS")


# ---------------------------------------------------------------------------
# 1 — direct DROP -> B
# ---------------------------------------------------------------------------

class TestDirectDropToB:
    def test_pair_demotes_onto_udp_relay_while_b_delivers(self, bpair):
        wg = FakeWG(PUB_B)
        clock = Clock(WALL_START)
        mgr = cp.PathManager(runner=wg.runner, clock=clock, wall=clock,
                             **BENCH)
        mgr.sync([pair_ctx()])
        tr = list(mgr._tracks.values())[0]
        # R1 D2 bring-up: bottom rung first — the always-available TLS
        assert tr.state == cp.RELAY_TLS
        # climb: TLS -> UDP(B) -> OBSERVED_DIRECT on handshake+rx evidence
        drive_to(mgr, wg, clock)
        assert tr.state == cp.OBSERVED_DIRECT, "did not climb to direct"
        # the REAL B path is up right now: exchange proves it before and
        # — the point of the row — DURING the direct drop
        assert bpair.exchange(b"pre-drop") == b"pre-drop"
        wg.dead()
        transitions = kill_for(mgr, wg, clock)
        # one rung per recheck pass: OBSERVED_DIRECT -> RELAY_UDP (not
        # straight to BLOCKED: the B rung is alive and outranks TLS)
        demotes = [t for t in transitions if t["kind"] == "demote"]
        assert [(t["from"], t["to"]) for t in demotes] == \
            [(cp.OBSERVED_DIRECT, cp.RELAY_UDP)], demotes
        assert tr.state == cp.RELAY_UDP
        # through the whole drop window the B relay carries the pair
        assert bpair.exchange(b"through-drop-window") == \
            b"through-drop-window"
        # and the dashboard can SEE it is relayed
        snap = mgr.state_snapshot()["b"]
        assert snap["state"] == cp.RELAY_UDP and snap["relayed"] is True
        assert mgr.path_labels()[PUB_B] == "relay"

    def test_binding_vanishes_on_recheck_demotes_one_rung(self):
        """'Demotion on recheck' via the candidate mapping: a B bind that
        dies (ungrant / expiry / shim gone) simply leaves the mapping and
        the ladder's existing rung-fallback carries the peer down."""
        wg = FakeWG(PUB_B)
        clock = Clock(WALL_START)
        mgr = cp.PathManager(runner=wg.runner, clock=clock, wall=clock,
                             **BENCH)
        mgr.sync([pair_ctx()])
        drive_to(mgr, wg, clock)
        tr = list(mgr._tracks.values())[0]
        # park the peer on RELAY_UDP: drop the direct candidate
        no_wan = pair_ctx(wan=None)
        mgr.sync([no_wan])
        assert tr.state == cp.RELAY_UDP
        # next recheck: the bridge no longer reports this peer (bind lost)
        transitions = mgr.sync([pair_ctx(wan=None, b=None)])
        retier = [t for t in transitions if t["kind"] == "retier"]
        assert [(t["from"], t["to"]) for t in retier] == \
            [(cp.RELAY_UDP, cp.RELAY_TLS)]
        assert tr.state == cp.RELAY_TLS


# ---------------------------------------------------------------------------
# 2 — UDP blocked -> C
# ---------------------------------------------------------------------------

class TestUdpBlockedToC:
    def test_udp_death_demotes_to_tls_while_c_delivers(self):
        # a REAL option-C relay carrying the pair while the ladder walks
        # off the dead UDP rung
        server = relayC.RelayServer(host="127.0.0.1", port=0)
        server.start()
        clients = []
        try:
            ca = relayC.RelayClient(server)
            ca.connect("pk-a")
            cb = relayC.RelayClient(server)
            cb.connect("pk-b")
            clients += [ca, cb]
            assert ca.send("pk-b", b"c-carries") is True
            assert cb.wait_payload(timeout=5) == b"c-carries"

            wg = FakeWG(PUB_B)
            clock = Clock(WALL_START)
            mgr = cp.PathManager(runner=wg.runner, clock=clock,
                                 wall=clock, **BENCH)
            mgr.sync([pair_ctx(wan=None)])   # no direct: UDP -> TLS ladder
            tr = list(mgr._tracks.values())[0]
            assert tr.state == cp.RELAY_TLS
            drive_to(mgr, wg, clock)
            assert tr.state == cp.RELAY_UDP
            wg.dead()                        # UDP blocked mid-session
            transitions = kill_for(mgr, wg, clock)
            demotes = [t for t in transitions if t["kind"] == "demote"]
            assert [(t["from"], t["to"]) for t in demotes] == \
                [(cp.RELAY_UDP, cp.RELAY_TLS)], demotes
            assert tr.state == cp.RELAY_TLS
            snap = mgr.state_snapshot()["b"]
            assert snap["relayed"] is True
        finally:
            for c in clients:
                c.close()
            server.stop()

    def test_blocked_node_never_gets_the_udp_rung(self):
        """A node that cannot bind B (UDP middlebox: no ACK ever) gets a
        bind timeout, is not reported to the ladder, and its contexts
        carry NO RELAY_UDP candidate — the ladder is TLS-only for it."""
        # dead address: nothing ever answers a BIND
        bridge = RelayBBridge("127.0.0.1:1", PUB_RAW_A, 40123,
                              lambda vni, my, peer: b"\x00" * 16)
        try:
            peers = [{"name": "b", "pubkey": PUB_B, "relay_b_vni": VNI}]
            bridge.sync_peers(peers)          # bind times out (0.4s below)
            # R6.2a shim bind default is 5 s; prove the failure PATH, not
            # the timer: state is terminal-refused/pending, endpoint never
            # appears regardless of how long we wait
            assert bridge.ladder_endpoints() == {}
            assert bridge.shim.peer_state(PUB_RAW_B) != "bound"
        finally:
            bridge.close()


# ---------------------------------------------------------------------------
# 3 — relay restart survives
# ---------------------------------------------------------------------------

class TestRelayRestart:
    def test_b_restart_resumes_without_rebind_and_bridge_still_reports(
            self, bpair):
        bridge = RelayBBridge(bpair.endpoint, PUB_RAW_A,
                              bpair.wg_a.port, _fetch_from(bpair.server))
        try:
            bridge.sync_peers([{"name": "b", "pubkey": PUB_B,
                                "relay_b_vni": VNI}])
            # R6.2c: the reported endpoint is the WG endpoint the daemon
            # must apply — the peer's LOOPBACK INJECTION port (aim IS the
            # wg endpoint; the relay address would receive raw WG it
            # cannot parse). Key-set semantics unchanged.
            inj = "127.0.0.1:%d" % bridge.shim.peer_inject_port(PUB_RAW_B)
            assert bridge.ladder_endpoints() == {PUB_B: inj}
            bpair.restart_server()
            # traffic resumes over the persisted bindings, no re-handshake
            assert bpair.exchange(b"after-restart") == b"after-restart"
            # the bridge's peer is still bound => the ladder candidate set
            # (and therefore the ladder SHAPE) is unchanged across restart
            assert bridge.ladder_endpoints() == {PUB_B: inj}
        finally:
            bridge.close()

    def test_c_restart_reregisters_clean(self):
        server = relayC.RelayServer(host="127.0.0.1", port=0)
        server.start()
        c1 = None
        try:
            c1 = relayC.RelayClient(server)
            c1.connect("pk-old")
            server.restart(re_listen=True)   # returns the drain budget
            # D12 drain contract: new sessions are refused until the
            # advertised reconnect delay elapses — honour it, don't fight
            # it, exactly like a client would.
            time.sleep(server.restart_delay_s + 0.15)
            c2 = relayC.RelayClient(server)
            try:
                c2.connect("pk-new")
                c3 = relayC.RelayClient(server)
                try:
                    c3.connect("pk-peer")
                    assert c2.send("pk-peer", b"post-restart") is True
                    assert c3.wait_payload(timeout=5) == b"post-restart"
                finally:
                    c3.close()
            finally:
                c2.close()
        finally:
            if c1 is not None:
                c1.close()
            server.stop()


# ---------------------------------------------------------------------------
# 4 — exit over relay: MTU + diag labelling
# ---------------------------------------------------------------------------

class TestExit0Interplay:
    def test_stated_mtu_arithmetic(self):
        assert cp.EXIT0_HEADER_DROP == rb.HEADER_LEN == 70
        assert cp.EXIT0_MTU_RELAYED == 1420 - 70 - 8 == 1342
        assert cp.exit0_mtu(cp.RELAY_UDP) == 1342
        assert cp.exit0_mtu(cp.RELAY_TLS) == 1342   # one MTU across B/C:
        # a B<->C demotion never changes the overlay MTU (no path-MTU flap)
        assert cp.exit0_mtu(cp.LAN_DIRECT) == 1412
        assert cp.exit0_mtu(cp.OBSERVED_DIRECT) == 1412
        assert cp.exit0_mtu(cp.PEER_RELAY) is None  # stub: no exit interplay
        assert cp.exit0_mtu(cp.BLOCKED) is None

    def test_plan_labels_the_relayed_exit_path(self):
        plan = cp.exit0_plan_for_tier(cp.RELAY_UDP)
        assert plan["iface"] == "wg-exit0"
        assert plan["mtu"] == 1342 and plan["relayed"] is True
        assert "RELAY_UDP" in plan["label"] and "relayed" in plan["label"]
        assert "1420-70-8" in plan["label"]
        assert plan["mss_clamp"] == 1342 - 40   # nft TCPMSS value for relayed exit
        direct = cp.exit0_plan_for_tier(cp.OBSERVED_DIRECT)
        assert direct["relayed"] is False and "1420-8" in direct["label"]
        assert direct["mss_clamp"] == 1412 - 40

    def test_budget_framed_relayed_datagram_fits_the_underlay(self, bpair):
        inner = os.urandom(cp.EXIT0_MTU_RELAYED)
        frame = rb.encode_data_frame(VNI, PUB_RAW_A, PUB_RAW_B, inner)
        # wg-exit0 sized at 1342 => WG emits <=1342 inner => the framed
        # underlay datagram is 1412 <= the 1420 budget: no fragmentation
        assert len(frame) == cp.EXIT0_MTU_RELAYED + rb.HEADER_LEN == 1412
        assert len(frame) <= cp.EXIT0_BASE_MTU
        # and it round-trips the shim byte-identically
        assert bpair.exchange(inner) == inner

    def test_diag_and_snapshot_label_relayed_paths(self):
        snap = {
            "alice": {"state": cp.RELAY_UDP, "aim": cp.RELAY_UDP,
                      "aim_endpoint": B_EP,
                      "ladder": [cp.OBSERVED_DIRECT, cp.RELAY_UDP,
                                 cp.RELAY_TLS],
                      "fails": 0, "cooldown": 60.0, "evidence": {},
                      "last_transition": None},
            "bob": {"state": cp.OBSERVED_DIRECT, "aim": cp.OBSERVED_DIRECT,
                    "aim_endpoint": WAN_EP, "ladder": [cp.OBSERVED_DIRECT],
                    "fails": 0, "cooldown": 60.0, "evidence": {},
                    "last_transition": None},
        }
        text = cp.render_ladder(snap)
        assert "alice: tier=RELAY_UDP" in text
        assert "[relayed]" in text
        assert "exit-via-RELAY_UDP-relayed mtu=1342 (1420-70-8)" in text
        assert "exit-via-OBSERVED_DIRECT mtu=1412 (1420-8)" in text
        # relayed/exit0 ride report_path too (state_snapshot adds them)
        wg = FakeWG(PUB_B)
        clock = Clock(WALL_START)
        mgr = cp.PathManager(runner=wg.runner, clock=clock, wall=clock,
                             **BENCH)
        mgr.sync([pair_ctx(wan=None)])
        d = mgr.state_snapshot()["b"]
        assert d["relayed"] is True
        assert d["exit0"]["mtu"] == 1342


# ---------------------------------------------------------------------------
# 5 — spoofed VNI drop (path-level: the running path is unaffected)
# ---------------------------------------------------------------------------

class TestSpoofedVniAtPathLevel:
    def test_forged_frame_dropped_counted_path_unchanged(self, bpair):
        # establish a live ladder path on RELAY_UDP
        wg = FakeWG(PUB_B)
        clock = Clock(WALL_START)
        mgr = cp.PathManager(runner=wg.runner, clock=clock, wall=clock,
                             **BENCH)
        mgr.sync([pair_ctx(wan=None)])
        drive_to(mgr, wg, clock)
        tr = list(mgr._tracks.values())[0]
        assert tr.state == cp.RELAY_UDP
        before = mgr.state_snapshot()

        # forge: real-looking frame, vni nobody granted
        forged = rb.encode_data_frame(0x00FF00, PUB_RAW_A, PUB_RAW_B,
                                      b"forged-payload")
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.sendto(forged, bpair.addr)
        probe.close()
        # garbage where a header should be
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.sendto(b"\x00" * 40, bpair.addr)
        probe.close()
        time.sleep(0.25)                    # let the relay loop process

        stats = bpair.active_server.stats()
        assert stats.get("spoofed_vni", 0) >= 1, stats
        assert stats.get("spoofed_header", 0) >= 1, stats
        # the granted pair is untouched: byte-identical delivery continues
        assert bpair.exchange(b"still-granted") == b"still-granted"
        # and the ladder path itself moved nowhere
        assert mgr.state_snapshot() == before


# ---------------------------------------------------------------------------
# 6 — bridge -> peer_contexts wiring (candidate provenance)
# ---------------------------------------------------------------------------

class TestBridgeCandidateWiring:
    def test_bound_peer_materialises_the_udp_rung(self, bpair):
        bridge = RelayBBridge(bpair.endpoint, PUB_RAW_A,
                              bpair.wg_a.port, _fetch_from(bpair.server))
        try:
            bridge.sync_peers([{"name": "b", "pubkey": PUB_B,
                                "relay_b_vni": VNI},
                               {"name": "c", "pubkey": PUB_A}])  # no vni
            eps = bridge.ladder_endpoints()
            # R6.2c: value = loopback injection port (see TestRelayRestart)
            inj = "127.0.0.1:%d" % bridge.shim.peer_inject_port(PUB_RAW_B)
            assert eps == {PUB_B: inj}
            peers = [{"name": "b", "pubkey": PUB_B, "endpoint": C_EP,
                      "nat_type": "symmetric"},
                     {"name": "c", "pubkey": PUB_A, "endpoint": C_EP}]
            ctxs = cp.PathManager().peer_contexts(peers, relay_b=eps)
            by_name = {c["name"]: c for c in ctxs}
            assert by_name["b"][cp.RELAY_UDP] == inj
            assert by_name["c"][cp.RELAY_UDP] is None
            # R10 D1: the directory endpoint is the PUBLIC_DIRECT rung;
            # the RELAY_TLS slot stays empty (reserved Option-C).
            assert by_name["b"][cp.PUBLIC_DIRECT] == C_EP
            assert by_name["b"][cp.RELAY_TLS] is None
        finally:
            bridge.close()

    def test_no_control_channel_never_advertises(self):
        """Fail-closed: without the possession proof (challenge fetch via
        the authenticated control channel) a peer is never bound, hence
        never a candidate — even with a live relay and a valid grant."""
        srv = rb.RelayBServer(port=0)
        srv.start()
        try:
            srv.grant(VNI, PUB_RAW_A, PUB_RAW_B)
            bridge = RelayBBridge("%s:%d" % (srv.host, srv.port),
                                  PUB_RAW_A, 41234,
                                  lambda vni, my, peer: None)
            try:
                bridge.sync_peers([{"name": "b", "pubkey": PUB_B,
                                    "relay_b_vni": VNI}])
                assert bridge.ladder_endpoints() == {}
                assert bridge.stats().get("bind_no_control_channel", 0) >= 1
            finally:
                bridge.close()
        finally:
            srv.stop()

    def test_from_config_rejects_unusable_config(self):
        with pytest.raises(ValueError):
            RelayBBridge.from_config({"relay_b": {}}, lambda *a: None)
        with pytest.raises(ValueError):
            RelayBBridge.from_config(
                {"relay_b": {"endpoint": "h:1"}, "pubkey": "not-b64!!"},
                lambda *a: None)
        with pytest.raises(ValueError):
            RelayBBridge.from_config(
                {"relay_b": {"endpoint": "h:1"}, "pubkey": PUB_A},
                lambda *a: None)   # valid pubkey but no listen_port
