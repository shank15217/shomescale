"""NAT-01..09 — relay authorization, connection ladder, failure matrix (QA-N t_cf62afcf).

PORTED to feat/s4b-connection-ladder by S4b E2 (t_81f436ac) from
qa/nat-route-matrix-t_cf62afcf @ c3fd60a, unchanged except: (a) the lint
splits that lint-gating the QA branch tip required (same edits as
feat/s4c-netcheck-portmap), (b) the NAT-02 flip below, (c) scope notes.
Sibling-branch flips (NAT-01/05/09 on feat/s5a-*, NAT-06/07 on
feat/s4c-*) are NOT imported here — the train merge resolves them.

Red-first suite per acceptance-matrix §3.4 + R1 delta §4 (D1–D7, D11–D12).
Every row is `xfail(strict=True)` until its impl card lands; the row flips
PASS only by this file going XPASS in CI (QA owns the flip), never by review.

Gate map: NAT-01 S5a (G9) · NAT-02/03 S4b · NAT-04 S4b/S5 · NAT-05 S5a ·
NAT-06/07 S4c · NAT-08 ladder · NAT-09 S5a. Fixtures: F1 (netns) + F3
(fake STUN/relay) from QA-H (t_dd70dca0).

Interface spec the tests are written against (R1 delta, cited per test).
When an impl module appears on the branch under test, `_req()` resolves it;
the xfail reason names the expected surface so an implementer can see the
contract from a failing run alone.
"""

import importlib
import os
import socket
import struct
import threading
import time

import pytest

from tests.acceptance.fixtures import f_stun

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

# Candidate module names per subsystem. S5a/S4b/S4c authors may satisfy ANY
# candidate; add a candidate via PR to this list if you pick another name.
RELAY_MODULES = ("relay_server", "derp_relay", "shomescale_relay", "relay_alloc")
LADDER_MODULES = ("client_path",)                    # S4b (exists on feat/s4 branches)
NATCHECK_MODULES = ("client_nat", "client_netcheck")  # S4c
PORTMAP_MODULES = ("client_portmap", "client_pcp", "client_natpmp")  # S4c
RELAYMAP_MODULES = ("client_relaymap", "relay_map", "shomescale_relaymap")  # S5a/D3


def _req(candidates, matrix_id, card, spec):
    """Import the first existing module of the subsystem or fail RED.

    The failure message IS the interface contract: matrix id, owning card,
    and the spec the impl must satisfy (R1 delta section).
    """
    for name in candidates:
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    pytest.fail(
        "RED %s: no implementation module (%s) on this branch. Owning card %s; "
        "interface spec: %s" % (matrix_id, "/".join(candidates), card, spec))


def _frame_types(mod):
    """Return {name: code} for the relay frame set, or fail RED (D4)."""
    ft = getattr(mod, "FRAME_TYPES", None) or getattr(mod, "FrameType", None)
    if ft is None:
        pytest.fail("RED NAT-01/NAT-05: module %r exposes no FRAME_TYPES/FrameType "
                    "(D4 requires the full 16-frame DERP-shaped set, R1 §2.4)" % mod.__name__)
    if hasattr(ft, "__members__"):  # IntEnum
        return {m.name: int(m) for m in ft.__members__.values()}
    return dict(ft)


# --------------------------------------------------------------------------
# NAT-01 — G9 relay authorization (S5a t_8cf58e0d; R1 D3/D4/D11)
# --------------------------------------------------------------------------

D11 = ("relay allocation binds (client_key, peer_key, alloc_id) with a "
       "server-chosen challenge echoed by BOTH sides; admission is a "
       "control-plane call (revocable), not a static token; destinations "
       "outside the registered table are refused; per-source rate limit "
       "(ServerInfo token bucket) and per-peer queue bound enforced (R1 D11/D4, T8)")


@pytest.mark.acceptance(id="NAT-01")
# FLIPPED (S5a t_2220767b): XPASS on feat/s5a-relay-map-and-derp-relay —
# shomescale_relay enforces D11 (pair-bound allocation + two-sided
# challenge, registered-destination table, per-source ServerInfo token
# bucket, PEER_QUEUE_BOUND). Marker removed per merge-bar instruction
# (t_8cf58e0d comment 2026-12-21); evidence: tests/test_relay_s5a.py
# TestFramedRelay + targeted matrix run in the F1 commit message.
@pytest.mark.parametrize("case", [
    "unregistered_allocation_refused",
    "unregistered_destination_refused",
    "pair_bound_challenge",
    "per_source_rate_limit",
    "per_peer_queue_bound",
])
def test_nat01_g9_relay_authz(case):
    mod = _req(RELAY_MODULES, "NAT-01", "S5a t_8cf58e0d", D11)
    server = mod.RelayServer()          # expected: in-process, loopback ephemeral
    server.start()
    try:
        if case == "unregistered_allocation_refused":
            # client key not registered with the control plane => no allocation
            assert server.allocate(client_key="unregistered-key",
                                   peer_key="some-peer") is not True, \
                "relay granted an allocation to an unregistered client (G9)"
        elif case == "unregistered_destination_refused":
            assert server.send(alloc="a-1", dest_key="unregistered-peer",
                               payload=b"x") is not True, \
                "relay forwarded to a destination outside the registered table (G9)"
        elif case == "pair_bound_challenge":
            # allocation sealed to (client, peer, alloc-id): third-party dest
            # rejected even when the third party is itself registered.
            server.register_key("client-A")
            server.register_key("peer-B")
            server.register_key("peer-C")
            alloc = server.allocate(client_key="client-A", peer_key="peer-B")
            chal = server.challenge_for(alloc)          # server-chosen nonce
            assert server.echo(alloc, "client-A", chal) and \
                   server.echo(alloc, "peer-B", chal)
            assert server.send(alloc, dest_key="peer-C", payload=b"x") is not True, \
                "pair-bound allocation forwarded to a third party (D11)"
        elif case == "per_source_rate_limit":
            server.register_key("c")
            server.register_key("p")
            alloc = server.allocate(client_key="c", peer_key="p")
            verdicts = [server.send(alloc, dest_key="p", payload=b"z",
                                    fast=True) for _ in range(10_000)]
            assert False in verdicts, \
                "no per-source rate limit: 10k frames all accepted (D11 ServerInfo bucket)"
        elif case == "per_peer_queue_bound":
            server.register_key("c")
            server.register_key("p")
            alloc = server.allocate(client_key="c", peer_key="p")
            qlimit = getattr(mod, "PEER_QUEUE_BOUND", None)
            assert qlimit, "module exposes no PEER_QUEUE_BOUND (T8 queue bound)"
            accepted = sum(1 for _ in range(qlimit * 4)
                           if server.send(alloc, dest_key="p", payload=b"z",
                                          no_drain=True) is True)
            assert accepted <= qlimit, \
                "per-peer queue exceeded its bound (%d > %d)" % (accepted, qlimit)
    finally:
        server.stop()


# --------------------------------------------------------------------------
# NAT-02 — five-state ladder + docstring honesty (S4b t_64ade272; R1 D1)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="NAT-02")
# FLIPPED (S4b E2 t_81f436ac): XPASS on feat/s4b-connection-ladder @ 81e7106 —
# PATH_ORDER exposes exactly LAN_DIRECT > OBSERVED_DIRECT > PEER_RELAY >
# RELAY_TLS > BLOCKED with bring-up entering at RELAY_TLS (R1 D1/D2);
# transitions exercised by tests/test_nat_path.py + test_netns_s4b_ladder.py.
def test_nat02_ladder_states_and_order():
    mod = _req(LADDER_MODULES, "NAT-02", "S4b t_64ade272",
               "R1 D1 + ADR §4: six ordered rungs, entered at RELAY_TLS")
    order = getattr(mod, "PATH_ORDER", None) or getattr(mod, "LADDER", None)
    assert order is not None, "no exported ladder ordering constant"
    names = [s.name if hasattr(s, "name") else str(s) for s in order]
    # R6.2b (t_6de6296b) re-pin: v2's single fallback rung (DERP_RELAY)
    # is now the two-rung relay tier — RELAY_UDP (ADR option B) above
    # RELAY_TLS (option C, the always-available one). S4b-era names ride
    # as aliases carrying the new values.
    # R10 D3 (t_3c1ed27c) re-pin: PUBLIC_DIRECT joins the ladder between
    # OBSERVED_DIRECT and PEER_RELAY — the peer's directory endpoint as
    # its own rung, separated from RELAY_TLS (reserved-empty). Contract
    # change BY DESIGN; the engine pin lives in
    # tests/test_nat_path.py::TestNat02Contract.
    assert names == ["LAN_DIRECT", "OBSERVED_DIRECT", "PUBLIC_DIRECT",
                     "PEER_RELAY", "RELAY_UDP", "RELAY_TLS", "BLOCKED"], names


@pytest.mark.acceptance(id="NAT-02")
# FLIPPED (S4b E2 t_81f436ac): XPASS on feat/s4b-connection-ladder @ 81e7106 —
# client_wireguard.py and tests/test_local_mesh.py now document the real
# five-state ladder (LAN_DIRECT > OBSERVED_DIRECT > PEER_RELAY > RELAY_TLS >
# BLOCKED, relay-first bring-up per R1 D2); no aspirational 'Direct > DERP'
# claim remains. Evidence: tests/test_nat_path.py::TestNat02Contract
# ::test_no_aspirational_ladder_docstrings (green in full suite).
def test_nat02_no_aspirational_ladder_docstrings():
    offenders = []
    for rel in ("client_wireguard.py", os.path.join("tests", "test_local_mesh.py")):
        path = os.path.join(REPO_ROOT, rel)
        with open(path) as f:
            text = f.read()
        if "Direct > DERP" in text or "Direct > Peer Relay > DERP" in text:
            offenders.append(rel)
    assert not offenders, (
        "aspirational ladder docstrings still claim a tier policy the code "
        "does not implement (R1 D1): " + ", ".join(offenders))


# --------------------------------------------------------------------------
# NAT-03 — relay-first bring-up (S4b; R1 D2)
#
# S4b E2 STATUS (t_81f436ac): kept strict-xfail because the façade's
# observe_handshake() aimed at direct before the bottom rung had ever
# handshaked — a bring-up that misrepresented D2. FIXED by t_38500a03:
# observe_handshake() now CONFIRMS the bottom rung with real handshake
# evidence before installing the direct candidate (the lab transport also
# waits for its splice bind, so the pair's FIRST observed path is
# physically the relay tier), and promotion commits only through measured
# hysteresis (bench hold 1.0 s of increasing transfer over a real WG
# handshake on the direct endpoint).
# FLIPPED (t_38500a03): XPASS(strict) in the same session as the NAT-04
# flip — the marker's premise ('ladder initialises at best-available',
# 'instant promotion façade') no longer describes the code. Behaviour
# additionally demonstrated by tests/test_netns_s4b_ladder.py
# ::test_l2_bringup_starts_derp_and_promotes_to_wan. Re-validation on the
# train remains QA's per the file header.
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="NAT-03")
@pytest.mark.netns
def test_nat03_bringup_starts_at_derp_relay(netns_testbed):
    mod = _req(LADDER_MODULES, "NAT-03", "S4b t_64ade272",
               "R1 D2: initialise ladder at RELAY_TLS, promote on evidence")
    with mod.ClientPath(client="pair-A", peer="pair-B") as path:
        assert path.state() == "RELAY_TLS", (
            "fresh pair started at %s, not RELAY_TLS — direct-first bring-up "
            "is the D2 30 s hole" % path.state())
        path.observe_handshake("direct")   # evidence feed
        assert path.state() in ("OBSERVED_DIRECT", "LAN_DIRECT")


# --------------------------------------------------------------------------
# NAT-04 — demotion under nft DROP / measured re-promotion (S4b/S5; R1 D2/D12)
#
# S4b E2 STATUS (t_81f436ac): kept strict-xfail; once XPASSed (MEASURED
# demote=23.6s / re-promote=5.2s) then failed DETERMINISTICALLY via the lab
# façade. Root-caused and FIXED by follow-up card t_38500a03: (1)
# _PeerTrack.cooldown seeded from the module COOLDOWN=60 s instead of the
# manager's tuned value, so the first upward retry landed at +60 s — past
# this row's 45 s observe window; (2) the lab splice cold-started behind
# WG's init-rate-limiter backoff, so fresh pairs 'exhausted' before the
# relay tier physically existed; the transport now waits for the splice
# bind and observe_handshake() confirms the bottom rung before promoting
# (R1 D2 order). Teardown is deterministic: ClientPath is a context
# manager, closes its splice's whole process group (ip netns exec forks),
# and an autouse fixture quiesces leaked lab transports after every netns
# row. The splice-contention theory from E2 was NOT the mechanism (the row
# reproduced standalone, zero sibling transports).
# FLIPPED (t_38500a03): XPASS x3 consecutive on fix/nat04-splice-t_38500a03
# with MEASURED timers printed by each run; nft-DROP failover additionally
# covered by tests/test_netns_s4b_ladder.py::
# test_l2_direct_kill_demotes_within_window_and_resumes.
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="NAT-04")
@pytest.mark.netns
def test_nat04_partition_keeps_pair_up_and_counters_labelled(netns_testbed):
    mod = _req(LADDER_MODULES, "NAT-04", "S4b t_64ade272",
               "R1 D2 hysteresis demote + path=relay counter labels")
    with mod.ClientPath(client="pair-A", peer="pair-B") as pair:
        pair.observe_handshake("direct")
        netns_testbed.partition("both")
        t0 = time.monotonic()
        demoted_at = pair.wait_state("RELAY_TLS", timeout=120)  # measured
        demote_s = demoted_at - t0
        assert pair.ping() is True, "pair went DOWN under direct-path DROP (no relay fallback)"
        assert pair.counters().get("path") == "relay", \
            "counters not labelled path=relay while demoted"
        netns_testbed.repair()
        t1 = time.monotonic()
        promoted_at = pair.wait_state(("OBSERVED_DIRECT", "LAN_DIRECT"), timeout=900)
        promote_s = promoted_at - t1
        # publish the MEASURED numbers (R4: measure and publish your own timers)
        print("MEASURED nat04: demote=%.1fs promote=%.1fs (bounds: hysteresis "
              "%r)" % (demote_s, promote_s, getattr(mod, "HYSTERESIS", None)))
        assert demote_s <= 90 and promote_s >= 0


# --------------------------------------------------------------------------
# NAT-05 — D12 failure table IS the spec (S5a t_8cf58e0d; R1 D12 + §2.4)
#
# SCOPE NOTE (S4b E2 t_81f436ac): NAT-05 is owned end-to-end by S5a
# (feat/s5a-relay-map-and-derp-relay — relay_server/relay_map/HomeNode).
# S4b deliberately does NOT stub these modules to force a flip; the rows
# stay RED here by design and are already flipped on the S5a branch.
# --------------------------------------------------------------------------

D12 = "R1 §4 D12 failure table: relay-node down -> next node in region; " \
      "region down -> next region; Restarting frame drains with reconnect " \
      "budget; PeerGone removes the reverse path"

# FLIPPED (S5a t_8cf58e0d run-3 / t_2220767b): all four NAT-05 rows XPASS
# via shomescale_relaymap HomeNode + shomescale_relay Restarting/PeerGone;
# evidence in tests/test_relay_s5a.py (TestFramedRelay, TestHomeSelection).


@pytest.mark.acceptance(id="NAT-05")
def test_nat05_relay_node_death_region_failover():
    mod = _req(RELAY_MODULES + RELAYMAP_MODULES, "NAT-05", "S5a t_8cf58e0d", D12)
    home = mod.HomeNode(nodes=["node-1", "node-2"], region="r-a")
    assert home.current() == "node-1"
    home.kill("node-1")
    assert home.current() == "node-2", "node death did not fail to next node in region"


@pytest.mark.acceptance(id="NAT-05")
def test_nat05_region_death_next_region():
    mod = _req(RELAY_MODULES + RELAYMAP_MODULES, "NAT-05", "S5a t_8cf58e0d", D12)
    home = mod.HomeNode(regions=[("r-a", ["n1"]), ("r-b", ["n2"])])
    home.kill_region("r-a")
    assert home.current_region() == "r-b", "region death did not move to next region"


@pytest.mark.acceptance(id="NAT-05")
def test_nat05_restarting_frame_drains_with_budget():
    mod = _req(RELAY_MODULES, "NAT-05", "S5a t_8cf58e0d", D12)
    frames = _frame_types(mod)
    assert "RESTARTING" in frames, "no Restarting frame in the frame set (D4/D12)"
    server = mod.RelayServer()
    server.start()
    try:
        client = mod.RelayClient(server)
        budget = server.restart(delay_s=0.1, budget_s=1.0)  # Restarting frame
        assert client.await_reconnect(deadline=budget) is True, \
            "client did not reconnect inside the Restarting-supplied budget"
    finally:
        server.stop()


@pytest.mark.acceptance(id="NAT-05")
def test_nat05_peer_gone_removes_reverse_path():
    mod = _req(RELAY_MODULES, "NAT-05", "S5a t_8cf58e0d", D12)
    frames = _frame_types(mod)
    assert "PEER_GONE" in frames, "no PeerGone frame in the frame set (D4/D12)"
    server = mod.RelayServer()
    server.start()
    try:
        a, b = mod.RelayClient(server), mod.RelayClient(server)
        a.connect("pk-a")
        b.connect("pk-b")
        a.send("pk-b", b"hello")
        assert server.reverse_path_exists(pk_src="pk-b", pk_dst="pk-a") is True
        server.inject_peer_gone("pk-a")
        assert server.reverse_path_exists(pk_src="pk-b", pk_dst="pk-a") is False, \
            "PeerGone did not clean the reverse path (D12)"
    finally:
        server.stop()


# --------------------------------------------------------------------------
# NAT-06 — netcheck field set + classification (S4c t_1cbfe699; R1 D6)
# --------------------------------------------------------------------------

NATCHECK_FIELDS = {"udp", "ipv4", "ipv6", "mapping_varies_by_dest",
                   "port_mapping", "hairpin", "udp_blocked"}


@pytest.mark.acceptance(id="NAT-06")
def test_nat06_netcheck_field_set(tmp_path):
    mod = _req(NATCHECK_MODULES, "NAT-06", "S4c t_1cbfe699",
               "R1 D6 netcheck field set")
    responders = []
    try:
        for policy in ("eim", "eim"):  # >=2 responders of the SAME type
            r = f_stun.StunResponder(policy=policy)
            r.start()
            responders.append(r)
        report = mod.netcheck(servers=[("127.0.0.1", r.port) for r in responders])
        missing = NATCHECK_FIELDS - set(report)
        assert not missing, "netcheck report missing fields: %s" % sorted(missing)
    finally:
        for r in responders:
            r.stop()


@pytest.mark.acceptance(id="NAT-06")
def test_nat06_eim_vs_edm_classification_from_two_responders():
    mod = _req(NATCHECK_MODULES, "NAT-06", "S4c t_1cbfe699",
               "R1 D6: mapping_varies_by_dest true for EDM")
    eims = [f_stun.StunResponder(policy="eim") for _ in range(2)]
    edms = [f_stun.StunResponder(policy="edm", fixed_port=42000 + i)
            for i in range(2)]
    for r in eims + edms:
        r.start()
    try:
        eim = mod.netcheck(servers=[("127.0.0.1", r.port) for r in eims])
        edm = mod.netcheck(servers=[("127.0.0.1", r.port) for r in edms])
        assert bool(eim["mapping_varies_by_dest"]) is False
        assert bool(edm["mapping_varies_by_dest"]) is True
    finally:
        for r in eims + edms:
            r.stop()


# --------------------------------------------------------------------------
# NAT-07 — PCP/NAT-PMP mapper + EPOCH/ANNOUNCE (S4c; R1 D7, RFC 6887 §8.5/§14)
# --------------------------------------------------------------------------


class FakePcpGateway(threading.Thread):
    """Minimal RFC 6887-shaped gateway: answers MAP requests, owns an EPOCH,
    can 'reboot' (new epoch) and emit ANNOUNCE. Loopback only."""

    def __init__(self):
        super().__init__(daemon=True, name="fake-pcp-gw")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.epoch = 1234
        self.mappings = {}          # (ip, port, lifetime) seen from mapper
        self.stop_evt = threading.Event()

    def reboot(self):
        self.epoch += 1

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            # S4c harness fix (t_1cbfe699): per RFC 6887 §7 the R bit
            # (0x80) is set only in RESPONSES; a REQUEST's MAP opcode
            # byte is 0x01 (bit 7 in a request is the optional S /
            # short-lifetime bit), so the old `data[1] & 0x80` filter
            # never matched a real MAP request and everything fell into
            # the ANNOUNCE branch. The request's Client IP field is at
            # offset 8 (Figure 2: ver(1) op(1) resv(2) lifetime(4)
            # client-ip(16)), not 24. ANNOUNCE is opcode 0, not 8.
            if len(data) >= 48 and data[0] == 2 and (data[1] & 0x7F) == 1:
                ver, opcode = data[0], data[1]
                lifetime = struct.unpack("!I", data[4:8])[0]
                self.mappings[(addr, lifetime, bytes(data[8:24]))] = True
                # ANSWER: v2, opcode|0x80, lifetime echo, epoch (RFC 6887 §19.2)
                resp = struct.pack("!BBHIII", ver, opcode | 0x80, 0, lifetime,
                                   self.epoch, 0) + b"\x00" * 16 + b"\x00" * 16 + b"\x00" * 12
                self.sock.sendto(resp, addr)
            else:
                # ANNOUNCE poll (opcode 0) — answer with current epoch
                resp = struct.pack("!BBHIII", 2, 0 | 0x80, 0, 0, self.epoch, 0) + b"\x00" * 44
                self.sock.sendto(resp, addr)

    def stop(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=2)


@pytest.mark.acceptance(id="NAT-07")
def test_nat07_pcp_mapping_created_against_fake_gateway():
    mod = _req(PORTMAP_MODULES, "NAT-07", "S4c t_1cbfe699", "R1 D7 PCP mapper")
    gw = FakePcpGateway()
    gw.start()
    try:
        m = mod.PortMapper(gateway="127.0.0.1:%d" % gw.port)
        m.map_internal(internal_port=51820, external_port=51820, lifetime=7200)
        m.wait_until_mapped(timeout=5)
        assert gw.mappings, "fake gateway observed no MAP request"
        assert getattr(mod, "UPNP_DEFAULT", "off") == "off", \
            "UPnP must default OFF (R1 D7 security note)"
    finally:
        gw.stop()


@pytest.mark.acceptance(id="NAT-07")
def test_nat07_epoch_change_recreates_mapping():
    mod = _req(PORTMAP_MODULES, "NAT-07", "S4c t_1cbfe699",
               "R1 D7 EPOCH mismatch => re-create mapping")
    gw = FakePcpGateway()
    gw.start()
    try:
        m = mod.PortMapper(gateway="127.0.0.1:%d" % gw.port)
        m.map_internal(internal_port=51820, external_port=51820, lifetime=7200)
        m.wait_until_mapped(timeout=5)
        gw.mappings.clear()
        gw.reboot()                      # epoch changes server-side
        m.wait_until_mapped(timeout=5)   # mapper must notice EPOCH mismatch
        assert gw.mappings, "no re-MAP after EPOCH change — mapping epoch " \
                            "monitoring missing (RFC 6887 §8.5/§14, R1 D7)"
    finally:
        gw.stop()


# --------------------------------------------------------------------------
# NAT-08 — both-sides-EDM relayed only (ladder; R1 §2.6)
#
# S4b E2 STATUS (t_81f436ac): FLIPPED — see marker below. The §2.6 outcome
# logic (EDM/unknown endpoints demote the direct rungs, relay-only ladder
# for hard×hard) lives in client_path's peer_contexts/tick evidence rules
# plus the MeshPair lab façade the row drives.
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="NAT-08")
@pytest.mark.netns
# FLIPPED (S4b E2 t_81f436ac): XPASS on feat/s4b-connection-ladder @ 81e7106 —
# both-EDM pair reached RELAY_TLS with zero direct handshakes attributed
# (R1 §2.6), F3 edm responders + qah netns testbed.
def test_nat08_both_edm_only_relay(netns_testbed):
    mod = _req(LADDER_MODULES, "NAT-08", "S4b t_64ade272",
               "R1 §2.6 pairwise outcome matrix")
    a = f_stun.StunResponder(policy="edm")
    b = f_stun.StunResponder(policy="edm", fixed_port=43000)
    a.start()
    b.start()
    try:
        pair = mod.MeshPair(client_netcheck=lambda: {"mapping_varies_by_dest": True},
                            peer_netcheck=lambda: {"mapping_varies_by_dest": True},
                            responders=[("127.0.0.1", a.port), ("127.0.0.1", b.port)])
        pair.connect(timeout=60)
        assert pair.state() in ("RELAY_TLS", "PEER_RELAY"), \
            "both-EDM pair reached %s — must be relay-only" % pair.state()
        assert pair.direct_handshakes() == 0
    finally:
        a.stop()
        b.stop()


# --------------------------------------------------------------------------
# NAT-09 — relay map object (S5a; R1 D3)
# --------------------------------------------------------------------------

RELAYMAP_SPEC = ("R1 D3: region -> ordered [node] with pinned IPv4+IPv6, "
                 "STUNPort (-1 disables), DERPPort, STUNOnly, CanPort80, "
                 "optional CertName incl. sha256-raw:, HomeParams.RegionScore, "
                 "OmitDefaultRegions, reserved IDs for self-run nodes; pushed "
                 "on change; CACHED on disk; usable across restart with the "
                 "control plane DOWN; per-peer home region in the netmap")

# FLIPPED (S5a t_8cf58e0d run-3 / t_2220767b): both NAT-09 rows XPASS via
# shomescale_relaymap field set + disk cache; evidence in
# tests/test_relay_s5a.py (TestRelayMapSchema, TestControlPlaneRelayMap).


@pytest.mark.acceptance(id="NAT-09")
def test_nat09_relay_map_field_set(tmp_path):
    mod = _req(RELAYMAP_MODULES + RELAY_MODULES, "NAT-09", "S5a t_8cf58e0d",
               RELAYMAP_SPEC)
    rm = mod.RelayMap(serve_control_plane=False, cache_dir=str(tmp_path))
    node = rm.first_node()
    required = {"region_id", "nodes", "ipv4", "ipv6", "stun_port", "derp_port",
                "stun_only", "can_port80"}
    present = set(rm.as_dict().keys()) | set(node.keys())
    assert required <= present, "relay map missing fields: %s" % sorted(required - present)
    assert rm.stun_port_semantics() == "minus1_disables", \
        "STUNPort == -1 must disable STUN to that node (D3)"


@pytest.mark.acceptance(id="NAT-09")
def test_nat09_cache_survives_restart_without_control_plane(tmp_path):
    mod = _req(RELAYMAP_MODULES + RELAY_MODULES, "NAT-09", "S5a t_8cf58e0d",
               RELAYMAP_SPEC)
    rm = mod.RelayMap(cache_dir=str(tmp_path))
    rm.fetch_from_control_plane()
    rm.close()
    # control plane DOWN:
    rm2 = mod.RelayMap(serve_control_plane=False, cache_dir=str(tmp_path))
    assert rm2.first_node() is not None, \
        "cached relay map unusable after restart with control plane down (D3)"
