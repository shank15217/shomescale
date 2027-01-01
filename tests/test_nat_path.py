"""shomescale S4b tests: five-state connection ladder (matrix, soak, evidence).

Real wg output formats are fed through an injected runner; time is
injected; 1 h soaks run in simulated seconds. The fake is *aim-aware*:
evidence (handshake freshness, rx growth) only appears while the peer is
aimed at a path the fake network can actually deliver on — modelling that
one WG peer has exactly one endpoint at a time.

Coverage (card acceptance 1): every (from -> to) pair over the full ladder
is asserted EITHER as occurring only with sufficient evidence, or as never
occurring (the denied half of the matrix); flapping suppression is asserted
over simulated 1 h runs; bring-up is LOCAL-FIRST (R10 D1, inverting the
v1.0.0 relay-first pin); PUBLIC_DIRECT is the peer's directory endpoint
rung and RELAY_TLS is the reserved-empty Option-C slot (R10 D1); direct
always outranks relay (R1 D1); the QA-N NAT-02 interface contract
(PATH_ORDER export and docstring honesty) is enforced here so those rows
flip XPASS on this branch.
"""

import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import (PathManager, PATH_ORDER, HYSTERESIS, BLOCKED,
                         COOLDOWN, COOLDOWN_CAP, DEMOTE_AFTER, DEMOTE_WINDOW,
                         RELAY_TLS, LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT,
                         HANDSHAKE_MAX_AGE,
                         PEER_RELAY, PROBE_INTERVAL, PROMOTE_HOLD,
                         parse_endpoints, parse_latest_handshakes,
                         parse_transfer, render_ladder)

PUB = "abcd1234pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYpUB="
LAN_EP = "192.168.35.9:51820"
WAN_EP = "71.1.1.1:40000"
PR_EP = "198.51.100.9:45000"
REL_EP = "198.51.100.2:51820"

ALL_ALIVE = {LAN_EP, WAN_EP, PR_EP, REL_EP}


class FakeWG:
    """Scriptable `wg show` backend (argv: wg show <iface> <what>)."""

    def __init__(self):
        self.handshake = {}     # pubkey -> ts | None
        self.transfer = {}      # pubkey -> (rx, tx)
        self.endpoint = {}      # pubkey -> "ip:port" | None

    def runner(self, argv):
        assert argv[:3] == ["wg", "show", "wg0"], argv
        what = argv[3] if len(argv) > 3 else ""
        if what == "latest-handshakes":
            lines = ["%s\t%s" % (k, "none" if v is None else v)
                     for k, v in self.handshake.items()]
        elif what == "transfer":
            lines = ["%s\t%d\t%d" % (k, v[0], v[1])
                     for k, v in self.transfer.items()]
        elif what == "endpoints":
            lines = ["%s\t%s" % (k, "none" if v is None else v)
                     for k, v in self.endpoint.items()]
        else:
            return 1, ""
        return 0, "\n".join(lines) + ("\n" if lines else "")


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def full_ctx(name="b", lan=LAN_EP, wan=WAN_EP, relay=REL_EP, peer=PR_EP):
    """One peer with ALL FOUR candidate rungs (the peer_relay flag must be
    on for the PEER_RELAY rung to materialise)."""
    return [{"name": name, "pubkey": PUB, "endpoint": relay,
             "local_endpoint": lan, "observed_endpoint": wan,
             "peer_relay_endpoint": peer, "nat_type": "eim"}]


def ctx(**kw):
    """S4-era default: observed + control-plane endpoint candidates."""
    base = {"name": "b", "pubkey": PUB, "endpoint": REL_EP,
            "observed_endpoint": WAN_EP, "nat_type": "eim"}
    base.update(kw)
    return [base]


def mgr(wg, clock, **kw):
    return PathManager(runner=wg.runner, clock=clock, wall=clock, **kw)


def add_lan(pm):
    """Re-sync the same peer WITH the local candidates provable (a newer
    get_peers payload / local context known): adds the LAN rung WITHOUT a
    state change (R10: candidates never reset a settled peer)."""
    contexts = pm.peer_contexts(full_ctx(), my_nat="eim",
                                exclude_name="me", peer_relay=True,
                                local_subnet="192.168.35.0/24",
                                local_ip="192.168.35.5")
    out = pm.sync(contexts)
    pm.take_transitions()
    return contexts, out


def sync_full(pm, lan_ctx=False):
    """Sync a full-ladder peer (relay flag ON) and drain any bring-up events.

    R10: the default sync carries NO local context, so the ladder is
    [OBSERVED, PUBLIC, PEER_RELAY] and bring-up starts at the BOTTOM rung
    — the classic climb scenarios stay meaningful. With lan_ctx=True the
    LAN candidates are provable and bring-up is LOCAL-FIRST (R10 D1): the
    peer starts AT the top rung."""
    kw = {}
    if lan_ctx:
        kw = dict(local_subnet="192.168.35.0/24", local_ip="192.168.35.5")
    contexts = pm.peer_contexts(full_ctx(), my_nat="eim",
                                exclude_name="me", peer_relay=True, **kw)
    pm.sync(contexts)
    pm.take_transitions()
    return contexts


def feed(wg, pm, clock, alive):
    """Advance evidence per the machine's current aim: a fresh handshake
    and growing rx only when the aimed endpoint is in ``alive``.

    The kernel's observed endpoint follows REAL authenticated traffic
    (roaming), so a dead aim leaves it at the last live leg — that is
    exactly the cross-leg evidence the machine's endpoint gate must catch
    (R6.2c / D8b1). Pre-R10 the fake stamped the endpoint blindly and no
    test could see the difference; with LAN's 0 s promote hold it is the
    difference between an honest fake and a gullible one.
    """
    aim = pm.aims().get("b")
    if aim in alive:
        wg.endpoint[PUB] = aim
        wg.handshake[PUB] = int(clock.t)   # real wg prints integer unix ts
        rx = wg.transfer.get(PUB, (0, 0))[0] + 37
        wg.transfer[PUB] = (rx, rx)
    # dead aim: fields frozen — handshake ages out, rx flat, endpoint
    # stays where the last real packet arrived


def drive(wg, pm, clock, alive, events, seconds=10, ticks=1):
    for _ in range(ticks):
        clock.advance(seconds)
        feed(wg, pm, clock, alive)
        events.extend(pm.tick())


# The complete allowed transition matrix over a peer whose ladder contains
# all four materialisable rungs (adjacency is *ladder* adjacency;
# exhausted/recover only ever involve the bottom rung, PEER_RELAY — the
# R10 order puts the direct rungs above the relay stubs). LAN bring-up /
# demote / single-rung exhaustion are covered by TestBringup and
# tests/test_path_engine_r10.py; RELAY_UDP/RELAY_TLS never materialise in
# these scenarios (reserved slots), so their pairs sit on the denied side
# of the partition by construction.
ALLOWED_PAIRS = {
    (PEER_RELAY, PUBLIC_DIRECT),   # promote
    (PUBLIC_DIRECT, OBSERVED_DIRECT),   # promote
    (OBSERVED_DIRECT, LAN_DIRECT),   # promote
    (OBSERVED_DIRECT, PUBLIC_DIRECT),   # demote
    (PUBLIC_DIRECT, PEER_RELAY),   # demote
    (LAN_DIRECT, OBSERVED_DIRECT),   # demote
    (PEER_RELAY, BLOCKED),      # exhausted (bottom rung dead)
    (BLOCKED, PEER_RELAY),      # recover (bottom rung alive again)
}


# ---------------------------------------------------------------------------
# QA-N NAT-02 interface contract (ported from qa/nat-route-matrix-t_cf62afcf;
# that branch's strict-xfail rows must flip XPASS on this branch)
# ---------------------------------------------------------------------------

class TestNat02Contract:
    def test_ladder_states_and_order(self):
        names = [s.name if hasattr(s, "name") else str(s) for s in PATH_ORDER]
        assert names == ["LAN_DIRECT", "OBSERVED_DIRECT", "PUBLIC_DIRECT",
                         "PEER_RELAY", "RELAY_UDP", "RELAY_TLS",
                         "BLOCKED"], names

    def test_no_aspirational_ladder_docstrings(self):
        repo_root = os.path.join(os.path.dirname(__file__), "..")
        offenders = []
        for rel in ("client_wireguard.py",
                    os.path.join("tests", "test_local_mesh.py")):
            with open(os.path.join(repo_root, rel)) as f:
                text = f.read()
            if "Direct > DERP" in text or "Direct > Peer Relay > DERP" in text:
                offenders.append(rel)
        assert not offenders, (
            "aspirational ladder docstrings still claim a tier policy the "
            "code does not implement (R1 D1): " + ", ".join(offenders))

    def test_hysteresis_constants_are_explicit(self):
        # scope 3: thresholds exist as named constants and match HYSTERESIS
        assert (PROBE_INTERVAL, DEMOTE_AFTER, PROMOTE_HOLD) == (10.0, 3, 300.0)
        assert (COOLDOWN, COOLDOWN_CAP, HANDSHAKE_MAX_AGE) == (60.0, 900.0, 270.0)
        assert DEMOTE_WINDOW == HANDSHAKE_MAX_AGE + DEMOTE_AFTER * PROBE_INTERVAL
        assert HYSTERESIS["demote_window"] == DEMOTE_WINDOW
        for key in ("probe_interval", "demote_after", "promote_hold",
                    "cooldown", "cooldown_cap", "handshake_max_age"):
            assert key in HYSTERESIS


class TestParsers:
    def test_latest_handshakes_real_format(self):
        text = ("%s\t1797000000\nffff...\tnone\nbad...\tnotanumber\n" % PUB)
        d = parse_latest_handshakes(text)
        assert d[PUB] == 1797000000
        assert d["ffff..."] is None
        assert "bad..." not in d

    def test_transfer_real_format(self):
        d = parse_transfer("%s\t1234\t5678\n" % PUB)
        assert d[PUB] == (1234, 5678)

    def test_endpoints_real_format(self):
        d = parse_endpoints("%s\t71.1.1.1:40000\nffff...\tnone\n" % PUB)
        assert d[PUB] == "71.1.1.1:40000"
        assert d["ffff..."] is None


# ---------------------------------------------------------------------------
# Bring-up (R1 D2): the FIRST observed path is RELAY_TLS, never the top of
# the ladder, and never BLOCKED for a pair that has any endpoint.
# ---------------------------------------------------------------------------

class TestBringup:
    def test_fresh_peer_starts_at_lan_first_when_candidates(self):
        # R10 D1 INVERTS the v1.0.0 "starts at RELAY_TLS" pin (decision 2:
        # invert, do not delete): with directory-advertised local
        # candidates a fresh peer comes up on LAN_DIRECT immediately —
        # the home case is the common case, and a dead LAN now costs one
        # bounded ~20-40 s detour (R0 in test_path_engine_r10) instead of
        # the v1.0.0 permanent pin.
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        sync_full(pm, lan_ctx=True)
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == LAN_DIRECT
        assert snap["aim"] == LAN_DIRECT
        assert snap["aim_endpoint"] == LAN_EP
        assert snap["ladder"] == [LAN_DIRECT, OBSERVED_DIRECT,
                                  PUBLIC_DIRECT, PEER_RELAY]
        assert snap["evidence"]["assumed"] is True  # believed, not yet seen

    def test_no_local_candidates_starts_at_lowest_available(self):
        # Without provable LAN candidates the historical rule stands: the
        # peer's own lowest rung. RELAY_TLS can never BE that bottom any
        # more — peer_contexts never materialises the reserved slot.
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        sync_full(pm)
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == PEER_RELAY
        assert snap["aim_endpoint"] == PR_EP
        assert snap["ladder"] == [OBSERVED_DIRECT, PUBLIC_DIRECT, PEER_RELAY]

    def test_reserved_relay_tls_never_materialises(self):
        # R10 D1: the directory endpoint is PUBLIC_DIRECT; the RELAY_TLS
        # slot stays empty until the real Option-C client (t_78be214a)
        # lands. A full candidate set therefore grows NO relay rung.
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        contexts = pm.peer_contexts(full_ctx(), my_nat="eim",
                                    exclude_name="me", peer_relay=True)
        assert contexts[0][RELAY_TLS] is None
        assert contexts[0]["PUBLIC_DIRECT"] == REL_EP
        pm.sync(contexts)
        assert RELAY_TLS not in pm.state_snapshot()["b"]["ladder"]

    def test_derp_absent_starts_at_lowest_available(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(pm.peer_contexts(ctx(endpoint=None), my_nat="eim",
                                 exclude_name="me"))
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == OBSERVED_DIRECT          # bottom of its own ladder
        assert snap["aim_endpoint"] == WAN_EP

    def test_no_endpoint_at_all_is_blocked_from_birth(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(pm.peer_contexts(ctx(endpoint=None, observed_endpoint=None),
                                 my_nat="eim", exclude_name="me"))
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == BLOCKED
        assert snap["ladder"] == []

    def test_peer_relay_rung_only_with_flag(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        # flag OFF: the peer_relay_endpoint is ignored entirely
        pm.sync(pm.peer_contexts(full_ctx(), my_nat="eim", exclude_name="me"))
        assert PEER_RELAY not in pm.state_snapshot()["b"]["ladder"]
        # flag ON but no endpoint supplied: still no rung
        pm2 = mgr(FakeWG(), clock)
        p = full_ctx()
        p[0].pop("peer_relay_endpoint")
        pm2.sync(pm2.peer_contexts(p, my_nat="eim", exclude_name="me",
                                   peer_relay=True))
        assert PEER_RELAY not in pm2.state_snapshot()["b"]["ladder"]

    def test_direct_wan_requires_both_eim(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        p = ctx(nat_type="edm")
        ctxs = pm.peer_contexts(p, my_nat="eim", exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] is None
        p[0]["nat_type"] = "eim"
        ctxs = pm.peer_contexts(p, my_nat="eim", exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] == WAN_EP
        ctxs = pm.peer_contexts(ctx(nat_type="eim"), my_nat="unknown",
                                exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] is None

    def test_lan_candidates_need_no_same_subnet_gate(self):
        # R10 D2 INVERTS the same-subnet gate: same_subnet is a RANKING
        # hint now (lan_same_subnet before lan_routed); routed-local private
        # candidates are legitimate LAN_DIRECT rungs committed by WG
        # handshake evidence (AC4). The aim guard is the filter instead:
        # own IP and the default gateway are never candidates.
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock)
        contexts = pm.peer_contexts(
            full_ctx(), local_subnet="192.168.35.0/24", local_ip="192.168.35.5",
            my_nat="eim", exclude_name="me", peer_relay=True,
            gateway_ip="192.168.35.1")
        assert contexts[0][LAN_DIRECT] == [LAN_EP]
        assert contexts[0]["lan_sub_labels"][LAN_EP] == "lan_same_subnet"
        contexts = pm.peer_contexts(
            full_ctx(), local_subnet="10.0.0.0/24", local_ip="10.0.0.5",
            my_nat="eim", exclude_name="me", peer_relay=True,
            gateway_ip="10.0.0.1")
        assert contexts[0][LAN_DIRECT] == [LAN_EP]      # routed-local counts
        assert contexts[0]["lan_sub_labels"][LAN_EP] == "lan_routed"
        # the aim guard still refuses to point WG at our own address
        contexts = pm.peer_contexts(
            full_ctx(lan="10.0.0.5:51820"), local_subnet="10.0.0.0/24",
            local_ip="10.0.0.5", my_nat="eim", exclude_name="me",
            peer_relay=True, gateway_ip="10.0.0.1")
        assert contexts[0][LAN_DIRECT] is None


# ---------------------------------------------------------------------------
# Promotion: one rung per 3-probe window, gated on handshake + hold, never
# skipping a rung of the peer's own ladder (R1 D1 absolute ranking).
# ---------------------------------------------------------------------------

FAST = dict(probe_interval=10.0, promote_hold=30.0, cooldown=10.0,
            handshake_max_age=25.0, demote_after=3)


class TestPromotion:
    def _full(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm)
        return wg, clock, pm

    def test_climbs_ladder_rung_by_rung(self):
        wg, clock, pm = self._full()
        events = []
        # bottom up: PEER_RELAY -> PUBLIC_DIRECT -> OBSERVED_DIRECT, one
        # rung per window, each commit gated on its own endpoint evidence
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=40)
        # the LAN candidate appears in a newer payload (mid-session
        # advertisement — the R10 common case after a peer restarts)
        add_lan(pm)
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=50)
        states = [(t["from"], t["to"], t["kind"]) for t in events
                  if t["from"] != t["to"]]
        assert states == [
            (PEER_RELAY, PUBLIC_DIRECT, "promote"),
            (PUBLIC_DIRECT, OBSERVED_DIRECT, "promote"),
            (OBSERVED_DIRECT, LAN_DIRECT, "promote"),   # hold 0 s on LAN
        ]
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        assert pm.aims() == {"b": LAN_EP}

    def test_promotion_never_commits_without_that_rungs_evidence(self):
        # R11 renamed (was test_promotion_never_skips_a_rung): PROBING may
        # skip a condemned rung, but every promote event still moves one
        # ladder step AND commits only on that rung's own attributed
        # handshake (see tests/test_relay_recovery_r11.py for the skip +
        # evidence-bound rows).
        wg, clock, pm = self._full()
        events = []
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=90)
        ladder = [LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT, PEER_RELAY]
        for t in events:
            if t["kind"] == "promote":
                assert ladder.index(t["from"]) - ladder.index(t["to"]) == 1

    def test_direct_outranks_worse_even_when_established_first(self):
        # Worse path established FIRST (WAN candidate absent), then the
        # better candidate APPEARS: the machine must walk up to it.
        wg, clock, pm = self._full()
        events = []
        # no LAN either: start on DERP, climb to PEER only
        contexts = pm.peer_contexts(
            full_ctx(lan=None), my_nat="eim", exclude_name="me",
            peer_relay=True)
        pm.sync(contexts)
        drive(wg, pm, clock, {PR_EP, REL_EP}, events, ticks=40)
        # climbed from the bottom rung to the top of what was ALIVE then
        assert pm.state_snapshot()["b"]["state"] == PUBLIC_DIRECT
        # the LAN + WAN candidates appear in a later get_peers payload:
        contexts = pm.peer_contexts(
            full_ctx(), local_subnet="192.168.35.0/24", local_ip="192.168.35.5",
            my_nat="eim", exclude_name="me", peer_relay=True)
        retier = pm.sync(contexts)
        assert retier == []      # adding rungs is not a state change
        assert pm.state_snapshot()["b"]["state"] == PUBLIC_DIRECT  # not reset
        events.clear()
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=30)
        promotes = [(t["from"], t["to"]) for t in events
                    if t["kind"] == "promote"]
        assert (PUBLIC_DIRECT, OBSERVED_DIRECT) in promotes
        assert (PEER_RELAY, OBSERVED_DIRECT) not in promotes   # no skip
        assert pm.state_snapshot()["b"]["state"] in (OBSERVED_DIRECT, LAN_DIRECT)

    def test_dead_lower_rung_never_demotes_better_settled_state(self):
        # Dead RELAY/PEER rungs are not evidence against a settled
        # DIRECT aim (unit mirror of AC4 "no gratuitous demotion").
        wg, clock, pm = self._full()
        events = []
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=40)
        state = pm.state_snapshot()["b"]["state"]
        assert state in (OBSERVED_DIRECT, LAN_DIRECT)
        pm.take_transitions()
        # relay/peer rungs black-holed; aimed rung stays alive
        drive(wg, pm, clock, {WAN_EP, LAN_EP}, events, ticks=60)
        assert pm.take_transitions() == []
        assert pm.state_snapshot()["b"]["state"] == state


class TestPromotionEvidenceInsufficient:
    """For each promotion, the evidence that must NOT be enough."""

    def _full(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm)
        return wg, clock, pm

    def test_health_without_transfer_never_promotes(self):
        wg, clock, pm = self._full()
        events = []
        for _ in range(120):                  # 20 min, rx frozen
            clock.advance(10)
            aim = pm.aims().get("b")
            wg.endpoint[PUB] = aim
            wg.handshake[PUB] = int(clock.t)  # fresh handshakes, NO rx growth
            events.extend(pm.tick())
        assert [t["kind"] for t in events] == []
        assert pm.state_snapshot()["b"]["state"] == PEER_RELAY

    def test_transfer_without_handshake_never_promotes(self):
        wg, clock, pm = self._full()
        events = []
        for _ in range(60):                   # rx grows, handshake never lands
            clock.advance(10)
            rx = wg.transfer.get(PUB, (0, 0))[0] + 37
            wg.transfer[PUB] = (rx, rx)
            wg.endpoint[PUB] = pm.aims().get("b")
            events.extend(pm.tick())
        real = [(t["from"], t["to"]) for t in events if t["from"] != t["to"]]
        assert real == [(PEER_RELAY, BLOCKED)]   # exhausted, not promoted
        assert "promote" not in {t["kind"] for t in events}

    def test_hold_below_threshold_does_not_commit(self):
        wg, clock, pm = self._full()
        events = []
        # healthy for hold - 10 s exactly: must NOT commit yet
        drive(wg, pm, clock, ALL_ALIVE, events,
              ticks=int((FAST["promote_hold"] - 10) // 10) + 2)
        assert [t for t in events if t["kind"] == "promote"] == []
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=3)
        assert [t for t in events if t["kind"] == "promote"]  # now yes

    def test_failed_promotion_waits_the_doubled_cooldown(self):
        wg, clock, pm = self._full()          # FAST: cooldown 10 -> 20 doubled
        events = []

        def step(alive):
            clock.advance(10)
            feed(wg, pm, clock, alive)
            events.extend(pm.tick())

        # 1) settled on the bottom rung (PEER_RELAY) with everything above
        #    dead: the first upward attempt collapses (retry_failed) and
        #    doubles the attempt cooldown 10 -> 20.
        for _ in range(6):
            step({PR_EP})
        assert any(t["kind"] == "retry_failed" for t in events)
        assert pm.state_snapshot()["b"]["state"] == PEER_RELAY
        events.clear()
        # 2) PUBLIC_DIRECT alive for one probe, dead before the 30 s hold
        #    completes: the aim collapses again (retry_failed, cooldown
        #    20 -> 40) and the STATE never moved.
        step(ALL_ALIVE)
        for _ in range(6):
            step({PR_EP})
        assert any(t["kind"] == "retry_failed" for t in events)
        assert pm.state_snapshot()["b"]["state"] == PEER_RELAY
        # 3) PUBLIC_DIRECT comes back at once: the retry must WAIT the
        #    doubled (now 40 s) cooldown — one probe interval later
        #    nothing has been aimed above the settled rung.
        step(ALL_ALIVE)
        assert pm.aims() == {"b": PR_EP}
        assert [t for t in events if t["kind"] == "promote"] == []
        # 4) after the cooldown a promotion completes normally. R11: the
        #    two failed PUBLIC attempts put a strike ledger on that rung,
        #    so the climb may aim PAST it and commit onto OBSERVED_DIRECT
        #    — commits stay evidence-bound (the rung's own attributed
        #    handshake); only probe order is free. The cooldown-wait this
        #    row is named for is asserted in step 3.
        for _ in range(15):
            step(ALL_ALIVE)
            if any(t["kind"] == "promote" for t in events):
                break
        prom = [(t["from"], t["to"]) for t in events
                if t["kind"] == "promote"]
        assert prom and prom[0][0] == PEER_RELAY and prom[0][1] in (
            PUBLIC_DIRECT, OBSERVED_DIRECT), prom

    def test_demote_needs_demote_after_consecutive_failures(self):
        wg, clock, pm = self._full()
        events = []
        # everything dead: DEMOTE_AFTER-1 failures => silent
        for _ in range(DEMOTE_AFTER - 1):
            clock.advance(10)
            feed(wg, pm, clock, set())
            events.extend(pm.tick())
        assert events == []
        clock.advance(10)
        feed(wg, pm, clock, set())
        events.extend(pm.tick())
        assert len(events) == 1
        assert (events[0]["from"], events[0]["to"], events[0]["kind"]) == \
            (PEER_RELAY, BLOCKED, "exhausted")
        assert events[0]["evidence"]["consecutive_failures"] == DEMOTE_AFTER
        # R10 D1: terminal BLOCKED always carries an honest reason
        assert pm.state_snapshot()["b"]["blocked_reason"] == "all_rungs_dead"


# ---------------------------------------------------------------------------
# Demotion / hysteresis / terminal states
# ---------------------------------------------------------------------------

class TestDemotion:
    def _at_top(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm, lan_ctx=True)      # R10: LOCAL-FIRST starts at the top
        events = []
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=80)
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        pm.take_transitions()
        events.clear()
        return wg, clock, pm, events

    def test_kill_demotes_exactly_one_rung(self):
        wg, clock, pm, events = self._at_top()
        # LAN dead; everything else alive
        for _ in range(20):
            clock.advance(10)
            feed(wg, pm, clock, {WAN_EP, PR_EP, REL_EP})
            events.extend(pm.tick())
            if pm.state_snapshot()["b"]["state"] != LAN_DIRECT:
                break
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        assert real == [(LAN_DIRECT, OBSERVED_DIRECT, "demote")]
        assert pm.state_snapshot()["b"]["aim_endpoint"] == WAN_EP

    def test_session_resumes_on_lower_rung_and_is_not_blocked(self):
        wg, clock, pm, events = self._at_top()
        drive(wg, pm, clock, {WAN_EP, PR_EP, REL_EP}, events, ticks=5)
        assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT
        assert pm.state_snapshot()["b"]["evidence"]["assumed"] is False
        # healthy evidence on the new rung: no further churn
        pm.take_transitions()
        drive(wg, pm, clock, {WAN_EP, PR_EP, REL_EP}, events, ticks=10)
        assert pm.take_transitions() == []

    def test_exhausted_then_recover_once(self):
        wg, clock, pm, events = self._at_top()
        for alive in ({WAN_EP, PR_EP, REL_EP}, {PR_EP, REL_EP}, {REL_EP},
                      set()):
            drive(wg, pm, clock, alive, events, ticks=60)
        real = [(t["from"], t["to"]) for t in events if t["from"] != t["to"]]
        # down the ladder rung by rung, then terminal — each pair once
        assert real == [(LAN_DIRECT, OBSERVED_DIRECT),
                        (OBSERVED_DIRECT, PUBLIC_DIRECT),
                        (PUBLIC_DIRECT, PEER_RELAY),
                        (PEER_RELAY, BLOCKED)]
        assert pm.state_snapshot()["b"]["state"] == BLOCKED
        # further 10 min fully dead: NO more events (no rung<->blocked sawtooth)
        events.clear()
        drive(wg, pm, clock, set(), events, ticks=60)
        assert [t for t in events if t["from"] != t["to"]] == []
        # network comes back on the bottom rung: exactly one recovery
        rec = []
        for _ in range(30):
            clock.advance(10)
            feed(wg, pm, clock, {PR_EP})
            rec.extend(pm.tick())
            if [t for t in rec if t["from"] != t["to"]]:
                break
        assert [(t["from"], t["to"], t["kind"]) for t in rec
                if t["from"] != t["to"]] == \
            [(BLOCKED, PEER_RELAY, "recover")]
        assert pm.state_snapshot()["b"]["state"] == PEER_RELAY

    def test_stable_direct_no_transitions_1h_soak(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm, lan_ctx=True)      # R10: starts at LAN_DIRECT
        events = []
        drive(wg, pm, clock, ALL_ALIVE, events, ticks=100)   # stay at top
        pm.take_transitions()
        total = 0
        for _ in range(360):                                  # 1 h at 10 s
            clock.advance(10)
            feed(wg, pm, clock, ALL_ALIVE)
            total += len(pm.tick())
        assert total == 0, "1 h stable LAN_DIRECT soak must produce zero events"
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT


# ---------------------------------------------------------------------------
# Flapping suppression over a simulated 1 h run
# ---------------------------------------------------------------------------

class TestFlapSuppression:
    def test_failed_promotions_do_not_flap_state(self):
        # The rung above keeps dying BEFORE the (long) hold completes: state
        # must not move at all; only cooldown doubling is recorded.
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, probe_interval=10.0, promote_hold=500.0,
                 cooldown=60.0, handshake_max_age=25.0, demote_after=3)
        sync_full(pm)
        events = []
        # 1 h: bottom rung fine, rung above alive in 40 s windows — far too
        # short to satisfy the 500 s hold, and with 50 s dead gaps that age
        # the handshake out and burn the 3 confirm probes each cycle
        for i in range(360):
            clock.advance(10)
            phase = i % 9                                      # 40/50 s cycle
            # bottom rung (PEER_RELAY) always alive; the rung above
            # (PUBLIC_DIRECT) alive in 40 s windows — far too short for
            # the 500 s hold
            alive = {PR_EP, REL_EP} if phase < 4 else {PR_EP}
            feed(wg, pm, clock, alive)
            events.extend(pm.tick())
        real = [t for t in events if t["from"] != t["to"]]
        assert real == [], "pre-hold flapping must never move state"
        assert pm.state_snapshot()["b"]["state"] == PEER_RELAY
        retry = [t for t in events if t["kind"] == "retry_failed"]
        assert retry, "failed promotion attempts must be evidenced"
        cooldowns = sorted({t["evidence"]["cooldown"] for t in retry})
        assert len(cooldowns) >= 2, "cooldown must double across failures"
        assert max(cooldowns) <= COOLDOWN_CAP

    def test_successful_flap_is_bounded_over_1h(self):
        # WAN keeps succeeding the hold then dying: each promote is followed
        # by exactly one demote, spaced no closer than the cooldown.
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock, probe_interval=10.0, promote_hold=30.0,
                 cooldown=20.0, handshake_max_age=25.0, demote_after=3)
        sync_full(pm)
        events = []
        # 1 h: WAN alive in 90 s on / 90 s off windows; PEER/RELAY always on
        for i in range(360):
            clock.advance(10)
            alive = ({WAN_EP, PR_EP, REL_EP} if (i // 9) % 2 == 0
                     else {PR_EP, REL_EP})
            feed(wg, pm, clock, alive)
            events.extend(pm.tick())
        real = [(t["from"], t["to"], t["ts"]) for t in events
                if t["from"] != t["to"]]
        # a full promote+demote cycle needs hold + fail-detect + cooldown;
        # bound the number of transitions generously:
        max_cycles = math.ceil(3600 / (30 + 25 + 30 + 20)) + 2
        assert len(real) <= 2 * max_cycles, (
            "1 h flap produced %d transitions, bound %d"
            % (len(real), 2 * max_cycles))
        gaps = [b[2] - a[2] for a, b in zip(real, real[1:])]
        assert all(g >= 20 for g in gaps), "transitions closer than cooldown"
        # never entered BLOCKED while the bottom rungs were alive, never
        # skipped a rung
        assert all(t["to"] != BLOCKED for t in events)
        ladder = [LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT, PEER_RELAY]
        for t in events:
            if t["kind"] in ("promote", "demote"):
                assert abs(ladder.index(t["from"]) - ladder.index(t["to"])) == 1


# ---------------------------------------------------------------------------
# Full (from -> to) matrix: allowed pairs occur, denied pairs NEVER occur.
# ---------------------------------------------------------------------------

def _all_scenarios():
    """Drive the machine through every regime; collect real (from, to) pairs."""
    seen = []

    def drain(pm):
        seen.extend((t["from"], t["to"]) for t in pm.take_transitions())

    # 1) everything alive 1 h (climb only)
    wg, clock = FakeWG(), Clock(1000.0)
    pm = mgr(wg, clock, **FAST)
    sync_full(pm)
    drive(wg, pm, clock, ALL_ALIVE, [], ticks=360)
    drain(pm)
    # 2) everything dead 1 h (exhaust only)
    wg, clock = FakeWG(), Clock(1000.0)
    pm = mgr(wg, clock, **FAST)
    sync_full(pm)
    drive(wg, pm, clock, set(), [], ticks=360)
    drain(pm)
    # 3) LOCAL-FIRST from the top, then watch the world die rung by rung,
    #    recover and climb all the way back, then die again
    wg, clock = FakeWG(), Clock(1000.0)
    pm = mgr(wg, clock, **FAST)
    sync_full(pm, lan_ctx=True)
    drive(wg, pm, clock, ALL_ALIVE, [], ticks=30)
    for alive in ({WAN_EP, PR_EP, REL_EP}, {PR_EP, REL_EP}, {REL_EP}, set()):
        drive(wg, pm, clock, alive, [], ticks=60)
    drain(pm)
    drive(wg, pm, clock, ALL_ALIVE, [], ticks=60)    # recover + climb back
    drive(wg, pm, clock, set(), [], ticks=100)       # and exhaust again
    drain(pm)
    # 4) flapping top rung 1 h (down from the local-first top)
    wg, clock = FakeWG(), Clock(1000.0)
    pm = mgr(wg, clock, **FAST)
    sync_full(pm, lan_ctx=True)
    for i in range(360):
        clock.advance(10)
        alive = ALL_ALIVE if (i // 6) % 2 == 0 else {PR_EP, REL_EP}
        feed(wg, pm, clock, alive)
        pm.tick()
    drain(pm)
    return seen


def all_pairs():
    return [(a, b) for a in PATH_ORDER for b in PATH_ORDER]


DENIED_PAIRS = sorted(set(all_pairs()) - ALLOWED_PAIRS)


class TestFullMatrix:
    def test_every_allowed_pair_occurs(self):
        seen = set(_all_scenarios())
        assert ALLOWED_PAIRS <= seen, \
            "matrix scenarios must exercise every allowed pair; missing %s" \
            % sorted(ALLOWED_PAIRS - seen)

    def test_no_denied_pair_ever_occurs(self):
        seen = set(_all_scenarios())
        assert not (seen & set(DENIED_PAIRS)), \
            "illegal ladder jumps observed: %s" % sorted(seen & set(DENIED_PAIRS))

    def test_denied_matrix_is_complete(self):
        # sanity: the two halves really partition all 49 pairs (7-entry
        # ladder; these scenarios never surface RELAY_UDP/RELAY_TLS rungs,
        # so all their pairs fall on the denied side of the partition by
        # construction)
        assert len(ALLOWED_PAIRS) + len(DENIED_PAIRS) == len(all_pairs()) == 49


# ---------------------------------------------------------------------------
# Ladder-shape churn (retier) and tick spacing
# ---------------------------------------------------------------------------

class TestRetier:
    def test_state_rung_vanishing_walks_down_one_rung(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm)
        drive(wg, pm, clock, {PR_EP, REL_EP}, [], ticks=40)
        assert pm.state_snapshot()["b"]["state"] == PUBLIC_DIRECT
        pm.take_transitions()
        # the PUBLIC + OBSERVED endpoints disappear from the payload
        p = full_ctx()
        p[0].pop("endpoint")            # PUBLIC_DIRECT vanishes
        p[0].pop("observed_endpoint")   # ...and so does OBSERVED_DIRECT
        pm.sync(pm.peer_contexts(p, my_nat="eim", exclude_name="me",
                                 peer_relay=True))
        real = [(t["from"], t["to"], t["kind"]) for t in pm.take_transitions()]
        assert real == [(PUBLIC_DIRECT, PEER_RELAY, "retier")]
        assert pm.state_snapshot()["b"]["aim_endpoint"] == PR_EP

    def test_all_endpoints_vanishing_exhausts_once(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        sync_full(pm)
        pm.sync(pm.peer_contexts([{"name": "b", "pubkey": PUB}],
                                 exclude_name="me"))
        real = [(t["from"], t["to"], t["kind"]) for t in pm.take_transitions()]
        assert real == [(PEER_RELAY, BLOCKED, "exhausted")]


class TestTickSpacing:
    def test_tick_enforces_probe_interval(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        pm.sync(pm.peer_contexts(ctx(), my_nat="eim", exclude_name="me"))
        assert pm.tick() == []            # first tick probes (failure 1)
        clock.advance(5)
        pm.tick()                          # within interval: no probe
        assert pm._tracks[PUB].fails == 1
        clock.advance(5)
        pm.tick()                          # t+10: exactly one more probe
        assert pm._tracks[PUB].fails == 2


# ---------------------------------------------------------------------------
# report_path payload + diag rendering
# ---------------------------------------------------------------------------

class TestReporting:
    def test_snapshot_carries_tier_ladder_evidence_for_dashboard(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = mgr(wg, clock, **FAST)
        # two-rung ladder (PUBLIC + PEER_RELAY): after the climb the state
        # is settled at the top, so last_transition remains the promote
        pm.sync(pm.peer_contexts(full_ctx(lan=None, wan=None), my_nat="eim",
                                 exclude_name="me", peer_relay=True))
        drive(wg, pm, clock, {PR_EP, REL_EP}, [], ticks=40)
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == PUBLIC_DIRECT
        assert snap["last_transition"]["kind"] == "promote"
        ev = snap["evidence"]
        assert ev["tier"] == PUBLIC_DIRECT
        assert ev["last_handshake_age"] is not None
        assert ev["rx_bytes"] is not None
        assert ev["endpoint"] == REL_EP
        assert snap["netcheck"] is None      # S4c fills this in
        # JSON-serialisable end to end (report_path ships it over the wire)
        import json
        json.dumps(pm.state_snapshot())

    def test_render_ladder_golden_shape(self):
        snapshot = {
            "alpha": {
                "state": "RELAY_TLS", "aim": "RELAY_TLS",
                "aim_endpoint": "198.51.100.2:51820",
                "ladder": ["LAN_DIRECT", "OBSERVED_DIRECT", "RELAY_TLS"],
                "fails": 0, "cooldown": 60.0,
                "evidence": {"tier": "RELAY_TLS", "assumed": False,
                             "last_handshake_age": 12.0, "rx_bytes": 45678,
                             "endpoint": "198.51.100.2:51820",
                             "consecutive_failures": 0},
                "last_transition": {"kind": "promote", "from": "BLOCKED",
                                    "to": "RELAY_TLS", "ts": 1797000000.0},
                "netcheck": None,
            },
            "beta": {
                "state": "OBSERVED_DIRECT", "aim": "OBSERVED_DIRECT",
                "aim_endpoint": "71.1.1.1:40000",
                "ladder": ["OBSERVED_DIRECT", "RELAY_TLS"],
                "fails": 2, "cooldown": 120.0,
                "evidence": {"tier": "OBSERVED_DIRECT", "assumed": False,
                             "last_handshake_age": 3.0, "rx_bytes": 1234,
                             "endpoint": "71.1.1.1:40000",
                             "consecutive_failures": 2},
                "last_transition": None, "netcheck": None,
            },
        }
        text = render_ladder(snapshot)
        assert "alpha: tier=RELAY_TLS" in text
        assert "beta: tier=OBSERVED_DIRECT" in text
        assert "ladder=LAN_DIRECT>OBSERVED_DIRECT>RELAY_TLS" in text
        assert "last_transition: promote BLOCKED->RELAY_TLS" in text
        assert "demote_window=300" in text
        # deterministic (sorted peers, stable key order)
        assert text == render_ladder(dict(reversed(list(snapshot.items()))))
        assert "no peers" in render_ladder({})
