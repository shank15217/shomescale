"""R10-IMPL-PATH focused unit lane (decision t_3c1ed27c D6 rows).

Deterministic clock-driven coverage of the PATH-owned rows that are
unit-testable, plus the mechanisms the netns rows depend on:

  R2  LAN-dead attempt bounding + rotation + no LAN spray
  R9  asymmetric NAT: no OBSERVED rung, no spray toward it
  R10 hard+hard: RELAY_UDP materialises from the relay seam; nothing
      reachable => BLOCKED with an honest reason, never spins
  R14 directory silence cannot disturb a healthy session (engine half)
  R19 mobile idle profile (kick backoff, no idle spray)
  R21 no oscillation: 1 h LAN flapping under the anti-flap floor
  +   per-rung HYSTERESIS export (NAT-04 re-pin), LAN candidate rotation
      (a dead candidate costs its probe slot, not the rung), the active
      handshake kick (synchronous judge, rate bounded, relay-exempt,
      detection <= 3 probe ticks), the anti-flap floor arithmetic,
      link_change cooldown exemption, and the refetch token bucket.

The release-defining row R0 (blackholed LAN -> next rung <= 40 s on
REAL kernel WG in netns, exactly ONE transition, ICMP recovers) lives in
tests/test_netns_path_engine_r10.py; TestKickDetectionBound below pins
the engine-timing contract that bound rests on.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

import client_path  # noqa: E402
from client_path import (BLOCKED, HYSTERESIS, LAN_COOLDOWN_FLOOR,
                         LAN_DEMOTE_AFTER, LAN_DIRECT, OBSERVED_DIRECT,
                         PATH_PROFILES, PATH_PROFILE_DEFAULT, PEER_RELAY,
                         PUBLIC_DIRECT, RELAY_UDP, PathManager)  # noqa: E402
from tests.test_nat_path import (LAN_EP, PR_EP, PUB, REL_EP, WAN_EP, Clock,
                                 FakeWG, feed)  # noqa: E402

LAN2_EP = "192.168.35.10:51820"     # second same-subnet candidate
LOCAL = dict(local_subnet="192.168.35.0/24", local_ip="192.168.35.5",
             gateway_ip="192.168.35.1")
MESH_IP = "100.64.0.5"

# Production cadence (probe 10 s) with a shrunk max-age so no test has to
# simulate 270 s of silence to reach a backstop; the LAN/WAN DEMOTE and
# HOLD semantics under test are the production ones.
PROD = dict(probe_interval=10.0, demote_after=3, promote_hold=300.0,
            cooldown=60.0, handshake_max_age=45.0)


def pm_for(wg, clock, kicker=None, profile=PATH_PROFILE_DEFAULT, **kw):
    opts = dict(PROD)
    opts.update(kw)
    return PathManager(runner=wg.runner, clock=clock, wall=clock,
                       kicker=kicker, profile=profile, **opts)


def lan_peer(lans=(LAN_EP,), **over):
    p = {"name": "b", "pubkey": PUB, "local_endpoint": lans[0],
         "local_endpoints": list(lans), "internal_ip": MESH_IP}
    p.update(over)
    return p


def drain(pm):
    return [(t["from"], t["to"], t["kind"]) for t in pm.take_transitions()
            if t["from"] != t["to"]]


def logged(pm, kind):
    tr = pm._tracks[PUB]
    return [t for t in tr.transitions if t["kind"] == kind]


# --------------------------------------------------------------------- R21
class TestR10TimingsContract:
    """NAT-04 re-pin: per-rung hysteresis exported, flat keys kept."""

    def test_hysteresis_export_pins_decision_table(self):
        assert HYSTERESIS["lan_demote_after"] == 2
        assert HYSTERESIS["lan_handshake_max_age"] == 90.0
        assert HYSTERESIS["lan_promote_hold"] == 0.0
        assert HYSTERESIS["demote_after"] == 3          # WAN/relay
        assert HYSTERESIS["handshake_max_age"] == 270.0
        assert HYSTERESIS["promote_hold"] == 300.0
        assert HYSTERESIS["probe_interval"] == 10.0
        assert HYSTERESIS["cooldown"] == 60.0
        assert HYSTERESIS["cooldown_cap"] == 900.0
        assert HYSTERESIS["kick_age_factor"] == 2
        assert HYSTERESIS["lan_cooldown_floor"] == LAN_COOLDOWN_FLOOR == 120.0
        assert HYSTERESIS["refetch_burst"] == 3
        assert HYSTERESIS["refetch_min_gap"] == 15.0
        # flat back-compat keys NAT-04 reads are STILL there
        for k in ("probe_interval", "demote_after", "promote_hold",
                  "handshake_max_age", "cooldown", "cooldown_cap",
                  "demote_window"):
            assert k in HYSTERESIS, k

    def test_per_rung_thresholds(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock)
        assert pm._th(LAN_DIRECT) == (LAN_DEMOTE_AFTER, 90.0, 0.0)
        assert pm._th(OBSERVED_DIRECT) == (3, 270.0, 300.0)
        assert pm._th(PUBLIC_DIRECT) == (3, 270.0, 300.0)
        assert pm._th(RELAY_UDP) == (3, 270.0, 300.0)

    def test_tuned_bench_can_only_be_more_aggressive_on_lan(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock, demote_after=1, handshake_max_age=25.0,
                    promote_hold=30.0)
        assert pm._th(LAN_DIRECT) == (1, 25.0, 0.0)
        assert pm._th(PUBLIC_DIRECT) == (1, 25.0, 30.0)

    def test_profiles(self):
        assert PATH_PROFILES["mobile"]["idle_probe_backoff"] == 3.0
        assert PATH_PROFILES["mobile"]["idle_spray"] is False
        assert PATH_PROFILES["desktop"]["idle_probe_backoff"] == 1.0
        wg, clock = FakeWG(), Clock(1000.0)
        assert pm_for(wg, clock, profile="nonsense").profile == "desktop"
        assert pm_for(wg, clock, profile="mobile").idle_backoff == 3.0


# ---------------------------------------------------------------------- R2
class TestLanCandidateRotation:
    """A dead LAN CANDIDATE costs its probe slot, not the rung (D1/D2)."""

    def _sync(self, pm, lans=(LAN_EP, LAN2_EP)):
        contexts = pm.peer_contexts([lan_peer(lans=lans)], my_nat="eim",
                                    exclude_name="me", **LOCAL)
        pm.sync(contexts)
        pm.take_transitions()
        return contexts

    def test_dead_candidate_rotates_within_the_rung(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        contexts = self._sync(pm)
        assert contexts[0][LAN_DIRECT] == [LAN_EP, LAN2_EP]
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        events = []
        for _ in range(6):                       # t10..t60, A blackholed
            clock.advance(10.0)
            feed(wg, pm, clock, {LAN2_EP})      # only candidate B alive
            events.extend(pm.tick())
        assert drain(pm) == []                   # the RUNG never moved
        assert pm.aims()["b"] == LAN2_EP         # the AIM rotated
        assert any(t["kind"] == "lan_rotation" for t in events)
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        assert pm.state_snapshot()["b"]["ladder"] == [LAN_DIRECT]
        ev = pm.state_snapshot()["b"]["evidence"]
        assert ev["sub_label"] == "lan_same_subnet"

    def test_all_candidates_dead_demotes_after_bounded_probes(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)                   # cooldown 60: candidates
        self._sync(pm)                           # stay cooled while rotating
        events = []
        for _ in range(6):
            clock.advance(10.0)
            feed(wg, pm, clock, set())
            events.extend(pm.tick())
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        # two LAN fails, rotate to B (A+now+60 cooled), two more B fails,
        # nothing left to rotate to -> exactly one rung transition at t40
        assert real == [(LAN_DIRECT, BLOCKED, "exhausted")]
        assert len([t for t in events
                    if t["kind"] == "lan_rotation"]) == 1

    def test_single_candidate_demotes_directly(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        self._sync(pm, lans=(LAN_EP,))
        events = []
        for _ in range(4):
            clock.advance(10.0)
            feed(wg, pm, clock, set())
            events.extend(pm.tick())
        assert [t["kind"] for t in events
                if t["kind"] == "lan_rotation"] == []
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        assert real == [(LAN_DIRECT, BLOCKED, "exhausted")]

    def test_dead_lan_never_sprays(self):
        """R2: LAN attempts are in-band WG re-aims only — the spray rides
        DIRECT_WAN attempts and nothing else."""
        wg, clock = FakeWG(), Clock(1000.0)
        spray = {"enabled": True, "budget": 3, "rate_pps": 50}
        pm = pm_for(wg, clock, spray=spray)
        contexts = pm.peer_contexts(
            [lan_peer(lans=(LAN_EP, LAN2_EP), observed_endpoint=WAN_EP,
                      observed_candidates=[WAN_EP, "198.51.100.9:50001"])],
            my_nat="eim", exclude_name="me", **LOCAL)
        pm.sync(contexts)
        for _ in range(10):
            clock.advance(10.0)
            feed(wg, pm, clock, {REL_EP} if pm.aims()["b"] == REL_EP
                 else set())
            pm.tick()
        reqs = pm.spray_requests()
        assert all(ep not in (LAN_EP, LAN2_EP) for ep in reqs)


# ---------------------------------------------------------------- R0 bound
class TestKickDetectionBound:
    """The engine contract behind row R0's "<== 40 s" netns bound."""

    def _lan_only(self, kicker):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = pm_for(wg, clock, kicker=kicker)
        contexts = pm.peer_contexts([lan_peer()], my_nat="eim",
                                    exclude_name="me", **LOCAL)
        wg.handshake[PUB] = 1000                # live session (integer
        wg.transfer[PUB] = (100, 100)           # ts, like the real wg)
        pm.sync(contexts)
        pm.take_transitions()
        return wg, clock, pm

    def test_live_idle_session_is_kicked_and_never_demoted(self):
        wg, clock, pm = self._lan_only(None)
        kicks = []

        def kicker(name, ip):                   # kernel completes the hs
            kicks.append(clock.t)
            wg.handshake[PUB] = int(clock.t)

        pm.kicker = kicker
        events = []
        for _ in range(20):                     # 200 s idle, no traffic
            clock.advance(10.0)
            events.extend(pm.tick())
        assert drain(pm) == []                  # never demoted
        assert kicks
        # an idle-but-live session is kicked at most once per 2 ticks
        # (age must exceed 1x interval again after each refresh)
        gaps = [b - a for a, b in zip(kicks, kicks[1:])]
        assert all(g >= 20.0 for g in gaps), gaps
        assert len(kicks) >= 2                  # keeps the session alive

    def test_blackholed_lan_demotes_within_three_probe_ticks(self):
        wg, clock, pm = self._lan_only(None)
        kicks = []
        pm.kicker = lambda name, ip: kicks.append((name, ip))  # dead LAN
        events = []
        demoted_at = None
        wg.transfer[PUB] = (300, 100)
        for i in range(6):
            if i == 1:
                # rx grows once at t20: the session demonstrably carried
                # traffic before the drop (rx growth is what makes the
                # kick judgement strict for a carried leg)
                wg.transfer[PUB] = (400, 100)
            clock.advance(10.0)
            events.extend(pm.tick())
            if demoted_at is None and any(
                    t["from"] == LAN_DIRECT and t["to"] != t["from"]
                    for t in events):
                demoted_at = clock.t
        assert demoted_at is not None
        assert demoted_at - 1000.0 <= 40.0      # aligned worst phase: 30 s
        assert len(kicks) >= 1                  # kick fired, judged dead
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        assert real == [(LAN_DIRECT, BLOCKED, "exhausted")]

    # -- real-kernel WG semantics (empirically verified in the netns lab):
    # data packets and pings NEVER complete a new handshake; only rekeys
    # (~120 s) or session re-establishment do. Liveness after a kick is
    # fresh handshake OR rx growth OR the kicker's ping-reply bool; a
    # never-carried rung stays on classic max-age rules (anti-flap).
    def test_live_session_survives_kick_without_handshake_refresh(self):
        wg, clock, pm = self._lan_only(None)
        kicks = []
        pm.kicker = lambda name, ip: kicks.append(clock.t)  # no hs refresh
        for i in range(8):                      # 80 s of steady traffic
            wg.transfer[PUB] = (200 + i * 100, 100)   # rx grows every tick
            clock.advance(10.0)
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        assert kicks                            # kicked but judged alive by rx

    def test_kicker_ping_reply_is_liveness_evidence(self):
        wg, clock, pm = self._lan_only(None)
        wg.transfer[PUB] = (300, 100)           # carried once, then silent
        pm.kicker = lambda name, ip: True       # mesh answers every kick
        for _ in range(6):
            clock.advance(10.0)
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT

    def test_never_carried_silent_peer_is_kicked_leniently(self):
        # A pure-WG endpoint that answers no mesh ping and shows no rx is
        # indistinguishable from a blackhole: the kick must NOT tighten the
        # judgement there, or every such peer flaps LAN<->below forever.
        # (Within the classic max-age window, at that.)
        wg, clock, pm = self._lan_only(None)
        kicks = []
        pm.kicker = lambda name, ip: kicks.append(clock.t)   # no reply
        for _ in range(4):                      # t10..t40 (< max_age 45)
            clock.advance(10.0)
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        assert kicks                            # kicks fired...
        assert pm.state_snapshot()["b"]["fails"] == 0  # ...harmless

    def test_kick_rate_is_bounded_and_relay_exempt(self):
        wg, clock, pm = self._lan_only(None)
        kicks = []
        pm.kicker = lambda name, ip: kicks.append((name, ip))
        wg.transfer[PUB] = (200, 100)
        for i in range(10):
            if i == 1:
                wg.transfer[PUB] = (400, 100)   # carried at t20, frozen after
            clock.advance(10.0)                 # dead: kick ages it out,
            pm.tick()                           # demote, then BLOCKED is
            # kick-exempt (no spam)
        assert len(kicks) == 3                  # t20 (rx saves) + t30 + t40
        # relay rungs are kick-exempt (the relay leg is continuous)
        wg2, clock2 = FakeWG(), Clock(1000.0)
        pm2 = pm_for(wg2, clock2,
                     kicker=lambda name, ip: pytest.fail("relay kicked!"))
        contexts = pm2.peer_contexts(
            [{"name": "b", "pubkey": PUB, "internal_ip": MESH_IP}],
            my_nat="eim", exclude_name="me",
            relay_b={PUB: "127.0.0.1:9999"})
        pm2.sync(contexts)
        assert pm2.state_snapshot()["b"]["state"] == RELAY_UDP
        for _ in range(20):
            clock2.advance(10.0)
            feed(wg2, pm2, clock2, set())
            pm2.tick()                          # age grows far past 90

    def test_mobile_profile_backs_off_idle_kicks(self):
        wg, clock, pm = self._lan_only(None)
        pm.profile = "mobile"
        pm.idle_backoff = 3.0
        kicks = []

        def kicker(name, ip):
            kicks.append(clock.t)
            wg.handshake[PUB] = int(clock.t)

        pm.kicker = kicker
        for _ in range(30):                     # 300 s idle
            clock.advance(10.0)
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        assert len(kicks) >= 1
        gaps = [b - a for a, b in zip(kicks, kicks[1:])]
        assert all(g >= 20.0 for g in gaps)     # >= 1 per 2-3 ticks, not 1


# ----------------------------------------------------------- R9 asymmetric
class TestAsymmetricNat:
    def test_no_observed_rung_and_no_spray_toward_symmetric(self):
        spray = {"enabled": True, "budget": 3, "rate_pps": 50}
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock, spray=spray)
        contexts = pm.peer_contexts(
            [{"name": "b", "pubkey": PUB, "endpoint": REL_EP,
              "nat_type": "symmetric", "observed_endpoint": WAN_EP,
              "observed_candidates": [WAN_EP, "198.51.100.9:50001"]}],
            my_nat="eim", exclude_name="me")
        assert contexts[0][OBSERVED_DIRECT] is None
        assert contexts[0][PUBLIC_DIRECT] == REL_EP
        pm.sync(contexts)
        for _ in range(20):
            clock.advance(10.0)
            feed(wg, pm, clock, {REL_EP})
            pm.tick()
        assert pm.spray_requests() == {}        # zero spray toward it
        assert pm.state_snapshot()["b"]["state"] == PUBLIC_DIRECT


# --------------------------------------------------------------- R10 hard
class TestHardHardRelayThenBlocked:
    INJ = "127.0.0.1:45999"

    def _pm(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        contexts = pm.peer_contexts(
            [{"name": "b", "pubkey": PUB, "nat_type": "symmetric"}],
            my_nat="symmetric", exclude_name="me", relay_b={PUB: self.INJ})
        pm.sync(contexts)
        pm.take_transitions()
        return wg, clock, pm

    def test_relay_udp_rung_materialises_and_bringup_starts_there(self):
        wg, clock, pm = self._pm()
        snap = pm.state_snapshot()["b"]
        assert snap["ladder"] == [RELAY_UDP]
        assert snap["state"] == RELAY_UDP       # lowest available rung

    def test_relay_outage_blocks_once_then_recovers_once(self):
        wg, clock, pm = self._pm()
        events = []
        for _ in range(10):                     # relay dies
            clock.advance(10.0)
            feed(wg, pm, clock, set())
            events.extend(pm.tick())
        real = drain(pm)
        assert real == [(RELAY_UDP, BLOCKED, "exhausted")]
        assert pm.state_snapshot()["b"]["blocked_reason"] == "all_rungs_dead"
        events.clear()
        for _ in range(60):                     # 10 min dead: NO spin
            clock.advance(10.0)
            feed(wg, pm, clock, set())
            events.extend(pm.tick())
        assert drain(pm) == []
        rec = []
        for _ in range(5):                      # relay returns
            clock.advance(10.0)
            feed(wg, pm, clock, {self.INJ})
            rec.extend(pm.tick())
        assert [(t["from"], t["to"], t["kind"]) for t in rec
                if t["from"] != t["to"]] == [(BLOCKED, RELAY_UDP, "recover")]
        assert pm.state_snapshot()["b"]["blocked_reason"] is None

    def test_no_path_at_all_is_blocked_with_reason(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        pm.sync(pm.peer_contexts([{"name": "b", "pubkey": PUB}],
                                 my_nat="symmetric", exclude_name="me"))
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == BLOCKED
        assert snap["blocked_reason"] == "no_path"


class TestTotalPartitionDescent:
    """A1: total mid-session partition (EVERY rung blackholed) with a
    frozen latest-handshake from the just-live session.

    While zero packets flow anywhere the frozen handshake re-qualifies
    as "healthy" inside the settled rung's max-age window, LAN's 0 s
    promote hold is instant, and the D8b1 endpoint-evidence gate is
    inert (no roaming moves the kernel endpoint off the manually-set
    endpoint; kick-condemn needs ``carrying``, which every transition
    resets). Pre-A1 the ladder saw-toothed back ONTO each just-condemned
    rung for a few extra transitions. The promotion gate now mirrors the
    blocked_since guard: a rung condemned this lifetime may only be
    re-promoted onto with a handshake completed AFTER the condemnation.
    Repro model: r10rev_probe.py P5c (t_99bcfa97), full-ladder variant.
    """

    def test_partition_descends_one_transition_per_rung_no_promotes(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        # Production handshake_max_age (270 s): the frozen handshake of
        # the just-live session stays "within max age" for the whole
        # descent — exactly the pre-A1 sawtooth window. (The PROD test
        # preset's 45 s backstop would mask the bug by aging the
        # handshake out before the next upward attempt.)
        pm = pm_for(wg, clock, kicker=lambda name, ip: False,
                    handshake_max_age=270.0)
        contexts = pm.peer_contexts(
            [lan_peer(endpoint=REL_EP, observed_endpoint=WAN_EP,
                      peer_relay_endpoint=PR_EP, nat_type="eim")],
            my_nat="eim", exclude_name="me", peer_relay=True, **LOCAL)
        # Live LAN session: last rekey at t1015, rx demonstrably carried,
        # kernel endpoint on the LAN leg.
        wg.handshake[PUB] = 1015
        wg.transfer[PUB] = (300, 100)
        wg.endpoint[PUB] = LAN_EP
        pm.sync(contexts)
        pm.take_transitions()
        tr = pm._tracks[PUB]
        assert tr.ladder == [LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT,
                             PEER_RELAY], tr.ladder
        assert tr.state == LAN_DIRECT
        # t1020: last rx growth (carrying). TOTAL PARTITION from here:
        # handshake frozen at 1015, rx flat, endpoint pinned, no ping
        # answers anywhere.
        events = []
        blocked_at = None
        for i in range(60):                    # <= 600 simulated seconds
            if i == 1:
                wg.transfer[PUB] = (400, 100)  # carried, then silence
            clock.advance(10.0)
            events.extend(pm.tick())
            if tr.state == BLOCKED:
                blocked_at = clock.t
                break
        assert blocked_at is not None          # bounded: lands BLOCKED
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        # Exactly one transition per rung, straight down, zero promotes
        # in the descent (pre-A1: promote back onto LAN re-fired here
        # while the frozen handshake was still inside the window).
        assert real == [
            (LAN_DIRECT, OBSERVED_DIRECT, "demote"),
            (OBSERVED_DIRECT, PUBLIC_DIRECT, "demote"),
            (PUBLIC_DIRECT, PEER_RELAY, "demote"),
            (PEER_RELAY, BLOCKED, "exhausted"),
        ], real
        assert not [t for t in events if t["kind"] == "promote"]
        assert pm.state_snapshot()["b"]["state"] == BLOCKED
        assert tr.blocked_reason == "all_rungs_dead"


# --------------------------------------------------------------------- R14
class TestDirectorySilence:
    def test_healthy_session_survives_five_minutes_without_sync(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        pm.sync(pm.peer_contexts(
            [{"name": "b", "pubkey": PUB, "endpoint": REL_EP}],
            my_nat="eim", exclude_name="me"))
        pm.take_transitions()
        events = []
        for _ in range(300):                    # 300 ticks, ZERO sync calls
            clock.advance(10.0)
            feed(wg, pm, clock, {REL_EP})       # control plane offline,
            events.extend(pm.tick())            # data plane alive
        assert drain(pm) == []
        snap = pm.state_snapshot()["b"]
        assert snap["state"] == PUBLIC_DIRECT
        assert snap["ladder"] == [PUBLIC_DIRECT]
        assert "PUBLIC_DIRECT" in client_path.render_ladder(
            pm.state_snapshot())


# ------------------------------------------------------------------ R21
class TestNoOscillation:
    def test_lan_flapping_one_hour_is_bounded_with_floor(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        contexts = pm.peer_contexts(
            [lan_peer(observed_endpoint=WAN_EP, endpoint=REL_EP)],
            my_nat="eim", exclude_name="me", **LOCAL)
        pm.sync(contexts)
        pm.take_transitions()
        events = []
        for i in range(360):                    # 1 h: LAN down 60 s/up 60 s
            clock.advance(10.0)
            alive = {WAN_EP, REL_EP}
            if (i // 6) % 2 == 0:
                alive.add(LAN_EP)
            feed(wg, pm, clock, alive)
            events.extend(pm.tick())
        real = [t for t in events if t["from"] != t["to"]]
        assert all(t["to"] != BLOCKED for t in real)   # WAN stayed alive
        # ONE promote + ONE demote per 120 s cycle at most: the floor
        # caps the rate; the floor arithmetic itself is pinned separately in
# test_floor_arithmetic)
        assert len(real) <= 60, len(real)
        demote_ts = [t["ts"] for t in real if t["kind"] == "demote"
                     and t["from"] == LAN_DIRECT]
        assert len(demote_ts) >= 1
        gaps = [b - a for a, b in zip(demote_ts, demote_ts[1:])]
        assert all(g >= LAN_COOLDOWN_FLOOR - 20.0 for g in gaps), gaps
        # ladder adjacency holds for every single transition
        ladder = pm.state_snapshot()["b"]["ladder"]
        order = [s for s in client_path.PATH_ORDER if s in ladder] + \
            [BLOCKED]
        for t in real:
            if t["from"] == BLOCKED or t["to"] == BLOCKED:
                continue
            assert abs(order.index(t["from"]) - order.index(t["to"])) == 1

    def test_floor_arithmetic(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)                  # cooldown 60
        pm.sync(pm.peer_contexts([lan_peer()], my_nat="eim",
                                 exclude_name="me", **LOCAL))
        tr = pm._tracks[PUB]
        tr.lan_demotes = [clock.t - 300.0]      # one demote: base gap
        assert pm._lan_attempt_gap(tr, clock.t) == 60.0
        tr.lan_demotes = [clock.t - 300.0, clock.t - 100.0]
        assert pm._lan_attempt_gap(tr, clock.t) == LAN_COOLDOWN_FLOOR
        tr.lan_demotes = [clock.t - 700.0, clock.t - 650.0]   # windowed out
        assert pm._lan_attempt_gap(tr, clock.t) == 60.0


# ------------------------------------------------------------- link change
class TestLinkChangeCooldownExemption:
    def test_new_network_rearms_attempts_immediately(self):
        wg, clock = FakeWG(), Clock(1000.0)
        pm = pm_for(wg, clock)
        pm.sync(pm.peer_contexts([lan_peer(endpoint=REL_EP)], my_nat="eim",
                                 exclude_name="me", **LOCAL))
        # LAN dead: demote at t20, attempt cooldown until t80
        for _ in range(2):
            clock.advance(10.0)
            feed(wg, pm, clock, {REL_EP})
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == PUBLIC_DIRECT
        # LAN comes back but the cooldown is NOT yet expired
        for _ in range(4):
            clock.advance(10.0)
            feed(wg, pm, clock, {REL_EP, LAN_EP})
            pm.tick()
        assert pm.aims()["b"] == REL_EP          # still cooled
        # genuine link change (roaming): cooldown-exempt re-probe
        pm.link_change()
        clock.advance(10.0)
        feed(wg, pm, clock, {REL_EP, LAN_EP})
        events = pm.tick()
        assert pm.aims()["b"] == LAN_EP          # re-armed at once
        clock.advance(10.0)
        feed(wg, pm, clock, {REL_EP, LAN_EP})
        events.extend(pm.tick())
        real = [(t["from"], t["to"], t["kind"]) for t in events
                if t["from"] != t["to"]]
        assert (PUBLIC_DIRECT, LAN_DIRECT, "promote") in real


# ----------------------------------------------------------- refetch bucket
class TestRefetchBucket:
    def test_burst_then_gap_then_refill(self):
        from client_daemon import _RefetchBucket
        t = [1000.0]
        b = _RefetchBucket(clock=lambda: t[0])
        assert [b.take() for _ in range(3)] == [True, True, True]
        assert b.take() is False                 # burst exhausted
        t[0] += 7.5                              # half a gap: < 1 token
        assert b.take() is False
        t[0] += 7.5
        assert b.take() is True                  # full gap: one token
        t[0] += 1000.0                           # long idle: capped refill
        assert [b.take() for _ in range(3)] == [True, True, True]
        assert b.take() is False
