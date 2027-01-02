"""R11-FIX (t_9245ba07) — RELAY_UDP pin: recovery after relay fallback.

Rows this suite adds to the matrix (the pre-fix matrix never had the
relay ALIVE AND CARRYING during an upward promotion window):

  1. DEFECT-1 (the pin): an option-B binding that is live-and-relaying
     roams the kernel endpoint to 127.0.0.1:<shim> every keepalive; a
     working direct leg must still promote through those ticks.
     Pre-fix: R6.2c zeroed alive on every shim sample and the pair
     pinned on RELAY_UDP forever (retry_failed evidence endpoint
     127.0.0.1:*), recoverable only by daemon restart.
  2. Review #1 / researchkat F1: 3-rung [LAN, PUBLIC, RELAY] with the
     middle rung PERMANENTLY dead (NAT<->NAT — exactly live S2) must
     still attempt LAN on recovery; adjacent-only re-aiming probed dead
     PUBLIC forever and never retried LAN.
  3. Review #3 / researchkat F3: `wg show endpoints == aim` after
     sync_aims is our own write echo. A cold/newly advertised LAN
     candidate with a stale relay-completed handshake and ZERO packets
     received on it must NOT promote; the first real handshake on it
     must.
  4. Review #2 + #4: no shim quiesce anywhere (no data-plane blackout,
     no asymmetric drops); a dead upward aim is instead BOUNDED — it
     collapses within direct_evidence_hold and the relay keeps carrying
     throughout the window.
  5. researchkat #4: a relay-settled pair with an upward direct aim gets
     the kick forcing function (idle pairs had none); the kick stays
     liveness-only and never demotes off the healthy relay tier.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_path as cp
import shomescale_relayb as rb

PUB = "r11pubkeyPUBKEYr11pubkeyPUBKEYr11pubkeyPUBKEY0="
LAN_EP = "192.168.35.9:51820"
PUB_EP = "71.1.1.1:51820"
B_EP = "198.51.100.7:45001"
SHIM = "127.0.0.1:40123"          # option-B injection source

#: bench timers; the test clock doubles as the wall clock (wg staleness
#: is wall-based). direct_evidence_hold is tuned DOWN (a dead upward aim
#: must collapse in-window for the bounded-disturbance assertion).
BENCH = dict(probe_interval=1.0, demote_after=3, promote_hold=1.0,
             handshake_max_age=8.0, cooldown=2.0,
             direct_evidence_hold=3.0)


class Kernel:
    """Scriptable wg-show backend + write sink.

    Models the two kernel behaviours the pin lives on:
      * `wg set peer endpoint` (our sync_aims writes) stamps the endpoint
        but NEVER the handshake;
      * ANY authenticated packet (relay shim included) roams the endpoint
        to its source; only handshake packets advance latest-handshakes.
    """

    def __init__(self):
        self.hs = None
        self.rx = 0
        self.tx = 0
        self.endpoint = None
        self.writes = []          # endpoints applied via sync_aims

    # ---- wg show -----------------------------------------------------
    def runner(self, argv):
        assert argv[:3] == ["wg", "show", "wg0"], argv
        what = argv[3] if len(argv) > 3 else ""
        if what == "latest-handshakes":
            line = "none" if self.hs is None else "%d" % self.hs
            return 0, "%s\t%s\n" % (PUB, line)
        if what == "transfer":
            return 0, "%s\t%d\t%d\n" % (PUB, self.rx, self.tx)
        if what == "endpoints":
            line = "none" if self.endpoint is None else self.endpoint
            return 0, "%s\t%s\n" % (PUB, line)
        return 1, ""

    # ---- daemon actions ----------------------------------------------
    def apply(self, pub, endpoint):
        assert pub == PUB
        self.writes.append(endpoint)
        self.endpoint = endpoint      # write echo: hs does NOT move

    # ---- evidence per tick --------------------------------------------
    def relay_tick(self, wall, rekey=False):
        """A relayed packet lands: endpoint roams to the shim, rx grows;
        latest-handshakes only advances on a (relay-side) rekey."""
        self.endpoint = SHIM
        if rekey:
            self.hs = wall
        self.rx += 37

    def direct_tick(self, wall, ep):
        """A real packet arrives on the direct leg ep: it roams the
        endpoint TO ep and (handshake/response) advances latest-handshake.
        """
        self.endpoint = ep
        self.hs = wall
        self.rx += 37

    def silence_tick(self):
        pass    # nothing arrives; fields frozen


def ctx(lan=None, public=None, b=B_EP):
    rung = {cp.RELAY_UDP: b, "name": "b", "pubkey": PUB,
            "internal_ip": "100.64.0.9"}
    if lan:
        rung[cp.LAN_DIRECT] = lan
    if public:
        rung[cp.PUBLIC_DIRECT] = public
    return rung


class Clock:
    def __init__(self, t=1_700_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def build(clock, kicker=None):
    k = Kernel()
    pm = cp.PathManager(runner=k.runner, clock=clock, wall=clock,
                        kicker=kicker, **BENCH)
    return k, pm


def kinds(events):
    return [(e["from"], e["to"], e["kind"]) for e in events]


# ---------------------------------------------------------------------------
# Row 1 — DEFECT-1: relayed keepalive roaming during an upward window
# ---------------------------------------------------------------------------

class TestRelayedKeepaliveDuringUpwardProbe:
    def test_live_direct_leg_promotes_through_shim_roams(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        events = []

        # settle on RELAY_UDP, relay alive and carrying
        for i in range(3):
            k.relay_tick(clock.t, rekey=(i == 0 or i == 2))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        tr = pm._tracks[PUB]
        assert tr.state == cp.RELAY_UDP

        # the direct leg WORKS: every sync_aims re-assert triggers the
        # kernel re-handshake on it (<2 s live); between our asserts the
        # next relayed keepalive roams the endpoint back to the shim.
        aimed = False
        for i in range(12):
            aimed = tr.aim != tr.state
            if aimed:
                k.direct_tick(clock.t, PUB_EP)   # re-handshake on the aim
            else:
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)

        assert tr.state == cp.PUBLIC_DIRECT, kinds(events)
        promotes = [e for e in events if e["kind"] == "promote"]
        assert promotes and promotes[0]["from"] == cp.RELAY_UDP
        # the endpoint write IS issued to the aimed endpoint (the kernel
        # is what re-initiates after it)
        assert PUB_EP in k.writes

    def test_quiesce_machinery_is_gone(self):
        # Review #2/#4: the fix must not pause the live relay path.
        assert not hasattr(cp.PathManager, "_reconcile_quiesce")
        assert not hasattr(rb.ShimB, "set_quiesce")


# ---------------------------------------------------------------------------
# Row 2 — 3-rung ladder, permanently dead middle rung (live S2 topology)
# ---------------------------------------------------------------------------

class TestDeadMiddleRung:
    def test_recovers_to_lan_past_a_dead_public(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(lan=LAN_EP, public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = []

        # PHASE 1 — bring-up assumes the top rung, then everything goes
        # dark BEFORE the relay binds: LAN demotes, PUBLIC demotes, the
        # bottom rung exhausts to BLOCKED (silent: no evidence anywhere).
        for _ in range(10):
            clock.advance(1.0)
            events.extend(pm.tick())
        assert tr.state == cp.BLOCKED, kinds(events)

        # PHASE 2 — the option-B binding comes up and carries.
        for _ in range(3):
            k.relay_tick(clock.t, rekey=True)
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.RELAY_UDP, kinds(events)

        # PHASE 3 — recovery: PUBLIC stays dead (NAT<->NAT), LAN recovers.
        # Pre-fix this loop spun on PUBLIC forever (adjacent-only re-aim)
        # and LAN was never attempted.
        attempted = set()
        climb_from = len(events)
        for i in range(40):
            if tr.state == cp.LAN_DIRECT:
                break
            if tr.aim == cp.PUBLIC_DIRECT:
                attempted.add(cp.PUBLIC_DIRECT)
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            elif tr.aim == cp.LAN_DIRECT:
                attempted.add(cp.LAN_DIRECT)
                k.direct_tick(clock.t, LAN_EP)      # LAN recovered
            else:
                k.relay_tick(clock.t, rekey=(i % 4 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)

        # both rungs above the relay were attempted (adjacent-first)
        assert attempted == {cp.PUBLIC_DIRECT, cp.LAN_DIRECT}
        assert tr.state == cp.LAN_DIRECT, kinds(events[climb_from:])
        transitions = [e for e in events[climb_from:]
                       if e["kind"] in ("promote", "demote", "exhausted")]
        # exactly ONE real transition into LAN; the dead PUBLIC attempt
        # is evidence-only (retry_failed + per-rung skip), never a
        # transition and never a permanent pin
        assert kinds(transitions) == [(cp.RELAY_UDP, cp.LAN_DIRECT,
                                       "promote")], kinds(transitions)
        assert any(e["kind"] == "retry_failed" for e in events[climb_from:])


# ---------------------------------------------------------------------------
# Row 3 — own-write echo is NOT evidence (cold LAN candidate)
# ---------------------------------------------------------------------------

class TestWriteEchoIsNotEvidence:
    def test_cold_lan_never_promotes_until_a_real_handshake(self):
        clock = Clock()
        k, pm = build(clock)
        # start WITHOUT the LAN candidate: a single-rung relay bring-up
        pm.sync([ctx()])
        tr = pm._tracks[PUB]
        events = []
        for i in range(3):
            k.relay_tick(clock.t, rekey=(i == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.RELAY_UDP

        # A NEW get_peers payload advertises the LAN candidate (the cold
        # case): sync_aims echoes `endpoints == aim` immediately while
        # ZERO packets are ever received on it — relay rekeys keep the
        # handshake looking fresh. Pre-fix, LAN hold-0 promoted on this.
        pm.sync([ctx(lan=LAN_EP)])
        pm.take_transitions()
        assert tr.ladder == [cp.LAN_DIRECT, cp.RELAY_UDP]
        for i in range(10):
            if i % 4 == 1:
                pass   # SILENCE tick: samples the write ECHO (endpoint==
                       # aim from our own re-assert, hs = last relay
                       # rekey, zero packets on LAN) — pre-fix commit
                       # bait for LAN hold-0
            else:
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)   # echoes endpoint=LAN for the next tick

        assert tr.state == cp.RELAY_UDP          # NOT promoted on the echo
        assert not [e for e in events if e["kind"] == "promote"]
        assert any(e["kind"] == "retry_failed" for e in events)

        # the peer comes up for real on the LAN leg -> next window commits
        for i in range(20):
            if tr.state == cp.LAN_DIRECT:
                break
            if tr.aim == cp.LAN_DIRECT:
                k.direct_tick(clock.t, LAN_EP)
            else:
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.LAN_DIRECT


# ---------------------------------------------------------------------------
# Row 4 — no blackout, bounded dead-aim window
# ---------------------------------------------------------------------------

class TestNoBlackoutBoundedWindow:
    def test_dead_upward_aim_collapses_while_relay_keeps_carrying(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        events = []

        aim_open_tick = None
        rx_each = []
        windows = []          # (opened_wall, closed_wall) per retry_failed
        struck = []           # strike ledger on the failed rung at collapse
        for i in range(14):
            tr = pm._tracks[PUB]
            if tr.aim != tr.state and aim_open_tick is None:
                aim_open_tick = clock.t
            k.relay_tick(clock.t, rekey=(i % 2 == 0))   # relay carries ALL
            rx_each.append(k.rx)
            clock.advance(1.0)
            ev = pm.tick()
            events.extend(ev)
            for e in ev:
                if e["kind"] == "retry_failed" and aim_open_tick is not None:
                    windows.append((aim_open_tick, clock.t))
                    # R11: the collapse strikes the failed rung's ledger
                    # (two strikes => the next window aims past it; the
                    # ledger fair-cycles so nothing is pinned forever).
                    struck.append(tr.skip_until.get(cp.PUBLIC_DIRECT, 0))
                    aim_open_tick = None
            pm.sync_aims(k.apply)

        tr = pm._tracks[PUB]
        # never left the relay, never BLOCKED, no demotion events
        assert tr.state == cp.RELAY_UDP
        assert not [e for e in events if e["kind"] in
                    ("demote", "exhausted", "promote")]
        # relay data kept climbing THROUGH the whole upward window
        assert all(b > a for a, b in zip(rx_each, rx_each[1:]))
        # every dead-aim window is BOUNDED: it collapses within
        # direct_evidence_hold + one probe tick (never runs forever)
        assert windows, kinds(events)
        for opened, closed in windows:
            assert closed - opened <= BENCH["direct_evidence_hold"] + 1.0
        # every collapse LEFT ITS MARK on the strike ledger, and the
        # re-aim is gated by at least the 3-probe retry window (the
        # time-based skip of v2 was replaced by strikes for the fake-clock
        # lanes: wall-clock skip stamps are unobservable there)
        assert struck and all(s >= 1 for s in struck), struck
        opens = [o for o, _ in windows]
        for a, b in zip(opens, opens[1:]):
            assert b - a >= 3.0, (opens, struck)


# ---------------------------------------------------------------------------
# Row 5 — kick forcing function for the upward window (liveness only)
# ---------------------------------------------------------------------------

class TestKickForcingFunction:
    def test_upward_aim_from_relay_kicks_and_never_demotes(self):
        clock = Clock()
        kicks = []

        def kicker(name, ip):
            kicks.append((name, ip))
            return False          # dead direct leg: no ping reply

        k, pm = build(clock, kicker=kicker)
        pm.sync([ctx(public=PUB_EP)])
        events = []
        for i in range(14):
            # relay session alive but handshake idle (ages past kick
            # threshold): rx growth only, no rekeys after the first tick
            k.relay_tick(clock.t, rekey=(i == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)

        assert kicks, "upward window from relay must force handshakes"
        assert pm._tracks[PUB].state == cp.RELAY_UDP   # never demoted off
        assert not [e for e in events if e["kind"] in
                    ("demote", "exhausted")], kinds(events)


# ---------------------------------------------------------------------------
# Row 7 — LIVE-S2 commit starvation: a live session does NOT re-handshake
# ---------------------------------------------------------------------------

class TestFrozenHandshakeRxOnlyCommit:
    def test_commit_survives_frozen_handshake_on_a_live_direct_leg(self):
        """Demo-1 live finding: on a PUBLIC leg that heals early in the
        window the kernel never re-handshakes (endpoint already right,
        rekey ~120 s later). The handshake timestamp ages out of
        direct_evidence_hold while rx grows continuously on the aimed
        underlay. Attribution that stamps the HANDSHAKE EVENT starves the
        commit forever (aim_unattr stays reset every tick, so it never
        collapses either — the pair pins RELAY_UDP with perfect
        on-aim transfer). Attribution must stamp the OBSERVATION."""
        clock = Clock()
        bench = dict(BENCH, promote_hold=5.0, direct_evidence_hold=3.0)
        k = Kernel()
        pm = cp.PathManager(runner=k.runner, clock=clock, wall=clock,
                            **bench)
        pm.sync([ctx(public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = []

        # settle on RELAY_UDP carrying
        for i in range(3):
            k.relay_tick(clock.t, rekey=(i == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.RELAY_UDP

        # the direct leg heals: ONE handshake completes at the start of
        # the first upward window; from then on only session packets
        # ride it (rx grows, endpoint stays on the aim, hs FROZEN).
        hs_frozen_at = None
        for i in range(16):
            if tr.aim != tr.state:
                if hs_frozen_at is None:
                    k.direct_tick(clock.t, PUB_EP)     # the last handshake
                    hs_frozen_at = clock.t
                else:
                    k.endpoint = PUB_EP                # kernel keeps aim
                    k.rx += 37                         # session rides on it
            else:
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)

        assert tr.state == cp.PUBLIC_DIRECT, kinds(events)
        # ...and it committed long after the handshake itself went stale,
        # i.e. on rx attribution, not on handshake freshness
        assert clock.t - hs_frozen_at > bench["direct_evidence_hold"]


# ---------------------------------------------------------------------------
# Row 8 — co-located relay+peer on ONE underlay host (live-lab topology):
# settled-leg roam matching must be the FULL host:port tuple, or every
# observation of the direct :51820 endpoint is misread as a relay-leg roam
# on :42042 (same host!) and the upward commit starves forever.
# ---------------------------------------------------------------------------

CO_HOST = "87.99.140.176"
CO_PUB = "%s:51820" % CO_HOST
CO_RELAY = "%s:42042" % CO_HOST


class TestColocatedRelayHost:
    def test_direct_on_shared_host_is_not_a_relay_roam(self):
        clock = Clock()
        k = Kernel()
        pm = cp.PathManager(runner=k.runner, clock=clock, wall=clock,
                            **BENCH)
        pm.sync([ctx(public=CO_PUB, b=CO_RELAY)])
        tr = pm._tracks[PUB]
        events = []

        for i in range(3):
            k.relay_tick(clock.t, rekey=(i == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.RELAY_UDP
        assert tr.ctx.get(cp.RELAY_UDP) == CO_RELAY

        # heal: handshake on the DIRECT port of the SAME underlay host,
        # then session packets keep riding it (endpoint stays CO_PUB).
        for i in range(10):
            if tr.aim != tr.state:
                k.direct_tick(clock.t, CO_PUB)
            else:
                k.relay_tick(clock.t, rekey=(i % 2 == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)

        assert tr.state == cp.PUBLIC_DIRECT, kinds(events)

# ---------------------------------------------------------------------------
# Row 9 — keepalive cadence vs probe cadence (live v4 S2 demo, PUBLIC leg):
# both legs answer on a ~25 s keepalive cadence while the path engine probes
# every 10 s. rx therefore FLATLINES on the ticks between events, and the
# rx-streak promote_clock was reset by every such tick — the 300 s hold could
# never accumulate even though the window kept earning attributed on-aim
# evidence (live: window open 29 min, no collapse, commit only after an
# accidental 301 s uninterrupted rx streak). The hold must be allowed to
# accumulate while the window keeps proving the aimed leg, not only on ticks
# that happen to sample fresh bytes.
# ---------------------------------------------------------------------------

PROD9 = dict(probe_interval=10.0, demote_after=3, promote_hold=300.0,
             handshake_max_age=270.0, cooldown=60.0,
             direct_evidence_hold=120.0)


class TestKeepaliveCadenceStreakStarvation:
    def test_hold_accumulates_across_rx_flat_ticks(self):
        clock = Clock()
        k = Kernel()
        pm = cp.PathManager(runner=k.runner, clock=clock, wall=clock,
                            **PROD9)
        pm.sync([ctx(public=CO_PUB, b=CO_RELAY)])
        tr = pm._tracks[PUB]
        events = []

        # settle on RELAY_UDP carrying (relay keepalive ~25 s cadence)
        relay_next = clock.t + 25.0
        for _ in range(12):
            if clock.t >= relay_next:
                k.relay_tick(clock.t, rekey=True)
                relay_next += 25.0
            clock.advance(10.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        assert tr.state == cp.RELAY_UDP

        # direct leg WORKS but rides the cadence: every relay keepalive
        # roams the endpoint to the shim; the sync_aims re-assert that
        # follows earns a real handshake ~2 s later; in between the kernel
        # endpoint is OUR OWN WRITE ECHO and no bytes move on most ticks.
        # R11.1: the loop now models the DAEMON cadence (re-assert every
        # ~2.5 s, probe tick every 10 s) and the roam-repair handshake
        # completes 2 s AFTER the endpoint-changing re-assert that
        # provokes it — strict full-resolution write attribution needs
        # honest causality; the old loop stamped the repair at the exact
        # same instant as the write, an equality only the vulnerable
        # `hs >= int(aim_write_wall)` could admit.
        direct_next = None
        window_open = None
        promoted_at = None
        next_sample = clock.t + 10.0
        for _i in range(150 * 4):                    # 1500 s horizon
            if clock.t >= relay_next:
                k.relay_tick(clock.t)
                relay_next += 25.0
            if direct_next is not None and clock.t >= direct_next:
                k.direct_tick(clock.t, CO_PUB)
                direct_next = None
            clock.advance(2.5)
            pre_ep = k.endpoint          # what sync_aims will pre-read
            pm.sync_aims(k.apply)
            if pre_ep != k.endpoint and k.endpoint == CO_PUB:
                direct_next = clock.t + 2.0          # kernel re-initiation
            if clock.t >= next_sample:
                events.extend(pm.tick())
                next_sample += 10.0
                if window_open is None and tr.aim != tr.state:
                    window_open = clock.t
                if promoted_at is None and tr.state == cp.PUBLIC_DIRECT:
                    promoted_at = clock.t
                    break

        assert tr.state == cp.PUBLIC_DIRECT, kinds(events)
        promotes = [e for e in events if e["kind"] == "promote"]
        assert len(promotes) == 1 and promotes[0]["from"] == cp.RELAY_UDP
        # at most ONE evidence-only collapse (early-window attribution may
        # not start before the first roam-repair); never a state flip
        assert len([e for e in events
                    if e["kind"] == "retry_failed"]) <= 1
        # bounded recovery: hold (300 s) + one collapse cycle + cadence
        # slack — not the 29-minute starvation the pre-v5 streak rule
        # produced live (no collapse, healthy, aim held for 1767 s).
        assert window_open is not None
        assert promoted_at - window_open <= 300.0 + 180.0, (
            "hold starved: %.0fs from window open to commit"
            % (promoted_at - window_open))
