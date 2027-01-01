"""R11 DEFECT-1: RELAY_UDP pin — relayed keepalive roaming vs upward probe.

Live repro (t_5398efdd, R10-DEPLOY-LIVE-EVIDENCE.md DEFECT-1): once a pair
demotes onto RELAY_UDP with a live relay binding, it can never climb back to
a direct rung. The kernel WG peer endpoint roams to ANY authenticated
packet; the relayed keepalive every ~25 s is injected from
127.0.0.1:<shim port>, re-stamping the observed endpoint onto the shim, so
the R6.2c/D8b1 aim-evidence gate zeroes alive/healthy for the aimed direct
leg on every probe sample. Recovery needed a daemon restart.

The fake models the kernel race faithfully:

* relay->node injection authenticates from the shim: it stamps
  endpoint=shim AND advances latest-handshakes AND grows rx (~every 25 s);
* the kernel sends its OWN packets (rekey ~120 s, kick pings) to the
  CURRENT endpoint — once the shim is stamped, direct rekeys never reach
  the direct underlay. That is the trap: roaming both destroys the
  evidence AND re-points the kernel at the relay;
* the engine's sync_aims re-applies the aim exactly like the daemon's
  ``wg set peer endpoint`` (only when the aim changes; the engine never
  notices the roam and never re-writes — same as production).

Fix under test: PathManager._reconcile_quiesce — while an upward probe is
in flight FROM RELAY_UDP the engine opens a "quiesce window" (callback
relay_quiesce(pubkey, True/False)) during which the shim drops relay<->WG
data for that peer, so the direct leg's evidence is unopposed.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import (PathManager, PUBLIC_DIRECT, RELAY_UDP,
                         PROBE_INTERVAL)

PUB = "abcd1234pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYpUB="
PUB_EP = "198.51.100.2:51820"       # directory endpoint => PUBLIC_DIRECT
SHIM = "127.0.0.1:34567"            # option-B injection endpoint
RELAY_KEEPALIVE_TICKS = 2           # 25 s keepalive on 10 s probes
REKEY_TICKS = 12                    # kernel WG rekey ~120 s


class RoamingWG:
    """`wg show` fake whose endpoint FOLLOWS authenticated packets.

    ``set_quiesce`` stands in for ShimB/RelayBService.set_quiesce: while
    set, relay<->WG data is dropped exactly like the shim does.
    """

    def __init__(self, direct_alive=True):
        self.handshake = {}
        self.transfer = {}
        self.endpoint = {}
        self.direct_alive = direct_alive
        self.quiesced = False
        self.quiesce_calls = []       # (pub, on, tick)
        self.relay_stamps = 0
        self.relay_stamps_dropped = 0
        self.direct_stamps = 0
        self.ticks = 0

    def set_quiesce(self, pub, on):
        self.quiesce_calls.append((pub, bool(on), self.ticks))
        self.quiesced = bool(on)

    def grow_rx(self, n):
        rx = self.transfer.get(PUB, (0, 0))[0] + n
        self.transfer[PUB] = (rx, rx)

    def step(self, now, aim):
        self.ticks += 1
        relay_tick = self.ticks % RELAY_KEEPALIVE_TICKS == 0
        if relay_tick:
            if self.quiesced:
                # ShimB would drop this frame (R11 quiesce window).
                self.relay_stamps_dropped += 1
            else:
                # Relayed keepalive authenticates over the shim: the
                # kernel endpoint ROAMS to 127.0.0.1:<shim>, handshake
                # advances, rx grows — all "evidence" of the RELAY leg.
                self.endpoint[PUB] = SHIM
                self.handshake[PUB] = int(now)
                self.grow_rx(272)
                self.relay_stamps += 1
        # Kernel rekey goes to the CURRENT endpoint: it can only complete
        # on the direct underlay while the endpoint still points there
        # (this is exactly what shim roaming steals from an upward probe).
        if (self.ticks % REKEY_TICKS == 0 and self.direct_alive
                and aim and aim != SHIM
                and self.endpoint.get(PUB) == aim):
            self.handshake[PUB] = int(now)
            self.grow_rx(64)
            self.direct_stamps += 1
        # A pair recovering onto a working direct leg carries real
        # traffic (mesh data, the lab ping): rx grows EVERY window while
        # the aimed leg delivers — the PROMOTE_HOLD streak condition.
        if (self.direct_alive and self.quiesced and aim and aim != SHIM
                and self.endpoint.get(PUB) == aim):
            self.grow_rx(32)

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
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def relayed_ctx():
    """One peer toward a bound option-B relay with a public directory
    endpoint: the live S2 shape (PUBLIC_DIRECT directly above RELAY_UDP)."""
    return [{"name": "b", "pubkey": PUB, PUBLIC_DIRECT: PUB_EP,
             "nat_type": "strict", "internal_ip": "100.64.0.9",
             RELAY_UDP: SHIM}]


def drive(wg, pm, clock, seconds, kicker=None):
    """One daemon path-loop iteration per PROBE_INTERVAL: evidence, tick,
    then the fast re-aim the production thread performs (sync_aims)."""
    events = []
    for _ in range(max(1, int(seconds / PROBE_INTERVAL))):
        clock.advance(PROBE_INTERVAL)
        wg.step(clock.t, pm.aims().get("b"))
        events.extend(pm.tick())
        pm.sync_aims(lambda pk, ep: wg.endpoint.__setitem__(PUB, ep))
    return events


def settle_on_relay(wg, pm, clock):
    """Healthy RELAY_UDP: shim stamps fresh handshakes + growing rx."""
    drive(wg, pm, clock, 30)
    assert pm.state_snapshot()["b"]["state"] == RELAY_UDP


def live_kicker(wg):
    """Kicker whose ping answer rides the AIMED leg: real data (rx grows),
    arriving from the direct underlay (endpoint stays on the aim)."""
    def kicker(peer_name, ip):
        wg.grow_rx(64)
        return True
    return kicker


class TestDefect1Repro:
    def test_relayed_keepalive_roaming_pins_the_pair_without_quiesce(self):
        """DEFECT-1 reproduction (the row the current matrix missed: relay
        ALIVE AND CARRYING during a promotion window). Direct underlay
        would work, but roaming steals the kernel endpoint AND the rekey
        target, so no promotion ever commits: stuck RELAY_UDP with
        retry_failed evidence endpoint 127.0.0.1:<shim>, exactly the live
        signature."""
        wg = RoamingWG(direct_alive=True)
        clock = Clock()
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock)
        pm.sync(relayed_ctx())        # no relay_quiesce: shipped behaviour
        settle_on_relay(wg, pm, clock)
        events = drive(wg, pm, clock, 1800)   # 30 simulated minutes
        promotes = [e for e in events
                    if e["kind"] == "promote" and e["to"] == PUBLIC_DIRECT]
        assert not promotes, (
            "DEFECT-1 must reproduce pre-fix: roaming vetoes promotion "
            "while the relay binding carries keepalives")
        assert wg.direct_stamps == 0, (
            "pre-fix the kernel never re-keys on the direct underlay "
            "(endpoint is pinned at the shim) — the trap this test pins")
        retry = [e for e in events if e["kind"] == "retry_failed"]
        assert retry, "attempts must collapse honestly (retry_failed)"
        assert all(e["evidence"]["endpoint"] == SHIM for e in retry)
        assert pm.state_snapshot()["b"]["state"] == RELAY_UDP


class TestQuiesceFix:
    def test_promotes_when_quiesce_window_suppresses_relay_evidence(self):
        """Fix: the engine opens the window with the upward aim; with the
        relay stream silenced the direct rekeys + kick answers accrue
        honest same-endpoint evidence and the pair RECOVERS (live card
        requirement: recovery when unblocked)."""
        wg = RoamingWG(direct_alive=True)
        clock = Clock()
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         relay_quiesce=wg.set_quiesce,
                         kicker=live_kicker(wg))
        pm.sync(relayed_ctx())
        settle_on_relay(wg, pm, clock)
        # a healthy RELAY_UDP peer aims up within one tick, so the window
        # may already be open right after settling — that is correct.
        assert wg.relay_stamps > 0, "relay leg carried during settle"
        events = drive(wg, pm, clock, 1800)
        assert wg.quiesce_calls[0][1] is True, \
            "the first quiesce call opens the window when aiming up"
        assert all(c[0] == PUB for c in wg.quiesce_calls)
        assert wg.relay_stamps_dropped > 0, ("relay stream must be "
                                             "suppressed during the window")
        assert wg.direct_stamps > 0, "kernel rekeys land on the direct leg"
        promotes = [e for e in events
                    if e["kind"] == "promote" and e["to"] == PUBLIC_DIRECT]
        assert promotes, "the working direct leg must commit"
        closes = [c for c in wg.quiesce_calls if not c[1]]
        assert closes, "commit must close the window"
        assert closes[0][2] >= wg.quiesce_calls[0][2]
        assert wg.quiesced is False, "shim resumed after promotion"
        st = pm.state_snapshot()["b"]
        assert st["state"] == PUBLIC_DIRECT

    def test_window_closes_on_collapse_when_direct_is_dead(self):
        """No oscillation regression: a dead direct aim collapses (one
        retry_failed per attempt), the window closes so the relay carries
        again, and the pair stays honestly on RELAY_UDP."""
        wg = RoamingWG(direct_alive=False)
        clock = Clock()
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         relay_quiesce=wg.set_quiesce)
        pm.sync(relayed_ctx())
        settle_on_relay(wg, pm, clock)
        events = drive(wg, pm, clock, 900)
        assert [e for e in events if e["kind"] == "promote"] == []
        retry = [e for e in events if e["kind"] == "retry_failed"]
        assert retry
        opens = [c for c in wg.quiesce_calls if c[1]]
        closes = [c for c in wg.quiesce_calls if not c[1]]
        assert opens and closes, "windows open on aim-up and close on collapse"
        assert wg.quiesce_calls[-1][1] is False, \
            "the LAST call leaves the shim resumed (refresh design: the " \
            "engine re-asserts the flag every open tick, then one close)"
        assert wg.quiesced is False
        assert pm.state_snapshot()["b"]["state"] == RELAY_UDP
        # the relay leg carries again after the collapse (shim resumed)
        assert wg.relay_stamps > 0

    def test_kick_only_in_quiesced_window_and_bounds_the_attempt(self):
        """R11 kick policy: settled on a relay tier the peer is never
        kicked (pre-R11 rule intact); inside the quiesced upward window
        the kick is the only active evidence source — a dead leg is
        judged against the tight kick threshold, so a failed attempt
        costs a bounded ~minute of silence, not a full max-age window."""
        wg = RoamingWG(direct_alive=False)
        clock = Clock()
        kicked = []

        def kicker(peer_name, ip):
            kicked.append(peer_name)
            return False          # dead direct leg: nothing answers

        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         relay_quiesce=wg.set_quiesce, kicker=kicker)
        pm.sync(relayed_ctx())
        settle_on_relay(wg, pm, clock)
        assert kicked == [], "settled relay tier is never kicked"
        events = drive(wg, pm, clock, 300)
        assert kicked, "quiesced upward window must be kickable"
        retry = [e for e in events if e["kind"] == "retry_failed"]
        assert retry, "kick-judged dead leg collapses fast (< 300 s)"
        tr = pm._tracks[PUB]
        assert tr.relay_quiesced is False, "release on collapse"

    def test_removed_peer_never_leaves_the_shim_quiesced(self):
        wg = RoamingWG(direct_alive=True)
        clock = Clock()
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         relay_quiesce=wg.set_quiesce,
                         kicker=live_kicker(wg))
        pm.sync(relayed_ctx())
        settle_on_relay(wg, pm, clock)
        tr = pm._tracks[PUB]
        for _ in range(10):
            drive(wg, pm, clock, PROBE_INTERVAL)
            if tr.relay_quiesced:
                break
        assert tr.relay_quiesced, "upward window is exercisable"
        pm.sync([])                      # peer vanishes from the netmap
        assert (PUB, False, ) in [(c[0], c[1])
                                  for c in wg.quiesce_calls], \
            "removal must release the quiesce"
        assert wg.quiesced is False
