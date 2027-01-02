"""R11.1-FIX (t_aeef6f99) — DEFECT-EDGE-RX: path-label mis-attribution
+ re-aim erasure regression rows.

Live RCA: /root/shomescale-deploy/v1.1.1/E2E-TEST.md §DEFECT-EDGE-RX.
Rows (mechanism -> assertion):

  A. Re-aim erasure forges promotion evidence (mechanism 2): a relayed
     keepalive landing in the sample->write window has its shim stamp
     erased by the same tick's re-assert; the next sample sees
     endpoint==aim with fresh (whole-second) rx/handshake. MUST NOT
     attribute, MUST NOT commit a rung.
  B. Positive control for A: honest direct recovery (relay quiet, the
     re-initiation the re-assert provokes completes AFTER the write
     crossed its second) still promotes — DEFECT-1's anti-pinning
     contract stays intact.
  C. Live-flow destruction (mechanism 3): a roamed DIRECT tuple that
     demonstrably carries traffic must NOT be overwritten by the static
     aim re-assert; when the flow goes silent the re-assert resumes.
  C2. Same-host roamed NAT tuple (the live edge case:
     71.163.206.121:27535 vs aim :51820): host-level attribution may
     still commit the rung on honest evidence, and the commit must not
     instantly erase the flow that earned it.
  D. Retention blindness (mechanism 1): a SETTLED direct rung with a
     live relay leg gets the honesty marker (roam_suspect + assumed +
     why/render text) on the first shim observation and a single
     kind=roam_demote transition onto its own relay rung after the
     demote window — never earlier, never onto a non-evidenced rung,
     and never for a genuinely-carried direct leg (D2) or a legitimately
     loopback-aimed rung (D3).
  E. Cosmetic: accept_dns=false is an operator choice — the daemon must
     not bump dns_apply_failures / last_error for it (source gate).

The Kernel below models the real two behaviours the defect lives on:
latest-handshakes is WHOLE-SECOND FLOORED (like `wg`), and any
authenticated packet roams the endpoint to its source while `wg set
endpoint` rewrites it without touching the handshake stamp.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_path as cp

PUB = "r111pubkeyPUBKEYr111pubkeyPUBKEYr111pubkeyPUBKEY="
LAN_EP = "192.168.35.9:51820"
PUB_EP = "71.1.1.1:51820"
B_EP = "198.51.100.7:45001"
SHIM = "127.0.0.1:40123"            # option-B injection source
ROAM_EP = "203.0.113.9:27535"       # foreign roamed NAT tuple
ROAM_SAME_HOST = "71.163.206.121:27535"
AIM_SAME_HOST = "71.163.206.121:51820"

#: bench timers. roam_demote_window derives as
#: handshake_max_age + demote_after * probe_interval = 11 s.
BENCH = dict(probe_interval=1.0, demote_after=3, promote_hold=1.0,
             handshake_max_age=8.0, cooldown=2.0,
             direct_evidence_hold=3.0)


class Kernel:
    """Scriptable wg-show backend + write sink (whole-second handshakes).

    Same contract as the R11 harness, plus sub-second landing times:
      * `wg set peer endpoint` stamps the endpoint, NEVER the handshake;
      * ANY authenticated packet roams the endpoint to its source;
      * latest-handshake advances only on handshake completions and is
        FLOORED to whole seconds — exactly the resolution asymmetry the
        v1.1.1 `hs >= int(aim_write_wall)` predicate leaked.
    """

    def __init__(self):
        self.hs = None
        self.rx = 0
        self.tx = 0
        self.endpoint = None
        self.writes = []

    # ---- wg show -------------------------------------------------------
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

    # ---- daemon actions -------------------------------------------------
    def apply(self, pub, endpoint):
        assert pub == PUB
        self.writes.append(endpoint)
        self.endpoint = endpoint      # write echo: hs does NOT move

    # ---- wire events (wall = full resolution; kernel floors hs) --------
    def relay_keepalive(self, wall, rekey=False):
        """A relayed packet lands: endpoint roams to the shim, rx grows.
        latest-handshakes advances only on a relay-side handshake
        completion — floored to whole seconds."""
        self.endpoint = SHIM
        if rekey:
            self.hs = int(wall)
        self.rx += 37

    def direct_packet(self, wall, ep):
        """Data-plane packet on direct leg ep: roams endpoint, no hs."""
        self.endpoint = ep
        self.rx += 37

    def direct_handshake(self, wall, ep):
        """Handshake completed at `wall` on ep: stamps endpoint AND the
        floored handshake."""
        self.endpoint = ep
        self.hs = int(wall)
        self.rx += 37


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


def build(clock):
    k = Kernel()
    pm = cp.PathManager(runner=k.runner, clock=clock, wall=clock, **BENCH)
    return k, pm


def settle_relay(k, pm, clock, ticks=3):
    """Bring the pair up and keep it RELAY-carried (alive + fresh)."""
    events = []
    for i in range(ticks):
        k.relay_keepalive(clock.t, rekey=(i == 0))
        clock.advance(1.0)
        events.extend(pm.tick())
        pm.sync_aims(k.apply)
    return events


def kinds(events):
    return [(e["from"], e["to"], e["kind"]) for e in events]


def state_transitions(events):
    return [k_ for k_ in kinds(events) if k_[0] != k_[1]]


# ---------------------------------------------------------------------------
# Row A — keepalive injected into the sample->write window must NOT
#         commit a rung (re-aim erasure, mechanism 2)
# ---------------------------------------------------------------------------

class TestReAimErasureCannotForge:
    def _run_forge_loop(self, iters=16):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = settle_relay(k, pm, clock)

        for i in range(iters):
            events.extend(pm.tick())                  # sample at T
            # relayed keepalive lands in the sample->write window; every
            # so often it completes a (relay-side) handshake — the exact
            # signal v1.1.1's `hs >= int(aim_write_wall)` admitted.
            k.relay_keepalive(clock.t + 0.4, rekey=(i % 3 == 1))
            clock.advance(0.6)
            pm.sync_aims(k.apply)                     # re-assert ERASES
            clock.advance(0.4)                        # next sample time
            if tr.aim != tr.state:
                assert tr.aim_direct_at is None, (
                    "attribution stamped from an erased window packet "
                    "at t=%.1f" % clock.t)
        return k, pm, tr, events

    def test_no_promotion_and_honest_collapse(self):
        k, pm, tr, events = self._run_forge_loop()
        assert tr.state == cp.RELAY_UDP, kinds(events)
        assert not [e for e in events if e["kind"] == "promote"], \
            kinds(events)
        # the window is honest about WHY: it collapses as unattributed
        # (retry_failed), never a state change
        assert any(e["kind"] == "retry_failed" for e in events)
        assert not state_transitions(events)

    def test_endpoint_stays_forged_but_attribution_stays_empty(self):
        # sanity on the scenario itself: the samples DO keep seeing
        # endpoint==aim with fresh rx (the v1.1.1 forge input), i.e. the
        # row is exercising erasure, not a vacuous setup.
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        settle_relay(k, pm, clock)
        events = []
        saw_erased = False
        for i in range(8):
            events.extend(pm.tick())
            k.relay_keepalive(clock.t + 0.4, rekey=(i % 2 == 1))
            clock.advance(0.6)
            pm.sync_aims(k.apply)
            clock.advance(0.4)
            ep = k.runner(["wg", "show", "wg0", "endpoints"])[1]
            if PUB_EP in ep and k.rx:
                saw_erased = True
        assert saw_erased, "scenario never reached the erase state"


# ---------------------------------------------------------------------------
# Row B — positive control: honest recovery through re-asserts still
#         promotes (DEFECT-1 anti-pinning preserved)
# ---------------------------------------------------------------------------

class TestHonestRecoveryStillPromotes:
    def test_direct_recovery_after_quiet_relay_promotes(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = settle_relay(k, pm, clock)

        promoted = None
        for _i in range(20):
            events.extend(pm.tick())
            clock.advance(0.5)
            pm.sync_aims(k.apply)          # re-assert; marks only changes
            clock.advance(0.2)
            if k.endpoint == PUB_EP:
                # kernel re-initiation provoked by the endpoint-changing
                # write completes HONESTLY after it (>= 1 s later —
                # strictly past the re-assert's second)
                k.direct_handshake(clock.t + 0.7, PUB_EP)
            clock.advance(0.3)
            if tr.state == cp.PUBLIC_DIRECT:
                promoted = clock.t
                break
        assert promoted is not None, kinds(events)
        promotes = [e for e in events if e["kind"] == "promote"]
        assert promotes and promotes[0]["from"] == cp.RELAY_UDP
        assert promotes[0]["to"] == cp.PUBLIC_DIRECT
        assert len(state_transitions(events)) == 1


# ---------------------------------------------------------------------------
# Row C — re-assert must NOT erase a roamed direct flow (mechanism 3)
# ---------------------------------------------------------------------------

class TestReassertMustNotEraseRoamedFlow:
    def _flow_loop(self, k, pm, clock, live, ticks):
        events = []
        for n in range(ticks):
            if live:
                if n % 3 == 0:
                    # relay-side rekey keeps the SESSION fresh (the
                    # keepalive lands first; the flow re-roams the
                    # endpoint to its own tuple before the sample —
                    # exactly what a working direct session does)
                    k.relay_keepalive(clock.t - 0.5, rekey=True)
                k.direct_packet(clock.t, ROAM_EP)   # two-way traffic
            events.extend(pm.tick())
            clock.advance(0.5)
            pm.sync_aims(k.apply)
            clock.advance(0.5)
        return events

    def test_live_flow_survives_windows_and_write_resumes_on_silence(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = settle_relay(k, pm, clock)
        # A pre-flow window may legitimately re-aim once (kernel was on
        # the shim, no flow to protect yet — the DEFECT-1 forcing
        # function). The assertion below is about writes AFTER the flow
        # started.
        n0 = len(k.writes)
        with_hs = list(events)
        # the roamed tuple needs a session: relay provided it; traffic
        # now flows on ROAM_EP (foreign host vs aim PUB host).
        for i in range(6):
            with_hs.extend(self._flow_loop(k, pm, clock, live=True,
                                           ticks=1))
            assert tr.live_roam_ep == ROAM_EP, i
        # the static DIRECT aim was NEVER written over the live flow —
        # even though upward windows opened and closed across those
        # ticks. (Relay-class re-anchors to B_EP are allowed: they
        # degrade egress gracefully to the working relay, they are never
        # blackhole-class.)
        assert [w for w in k.writes[n0:] if w != B_EP] == [], \
            "re-assert overwrote the live roamed flow"
        writes_before = len(k.writes)
        assert tr.state == cp.RELAY_UDP, kinds(with_hs)
        assert not [e for e in with_hs if e["kind"] == "promote"]
        # flow dies: the pair does NOT go silent — relay keepalives
        # keep landing (the relay carries), roaming the endpoint back to
        # the shim. Protection must clear on that observation (relay
        # demonstrably carries; shim roams are never protected —
        # DEFECT-1) and the re-assert must resume immediately.
        writes_before = len(k.writes)
        for _n in range(8):
            k.relay_keepalive(clock.t, rekey=True)
            events.extend(pm.tick())
            clock.advance(0.5)
            pm.sync_aims(k.apply)
            clock.advance(0.5)
        assert tr.live_roam_ep is None
        assert k.writes[writes_before:], \
            "re-assert did not resume after the flow died"


# ---------------------------------------------------------------------------
# Row C2 — same-host roamed NAT tuple (the live edge case)
# ---------------------------------------------------------------------------

class TestSameHostRoamPromotesWithoutErasure:
    def test_promote_on_flow_evidence_keeps_the_flow(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(public=AIM_SAME_HOST)])
        tr = pm._tracks[PUB]
        events = settle_relay(k, pm, clock)
        n0 = len(k.writes)   # pre-flow re-aims are legitimate (no flow)

        for _i in range(12):
            # the flow keeps completing honest handshakes on the roamed
            # tuple (host == aim host, dynamic NAT port)
            k.direct_handshake(clock.t, ROAM_SAME_HOST)
            events.extend(pm.tick())
            clock.advance(0.5)
            pm.sync_aims(k.apply)      # live-roam guard must skip it
            clock.advance(0.5)
            if tr.state == cp.PUBLIC_DIRECT:
                break
        assert tr.state == cp.PUBLIC_DIRECT, kinds(events)
        promotes = [e for e in events if e["kind"] == "promote"]
        assert len(promotes) == 1 and len(state_transitions(events)) == 1
        # once the flow existed, the static :51820 was never written
        # over the working tuple — before OR across the commit
        # transition (post-commit sig transition included).
        assert k.writes[n0:] == []
        assert k.endpoint == ROAM_SAME_HOST


# ---------------------------------------------------------------------------
# Row D — retention blindness: settled DIRECT rung + live relay leg
# ---------------------------------------------------------------------------

class TestSettledDirectHonesty:
    def _settle_lan_with_shim(self, k, pm, clock):
        events = []
        for i in range(3):
            k.relay_keepalive(clock.t, rekey=(i == 0))
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
        return events

    def test_marker_then_single_roam_demote(self):
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(lan=[LAN_EP], public=PUB_EP)])
        tr = pm._tracks[PUB]
        assert tr.state == cp.LAN_DIRECT

        events = self._settle_lan_with_shim(k, pm, clock)
        assert tr.state == cp.LAN_DIRECT           # not prematurely
        assert tr.roam_suspect is True             # honest from #1 shim
        snap = pm.state_snapshot()["b"]
        assert snap["evidence"].get("roam_suspect") is True
        assert snap["evidence"].get("assumed") is True
        assert snap["evidence"]["endpoint"] == SHIM
        assert "ASSUMED" in snap["reason"] and "relay" in snap["reason"]
        rendered = cp.render_ladder(pm.state_snapshot())
        assert "label ASSUMED" in rendered
        # no upward window opens under the marker (the re-assert would
        # erase the very stamps the honesty rule reads)
        assert tr.aim == tr.state
        demotes = [e for e in events if e["kind"] == "roam_demote"]
        assert not demotes, "demoted before the demote window elapsed"

        # keep riding the relay until the window elapses (11 s bench)
        for _ in range(12):
            k.relay_keepalive(clock.t, rekey=True)
            clock.advance(1.0)
            events.extend(pm.tick())
            pm.sync_aims(k.apply)
            if tr.state != cp.LAN_DIRECT:
                break

        demotes = [e for e in events if e["kind"] == "roam_demote"]
        assert len(demotes) == 1, kinds(events)
        assert demotes[0]["from"] == cp.LAN_DIRECT
        assert demotes[0]["to"] == cp.RELAY_UDP
        assert demotes[0]["evidence"]["endpoint"] == SHIM
        assert tr.state == cp.RELAY_UDP
        # exactly ONE state transition: no oscillation
        assert state_transitions(events) == \
            [("LAN_DIRECT", "RELAY_UDP", "roam_demote")], \
            kinds(events)

    def test_carried_direct_rung_is_never_demoted(self):
        # D2 positive control: bytes observed on a REAL underlay tuple
        # = attributed sample; the rule must never fire.
        clock = Clock()
        k, pm = build(clock)
        pm.sync([ctx(lan=[LAN_EP], public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = []
        for _i in range(30):
            k.direct_handshake(clock.t, LAN_EP)
            events.extend(pm.tick())
            clock.advance(1.0)
            pm.sync_aims(k.apply)
        assert tr.state == cp.LAN_DIRECT, kinds(events)
        assert tr.roam_suspect is False
        assert not [e for e in events if e["kind"] == "roam_demote"]

    def test_loopback_aimed_rung_is_never_suspect(self):
        # D3: co-located LAN candidate ON the loopback underlay:
        # observation == own aimed underlay is attributed by
        # construction (mirrors the upward relay-aim rule). Never mark,
        # never demote.
        clock = Clock()
        k, pm = build(clock)
        loop_ep = "127.0.0.1:51899"
        pm.sync([ctx(lan=[loop_ep], public=PUB_EP)])
        tr = pm._tracks[PUB]
        events = []
        for _i in range(30):
            k.direct_handshake(clock.t, loop_ep)
            events.extend(pm.tick())
            clock.advance(1.0)
            pm.sync_aims(k.apply)
        assert tr.state == cp.LAN_DIRECT, kinds(events)
        assert tr.roam_suspect is False
        assert not [e for e in events if e["kind"] == "roam_demote"]


# ---------------------------------------------------------------------------
# Row E — cosmetic: accept_dns=false is not an apply failure
# ---------------------------------------------------------------------------

class TestDnsOperatorChoiceNotError:
    def test_operator_choice_leg_gates_the_failure_bookkeeping(self):
        here = os.path.join(os.path.dirname(__file__), "..",
                            "client_daemon.py")
        with open(here) as f:
            src = f.read()
        # slice the refusal branch only (from the applied-check to the
        # applied-else) — anchoring anywhere earlier hits the
        # accept_dns= kwarg of the call itself and proves nothing.
        i = src.index('if not st.get("applied"):')
        j = src.index("elif telemetry is not None:")
        block = src[i:j]
        choice = block.index('not config.get("accept_dns", True)')
        bump = block.index('diag.bump("dns_apply_failures")')
        rec = block.index('diag.record_error("dns_not_applied"')
        # the operator-choice branch precedes ALL failure bookkeeping
        assert choice < bump and choice < rec
        # ...and the genuine-failure bookkeeping still exists (R7-T7)
        assert "dns policy not applied" in block[choice:]
