"""shomescale S4 tests: path state machine (hysteresis, soak, evidence).

Real wg output formats are fed through an injected runner; time is
injected; 1 h soaks run in simulated seconds. The fake is *aim-aware*:
evidence (handshake freshness, rx growth) only appears while the peer is
aimed at a path the fake network can actually deliver on — modelling that
one WG peer has exactly one endpoint at a time.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import (PathManager, LAN_DIRECT, OBSERVED_DIRECT, RELAY,
                         BLOCKED, parse_latest_handshakes, parse_transfer,
                         parse_endpoints)

PUB = "abcd1234pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYpUB="
OBS_EP = "71.1.1.1:40000"
REL_EP = "198.51.100.2:51820"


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


def ctx(**kw):
    base = {"name": "b", "pubkey": PUB, LAN_DIRECT: None,
            OBSERVED_DIRECT: OBS_EP, RELAY: REL_EP}
    base.update(kw)
    return [base]


def mgr(wg, clock, **kw):
    return PathManager(runner=wg.runner, clock=clock, wall=clock, **kw)


def feed(wg, pm, clock, alive):
    """Advance evidence per the machine's current aim: a fresh handshake
    and growing rx only when the aimed endpoint is in ``alive``."""
    aim = pm.aims().get("b")
    wg.endpoint[PUB] = aim
    if aim in alive:
        wg.handshake[PUB] = int(clock.t)   # real wg prints integer unix ts
        rx = wg.transfer.get(PUB, (0, 0))[0] + 37
        wg.transfer[PUB] = (rx, rx)
    # dead aim: fields frozen — handshake ages out, rx flat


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


class TestInitialSelection:
    def test_ladder_priority(self):
        wg, clock = FakeWG(), Clock()
        pm = mgr(wg, clock)
        ctxs = pm.peer_contexts(
            [{"name": "b", "pubkey": PUB, "endpoint": REL_EP,
              "local_endpoint": "192.168.35.9:51820",
              "observed_endpoint": OBS_EP, "nat_type": "eim"}],
            local_subnet="192.168.35.0/24", my_nat="eim",
            local_ip="192.168.35.5", exclude_name="me")
        assert ctxs[0][LAN_DIRECT] == "192.168.35.9:51820"
        pm.sync(ctxs)
        assert pm.aims() == {"b": "192.168.35.9:51820"}   # LAN wins

    def test_observed_only_when_both_eim(self):
        wg, clock = FakeWG(), Clock()
        pm = mgr(wg, clock)
        p = [{"name": "b", "pubkey": PUB, "endpoint": REL_EP,
              "observed_endpoint": OBS_EP, "nat_type": "edm"}]
        ctxs = pm.peer_contexts(p, my_nat="eim", exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] is None      # peer not eim
        pm.sync(ctxs)
        assert pm.aims() == {"b": REL_EP}            # falls to relay
        p[0]["nat_type"] = "eim"
        ctxs = pm.peer_contexts(p, my_nat="eim", exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] == OBS_EP

    def test_unknown_nat_never_enables_observed(self):
        wg, clock = FakeWG(), Clock()
        pm = mgr(wg, clock)
        p = [{"name": "b", "pubkey": PUB, "endpoint": REL_EP,
              "observed_endpoint": OBS_EP, "nat_type": "eim"}]
        ctxs = pm.peer_contexts(p, my_nat="unknown", exclude_name="me")
        assert ctxs[0][OBSERVED_DIRECT] is None


class TestDemotePromote:
    def _start_dead_observed(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())                       # obs + relay ladder
        assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT
        return wg, clock, pm

    def test_dead_observed_demotes_after_3_probes_once(self):
        wg, clock, pm = self._start_dead_observed()
        # probes 1..2: no handshake at all, not demoted yet
        events = []
        for _ in range(2):
            clock.advance(10)
            events.extend(pm.tick())
        assert events == []                       # 2 failures, not 3
        clock.advance(10)
        events = pm.tick()                        # 3rd failed probe
        assert len(events) == 1
        t = events[0]
        assert (t["from"], t["to"], t["kind"]) == (OBSERVED_DIRECT, RELAY, "demote")
        assert t["evidence"]["consecutive_failures"] == 3
        assert t["evidence"]["last_handshake_age"] is None
        assert pm.aims() == {"b": REL_EP}         # relay aim
        pm.take_transitions()                     # drain the demote event
        # everything dead below: exactly ONE terminal blocked event, then silence
        for _ in range(60):
            clock.advance(10)
            feed(wg, pm, clock, set())
            pm.tick()
        states = [ev["to"] for ev in pm.take_transitions()
                  if ev["from"] != ev["to"]]
        assert states == [BLOCKED]

    def test_stable_direct_no_transitions_1h_soak(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())
        total = 0
        for _ in range(360):                       # 1 h at 10 s
            clock.advance(10)
            feed(wg, pm, clock, {OBS_EP, REL_EP})  # everything fine
            total += len(pm.tick())
        assert total == 0, "1 h stable direct soak must produce zero transitions"
        assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT

    def test_kill_demotes_then_recover_promotes_once(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())
        # 10 min healthy direct
        for _ in range(60):
            clock.advance(10)
            feed(wg, pm, clock, {OBS_EP, REL_EP})
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT
        assert pm.take_transitions() == []
        # INTERFERENCE: direct dead, relay reachable. Established-path death
        # is detected via handshake aging (<= ~270 s) + 3 failed probes.
        demote = []
        for _ in range(45):
            clock.advance(10)
            feed(wg, pm, clock, {REL_EP})
            demote.extend(pm.tick())
            if demote:
                break
        assert [(t["from"], t["to"], t["kind"]) for t in demote] == \
            [(OBSERVED_DIRECT, RELAY, "demote")]
        assert pm.aims() == {"b": REL_EP}
        # session resumes on relay: healthy evidence while aimed there
        assert pm.state_snapshot()["b"]["state"] == RELAY
        pm.take_transitions()                     # drain the demote event
        # stable on relay for 5 min: no flapping
        for _ in range(30):
            clock.advance(10)
            feed(wg, pm, clock, {REL_EP})
            pm.tick()
        assert pm.take_transitions() == []
        # INTERFERENCE REMOVED: one retry -> establish -> hold -> promote
        promote = []
        for _ in range(300):
            clock.advance(10)
            feed(wg, pm, clock, {OBS_EP, REL_EP})
            promote.extend(pm.tick())
            if promote:
                break
        assert [(t["from"], t["to"], t["kind"]) for t in promote] == \
            [(RELAY, OBSERVED_DIRECT, "promote")]
        assert pm.aims() == {"b": OBS_EP}
        pm.take_transitions()                     # drain the promote event
        # stable afterwards: 10 min, zero transitions
        for _ in range(60):
            clock.advance(10)
            feed(wg, pm, clock, {OBS_EP, REL_EP})
            pm.tick()
        assert pm.take_transitions() == []

    def test_terminal_blocked_once_then_recover(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())
        for _ in range(40):                        # everything dead
            clock.advance(10)
            feed(wg, pm, clock, set())
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == BLOCKED
        evs = [e for e in pm.take_transitions() if e["from"] != e["to"]]
        assert [e["to"] for e in evs] == [RELAY, BLOCKED]   # each exactly once
        # further 10 min fully dead: NO more events (no relay<->blocked sawtooth)
        for _ in range(60):
            clock.advance(10)
            feed(wg, pm, clock, set())
            pm.tick()
        assert pm.take_transitions() == []
        # network comes back: exactly one recovery transition
        rec = []
        for _ in range(300):
            clock.advance(10)
            feed(wg, pm, clock, {OBS_EP, REL_EP})
            rec.extend(pm.tick())
            if rec:
                break
        assert [t["kind"] for t in rec] == ["recover"]
        assert pm.state_snapshot()["b"]["state"] in (OBSERVED_DIRECT, RELAY)

    def test_retry_cooldown_doubles(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())
        # initial demote obs->relay (obs never established)
        for _ in range(5):
            clock.advance(10)
            feed(wg, pm, clock, {REL_EP})
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] == RELAY
        # relay stays alive; every direct retry fails -> cooldown doubles
        cooldowns = []
        for _ in range(500):
            clock.advance(10)
            feed(wg, pm, clock, {REL_EP})
            pm.tick()
            cd = pm._tracks[PUB].cooldown
            if cd not in cooldowns:
                cooldowns.append(cd)
            if len(cooldowns) >= 3:
                break
        assert cooldowns == [60.0, 120.0, 240.0]
        # state never left relay throughout
        assert pm.state_snapshot()["b"]["state"] == RELAY
        real = [t for t in pm.take_transitions() if t["from"] != t["to"]]
        assert [(t["from"], t["to"]) for t in real] == [(OBSERVED_DIRECT, RELAY)]


class TestTickSpacing:
    def test_tick_enforces_probe_interval(self):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = mgr(wg, clock)
        pm.sync(ctx())
        assert pm.tick() == []            # first tick probes (failure 1)
        clock.advance(5)
        pm.tick()                          # within interval: no probe
        assert pm._tracks[PUB].fails == 1
        clock.advance(5)
        pm.tick()                          # t+10: exactly one more probe
        assert pm._tracks[PUB].fails == 2
