"""shomescale client: five-state connection ladder v2 with hysteresis (S4b).

Tiers, best to worst (R1 delta D1 — the reference model has three *tiers*:
direct, peer relay, DERP; the direct tier has two rungs):

    DIRECT_LAN   same_subnet() local_endpoint fast path                    best
    DIRECT_WAN   observed-endpoint / hole-punched direct (both sides EIM)
    PEER_RELAY   relayed through another tailnet member (stub, see below)
    DERP_RELAY   control-plane-supplied fallback endpoint, always there
    BLOCKED      terminal — nothing reachable

**Bring-up starts at DERP_RELAY, not at the top of the ladder** (R1 D2):
"All connections start as relayed through a DERP server, and Tailscale then
tries to upgrade them to a direct connection." The relay rung is the
always-available signalling channel, it creates the NAT binding the
observed-endpoint trick depends on, and it removes the ~30 s hole that
direct-first leaves when nothing is mutually reachable. Promotion then
walks *up* the ladder on evidence; demotion walks *down*.

Ranking is absolute (R1 D1): a direct path always outranks a peer-relayed
path, and peer-relayed outranks DERP, even when the worse path was
established first. The machine enforces this by construction: transitions
are strictly between adjacent rungs of the peer's own ladder, state follows
rank order, and a better rung is only *committed* after it shows completed
handshakes with increasing transfer of its own.

PEER_RELAY is a rung in the ladder but not yet a dataplane: the rung only
appears when the ``relay`` feature flag is on AND the control plane supplies
a ``peer_relay_endpoint`` for the peer (S5a, t_8cf58e0d, lands both). With
the flag off (default) the ladder is ``DIRECT_LAN > DIRECT_WAN >
DERP_RELAY > BLOCKED`` and ``DERP_RELAY`` points at the control-plane
endpoint exactly as S4's ``RELAY`` did — but the state names and ordering
are the real ones.

All health evidence comes from ``wg show`` only — latest-handshakes,
transfer, endpoints — never packets of our own. Hysteresis constants
(explicit, tested; exported as ``HYSTERESIS`` for diagnostics):

- ``PROBE_INTERVAL`` (10 s) between health probes;
- demote one rung after ``DEMOTE_AFTER`` (3) consecutive failed probes;
  a path "failed" means *no completed handshake ever* or a handshake older
  than ``HANDSHAKE_MAX_AGE`` (270 s = 2 rekey intervals + margin), so the
  worst-case death-detection window for a once-healthy path is
  ``HANDSHAKE_MAX_AGE + DEMOTE_AFTER * PROBE_INTERVAL`` = 300 s
  (``DEMOTE_WINDOW``);
- promote one rung when the aimed rung is healthy (completed handshake)
  AND its ``transfer`` has been increasing for ``PROMOTE_HOLD`` (300 s),
  at most one rung per 3-probe window;
- after a demotion or a failed promotion, the next rung above may only be
  tried once ``COOLDOWN`` (60 s) has passed; a *failed promotion* doubles
  the cooldown (cap ``COOLDOWN_CAP`` 900 s), so a flapping path produces
  one transition per doubling window, never a sawtooth;
- every transition carries the evidence that caused it and is reported to
  the control plane via ``report_path`` (``state_snapshot`` includes the
  per-peer ladder, tier, aim and last evidence so a dashboard can explain
  *why* a pair is relayed; netcheck-shaped fields arrive with S4c).

Probe semantics note (kernel WG): ``latest-handshakes`` only advances on
handshake completion, and keep-alives do not touch it, so "dead" is decided
as *no completed handshake ever* OR *handshake older than 2.5 rekey
intervals* — an active session rekeys well inside the threshold; a dead
path produces no completions at all. Promotion additionally requires
increasing ``transfer``, which an idle keep-alive-only session never shows —
conservative by design.
"""

import logging
import subprocess
import time

logger = logging.getLogger("shomescale-path")

# ---------------------------------------------------------------------------
# Ladder states (R1 D1). Values are the state names themselves: they are
# what ``report_path`` and ``shomescale diag`` show, and what the QA
# acceptance matrix (NAT-02) pins.
# ---------------------------------------------------------------------------

DIRECT_LAN = "DIRECT_LAN"
DIRECT_WAN = "DIRECT_WAN"
PEER_RELAY = "PEER_RELAY"
DERP_RELAY = "DERP_RELAY"
BLOCKED = "BLOCKED"

#: Ladder order, best -> worst. QA-N NAT-02 pins this exact export.
PATH_ORDER = (DIRECT_LAN, DIRECT_WAN, PEER_RELAY, DERP_RELAY, BLOCKED)

# Back-compat alias for the module's old public name (S4).
PATH_PRIORITY = PATH_ORDER

# ---------------------------------------------------------------------------
# Hysteresis thresholds (explicit constants, unit-tested).
# ---------------------------------------------------------------------------

PROBE_INTERVAL = 10.0      # s between health probes
DEMOTE_AFTER = 3           # consecutive failed probes => demote one rung
PROMOTE_HOLD = 300.0       # s of increasing transfer to commit a promotion
COOLDOWN = 60.0            # s before the rung above may be (re)tried
COOLDOWN_CAP = 900.0       # doubling cap after a failed promotion
# 2 WG rekey intervals (120 s) + margin: a live session rekeys well inside.
HANDSHAKE_MAX_AGE = 270.0

#: Worst-case death-detection window at default thresholds: handshake
#: staleness dominates, then DEMOTE_AFTER probes confirm. Published so the
#: netns tests and ``diag`` quote the same numbers the machine enforces.
DEMOTE_WINDOW = HANDSHAKE_MAX_AGE + DEMOTE_AFTER * PROBE_INTERVAL

#: Machine-readable thresholds for report_path / diag / the NAT-04 row.
HYSTERESIS = {
    "probe_interval": PROBE_INTERVAL,
    "demote_after": DEMOTE_AFTER,
    "promote_hold": PROMOTE_HOLD,
    "cooldown": COOLDOWN,
    "cooldown_cap": COOLDOWN_CAP,
    "handshake_max_age": HANDSHAKE_MAX_AGE,
    "demote_window": DEMOTE_WINDOW,
}

# S4-era names kept as aliases so out-of-tree callers keep importing.
DEFAULT_PROBE_INTERVAL = PROBE_INTERVAL
DEFAULT_DEMOTE_AFTER = DEMOTE_AFTER
DEFAULT_PROMOTE_HOLD = PROMOTE_HOLD
DEFAULT_COOLDOWN = COOLDOWN


def default_runner(argv):
    try:
        out = subprocess.check_output([str(a) for a in argv],
                                      stderr=subprocess.DEVNULL)
        return 0, out.decode()
    except subprocess.CalledProcessError as e:
        return e.returncode or 1, ""


# ---------------------------------------------------------------------------
# wg show parsers (pure — unit-testable against real CLI output)
# ---------------------------------------------------------------------------

def parse_latest_handshakes(text):
    """``wg show <if> latest-handshakes`` -> {pubkey: ts|None}."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[1] == "none":
            out[parts[0]] = None
            continue
        try:
            out[parts[0]] = int(parts[1])
        except ValueError:
            continue          # never mislabel health on a weird line
    return out


def parse_transfer(text):
    """``wg show <if> transfer`` -> {pubkey: (rx_bytes, tx_bytes)}."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            out[parts[0]] = (int(parts[1]), int(parts[2]))
        except ValueError:
            continue
    return out


def parse_endpoints(text):
    """``wg show <if> endpoints`` -> {pubkey: "host:port"|None}."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        out[parts[0]] = None if parts[1] == "none" else parts[1]
    return out


def _rank(state):
    return PATH_ORDER.index(state)


def _rung_above(ladder, state):
    """Nearest better rung of *this* ladder above ``state`` (None if top)."""
    above = [s for s in ladder if _rank(s) < _rank(state)]
    return above[-1] if above else None


def _rung_below(ladder, state):
    """Nearest worse rung of *this* ladder below ``state`` (None if bottom)."""
    worse = [s for s in ladder if _rank(s) > _rank(state)]
    return worse[0] if worse else None


# ---------------------------------------------------------------------------
# Per-peer machine
# ---------------------------------------------------------------------------

class _PeerTrack:
    def __init__(self, ctx, ladder, now):
        self.ctx = ctx              # name, pubkey, endpoint per state
        self.ladder = ladder        # e.g. [DIRECT_WAN, DERP_RELAY]
        self.state, self.aim = _bringup(ladder)
        self.fails = 0
        self.last_rx = None
        self.promote_clock = None   # start of current increasing-rx streak
        self.cooldown = COOLDOWN
        self.next_attempt = None    # when the rung above may next be tried
        self.was_upward = False     # current aim is an unconfirmed promotion
        self.established_since = None
        self.assumed = self.state != BLOCKED   # start rung believed, not seen
        self.last_evidence = {"tier": self.state, "assumed": self.assumed}
        self.last_transition = None
        self.transitions = []

    def endpoint(self):
        return self.ctx.get(self.aim) if self.aim in self.ladder else None


def _bringup(ladder):
    """Where a fresh peer starts: the *lowest* reachable rung (R1 D2).

    DERP_RELAY when present (the always-available channel); otherwise the
    worst rung the peer happens to have. A peer with no endpoint at all is
    BLOCKED from birth — that is the only case where a pair ever starts
    there, and never an intermediate stop for a pair that has a path.
    """
    if not ladder:
        return BLOCKED, BLOCKED
    start = DERP_RELAY if DERP_RELAY in ladder else ladder[-1]
    return start, start


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class PathManager:
    """Reads wg evidence, owns the state/aim per peer, emits transitions.

    Transitions are strictly between adjacent rungs of a peer's own ladder
    (``promote``/``demote``), terminal (``exhausted`` to BLOCKED,
    ``recover`` from it), evidence-only (``retry_failed``, from == to), or
    ladder-shape driven (``retier``/``exhausted`` when a candidate endpoint
    disappears).
    """

    def __init__(self, interface="wg0", runner=None, clock=time.monotonic,
                 wall=time.time, probe_interval=PROBE_INTERVAL,
                 demote_after=DEMOTE_AFTER, promote_hold=PROMOTE_HOLD,
                 handshake_max_age=HANDSHAKE_MAX_AGE, cooldown=COOLDOWN,
                 cooldown_cap=COOLDOWN_CAP):
        self.iface = interface
        self.runner = runner or default_runner
        self.clock = clock
        self.wall = wall
        self.probe_interval = probe_interval
        self.demote_after = demote_after
        self.promote_hold = promote_hold
        self.handshake_max_age = handshake_max_age
        self.cooldown0 = cooldown
        self.cooldown_cap = cooldown_cap
        self._tracks = {}
        self._last_tick = None

    # ------------------------------------------------------------------ inputs
    def _wg(self, *args):
        rc, out = self.runner(["wg", "show", self.iface] + list(args))
        return out if rc == 0 else ""

    def peer_contexts(self, peers, local_subnet=None, my_nat=None,
                      local_ip=None, exclude_name=None, peer_relay=False):
        """Build per-peer contexts from a get_peers payload.

        DIRECT_LAN candidate: same-subnet ``local_endpoint`` (LAN fast path).
        DIRECT_WAN candidate: BOTH sides classified EIM and the control plane
        supplied a fresh ``observed_endpoint`` (observed / hole-punched).
        PEER_RELAY candidate: only with the ``relay`` feature flag on AND a
        control-plane ``peer_relay_endpoint`` on the peer (S5a supplies
        both; until then the rung simply never materialises).
        DERP_RELAY candidate: the control-plane ``endpoint`` — the address
        the peer is reachable at via the fallback path (S5a turns it into a
        real DERP slot; with the relay flag off it behaves exactly as S4's
        RELAY did).
        """
        from client_wireguard import same_subnet
        ctxs = []
        for p in peers:
            if exclude_name and p.get("name") == exclude_name:
                continue
            lan = None
            if local_subnet and local_ip and p.get("local_endpoint") and \
                    same_subnet(local_ip,
                                p["local_endpoint"].rsplit(":", 1)[0],
                                local_subnet):
                lan = p["local_endpoint"]
            wan = None
            if my_nat == "eim" and p.get("nat_type") == "eim" \
                    and p.get("observed_endpoint"):
                wan = p["observed_endpoint"]
            relay = None
            if peer_relay and p.get("peer_relay_endpoint"):
                relay = p["peer_relay_endpoint"]
            ctx = {
                "name": p.get("name"), "pubkey": p.get("pubkey"),
                DIRECT_LAN: lan, DIRECT_WAN: wan,
                PEER_RELAY: relay, DERP_RELAY: p.get("endpoint"),
            }
            ctxs.append(ctx)
        return ctxs

    def sync(self, contexts):
        """Add/refresh peer contexts; drop peers that disappeared.

        Existing state survives churn (no reset); a NEW peer starts at
        DERP_RELAY per R1 D2. The ladder is recomputed when the candidate
        set changes shape: new candidates simply add rungs above the peer's
        current state (which the machine walks up on evidence), while the
        disappearance of the *aimed* or *state* rung forces a one-rung
        fallback so a peer can never aim at an endpoint that no longer
        exists.
        """
        transitions = []
        seen = set()
        for ctx in contexts:
            key = ctx["pubkey"] or ctx["name"]
            seen.add(key)
            ladder = [s for s in PATH_ORDER[:-1] if ctx.get(s)]
            tr = self._tracks.get(key)
            if tr is None:
                self._tracks[key] = _PeerTrack(ctx, ladder, self.clock())
            else:
                tr.ctx = ctx
                if ladder != tr.ladder:
                    transitions.extend(self._retier(tr, ladder))
        for key in list(self._tracks):
            if key not in seen:
                del self._tracks[key]
        return transitions

    def _retier(self, tr, ladder):
        """Ladder shape changed for an existing peer (candidate vanished)."""
        old_state = tr.state
        tr.ladder = ladder
        out = []
        if not ladder:
            # no endpoint at all left: terminal, exactly like exhaustion
            tr.state = tr.aim = BLOCKED
            tr.was_upward = False
            if old_state != BLOCKED:
                out.append(self._emit(tr, old_state, BLOCKED, "exhausted",
                                      tr.last_evidence))
            return out
        if tr.aim not in ladder:
            worse = _rung_below(ladder, tr.aim)
            tr.aim = worse if worse else ladder[-1]
            tr.was_upward = False
        if tr.state not in ladder:
            worse = _rung_below(ladder, tr.state)
            frm = tr.state
            tr.state = worse if worse else ladder[-1]
            tr.aim = tr.state
            tr.was_upward = False
            tr.promote_clock = None
            out.append(self._emit(tr, frm, tr.state, "retier",
                                  tr.last_evidence))
        elif not tr.was_upward:
            tr.aim = tr.state   # re-anchor the settled aim
        return out

    # ------------------------------------------------------------------- tick
    def tick(self, contexts=None):
        """One probe pass. Returns transitions that happened (possibly [])."""
        now = self.clock()
        if self._last_tick is not None and now - self._last_tick < self.probe_interval:
            return []
        self._last_tick = now
        transitions = []
        if contexts is not None:
            transitions.extend(self.sync(contexts))

        handshakes = parse_latest_handshakes(self._wg("latest-handshakes"))
        transfer = parse_transfer(self._wg("transfer"))
        endpoints = parse_endpoints(self._wg("endpoints"))

        for _key, tr in self._tracks.items():
            transitions.extend(self._probe(tr, handshakes, transfer,
                                           endpoints, now))
        return transitions

    def _probe(self, tr, handshakes, transfer, endpoints, now):
        out = []
        pk = tr.ctx.get("pubkey")
        hs = handshakes.get(pk)
        age = None if hs is None else now - hs
        xfer = transfer.get(pk)
        rx = xfer[0] if xfer else None

        healthy = (hs is not None and age is not None
                   and age <= self.handshake_max_age)
        evidence = {"tier": tr.state, "assumed": tr.assumed,
                    "last_handshake_age": None if age is None else round(age, 1),
                    "rx_bytes": rx, "endpoint": endpoints.get(pk),
                    "consecutive_failures": tr.fails}

        if healthy:
            tr.fails = 0
            tr.assumed = False     # evidence confirmed, not merely believed
            if tr.established_since is None:
                tr.established_since = now
        else:
            tr.established_since = None
            tr.fails += 1
        evidence["consecutive_failures"] = tr.fails
        tr.last_evidence = evidence

        # rx streak bookkeeping (promotion evidence)
        if rx is not None and tr.last_rx is not None and rx > tr.last_rx:
            if tr.promote_clock is None:
                tr.promote_clock = now
        else:
            tr.promote_clock = None
        if rx is not None:
            tr.last_rx = rx

        if tr.state == BLOCKED:
            # terminal until the aimed (lowest) rung is healthy again; a
            # completed handshake is strong evidence, so recovery is
            # immediate. Silence while blocked: no rung<->blocked sawtooth.
            if healthy:
                frm = tr.state
                tr.state = tr.aim
                out.append(self._emit(tr, frm, tr.state, "recover", evidence))
                logger.info("path %s: %s -> %s (recovered: %s)",
                            tr.ctx.get("name"), frm, tr.state, evidence)
            return out

        # demotion: DEMOTE_AFTER consecutive failed probes. An unconfirmed
        # upward probe collapsing is NOT a state change: collapse back onto
        # the settled rung, emit evidence-only ``retry_failed``, and double
        # the cooldown — a forced path change stays one transition.
        if tr.fails >= self.demote_after:
            tr.fails = 0
            tr.promote_clock = None    # hold re-accumulates on the new aim
            if tr.was_upward:
                tr.was_upward = False
                tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)
                tr.aim = tr.state
                tr.next_attempt = now + tr.cooldown
                out.append(self._retry_failed(tr, evidence))
                return out
            worse = _rung_below(tr.ladder, tr.state)
            if worse:
                frm = tr.state
                tr.state = tr.aim = worse
                tr.next_attempt = now + tr.cooldown
                out.append(self._emit(tr, frm, worse, "demote", evidence))
                logger.info("path %s: %s -> %s (%s)",
                            tr.ctx.get("name"), frm, worse, evidence)
            else:
                # lowest rung dead: terminal BLOCKED, exactly once
                tr.aim = tr.ladder[-1] if tr.ladder else BLOCKED
                frm = tr.state
                tr.state = BLOCKED
                tr.next_attempt = now + tr.cooldown
                out.append(self._emit(tr, frm, BLOCKED, "exhausted", evidence))
                logger.info("path %s: %s -> BLOCKED (%s)",
                            tr.ctx.get("name"), frm, evidence)
            return out

        # an upward probe is in flight (aim is one rung above state): commit
        # only with a confirmed handshake + PROMOTE_HOLD of increasing
        # transfer measured on the *aimed* endpoint
        if tr.aim != tr.state:
            if healthy and tr.promote_clock is not None and \
                    now - tr.promote_clock >= self.promote_hold:
                frm = tr.state
                tr.state = tr.aim
                tr.was_upward = False
                tr.cooldown = self.cooldown0
                out.append(self._emit(tr, frm, tr.state, "promote", evidence))
                logger.info("path %s: %s -> %s after %ds increasing transfer (%s)",
                            tr.ctx.get("name"), frm, tr.state,
                            int(now - tr.promote_clock), evidence)
                tr.promote_clock = None
            return out

        # settled and healthy: try the next rung up, at most one rung per
        # 3-probe window and never before the cooldown has elapsed
        if healthy:
            above = _rung_above(tr.ladder, tr.state)
            if above and (tr.next_attempt is None or now >= tr.next_attempt):
                tr.aim = above
                tr.was_upward = True
                tr.promote_clock = None    # hold accumulates only on new aim
                tr.next_attempt = now + 3 * self.probe_interval
                logger.info("path %s: promotion attempt %s -> %s "
                            "(cooldown %ds)", tr.ctx.get("name"), tr.state,
                            above, int(tr.cooldown))
        return out

    def _retry_failed(self, tr, evidence):
        ev = dict(evidence, cooldown=tr.cooldown)
        logger.info("path %s: promotion attempt to %s failed, staying on %s "
                    "(cooldown %ds)", tr.ctx.get("name"),
                    _rung_above(tr.ladder, tr.state), tr.state,
                    int(tr.cooldown))
        return self._emit(tr, tr.state, tr.state, "retry_failed", ev)

    # ----------------------------------------------------------------- report
    def cooldown_hit(self, peer_key):
        """Called by the daemon when a retry on this peer fails: doubles cooldown."""
        tr = self._tracks.get(peer_key)
        if tr:
            tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)

    def aims(self):
        """{peer_name: endpoint} the machine currently wants configured."""
        out = {}
        for tr in self._tracks.values():
            ep = tr.endpoint()
            if ep:
                out[tr.ctx.get("name")] = ep
        return out

    def state_snapshot(self):
        """Per-peer tier + evidence for report_path / ``shomescale diag``.

        The dashboard must be able to answer *why is this pair relayed*
        without touching the node: tier, ladder, what we are aiming at,
        consecutive failures, cooldown, and the last evidence sample.
        netcheck-shaped fields (mapping behaviour, NAT type, DERP latency)
        arrive with S4c (t_1cbfe699) under the ``netcheck`` key.
        """
        snap = {}
        for key, tr in self._tracks.items():
            snap[tr.ctx.get("name") or key] = {
                "state": tr.state,
                "aim": tr.aim,
                "aim_endpoint": tr.endpoint(),
                "ladder": list(tr.ladder),
                "fails": tr.fails,
                "cooldown": tr.cooldown,
                "evidence": dict(tr.last_evidence),
                "last_transition": tr.last_transition,
                "netcheck": None,   # S4c fills (mapping_varies_by_dest, ...)
            }
        return snap

    def take_transitions(self):
        """Drain the event log, keeping only real state changes (report_path
        payload: from != to). Same-state retry evidence stays in the log."""
        out = []
        for tr in self._tracks.values():
            out.extend([t for t in tr.transitions if t["from"] != t["to"]])
            tr.transitions = []
        return out

    def _emit(self, tr, frm, to, kind, evidence):
        t = {
            "peer": tr.ctx.get("name"),
            "from": frm,
            "to": to,
            "kind": kind,
            "evidence": dict(evidence),
            "ts": self.wall(),
        }
        tr.transitions.append(t)
        tr.last_transition = {"kind": kind, "from": frm, "to": to,
                              "ts": t["ts"]}
        return t


# ---------------------------------------------------------------------------
# Rendering for ``shomescale diag`` (pure; golden-tested)
# ---------------------------------------------------------------------------

def render_ladder(snapshot, thresholds=None):
    """Deterministic text block: per-peer tier + evidence (R1 D1/D12).

    ``snapshot`` is a ``PathManager.state_snapshot()`` payload (or the same
    shape read back from ``path_state.json``). Output is stable for a given
    input so it can be golden-file tested.
    """
    th = dict(HYSTERESIS)
    th.update(thresholds or {})
    lines = [
        "connection ladder (tier per peer; bring-up starts at DERP_RELAY):",
        "  thresholds: probe=%.0fs demote_after=%d promote_hold=%.0fs "
        "cooldown=%.0fs cap=%.0fs handshake_max_age=%.0fs demote_window=%.0fs"
        % (th["probe_interval"], th["demote_after"], th["promote_hold"],
           th["cooldown"], th["cooldown_cap"], th["handshake_max_age"],
           th["demote_window"]),
    ]
    if not snapshot:
        lines.append("  no peers (nat_traversal off or no peers yet)")
        return "\n".join(lines)
    for name in sorted(snapshot):
        p = snapshot[name]
        ev = p.get("evidence") or {}
        lt = p.get("last_transition")
        lines.append("  %s: tier=%s aim=%s@%s fails=%d cooldown=%.0fs"
                     % (name, p.get("state"), p.get("aim"),
                        p.get("aim_endpoint"), p.get("fails", 0),
                        float(p.get("cooldown", COOLDOWN))))
        lines.append("    ladder=%s" % ">".join(p.get("ladder") or [BLOCKED]))
        lines.append("    evidence: last_handshake_age=%s rx_bytes=%s "
                     "endpoint=%s consecutive_failures=%s assumed=%s"
                     % (ev.get("last_handshake_age"), ev.get("rx_bytes"),
                        ev.get("endpoint"),
                        ev.get("consecutive_failures"),
                        ev.get("assumed")))
        if lt:
            lines.append("    last_transition: %s %s->%s @%s"
                         % (lt.get("kind"), lt.get("from"), lt.get("to"),
                            lt.get("ts")))
    return "\n".join(lines)
