"""shomescale client: per-peer path state machine with hysteresis (S4).

Design §4.4.4. Path priority, top to bottom::

    LAN_DIRECT      existing same_subnet() fast path                    best
    OBSERVED_DIRECT EIM both sides, aimed at the relay-observed tuple
    RELAY           EDM on either side, or direct proven dead
    BLOCKED         nothing works

All health evidence comes from ``wg show`` only — latest-handshakes,
transfer, endpoints — never packets of our own. Thresholds:

- demote one step after ``demote_after`` (3) consecutive failed probes;
- promote one step back only after a direct path is established with
  ``transfer`` increasing for ``promote_hold`` (300 s);
- a failed promotion attempt doubles the retry cooldown (cap 900 s), so a
  forced path change produces exactly one transition, not a sawtooth;
- every transition is logged with the evidence that caused it and is
  reportable to the control plane (``report_path``).

Probe semantics note (kernel WG): ``latest-handshakes`` only advances on
handshake completion, and keep-alives do not touch it, so "dead" is decided
as *no completed handshake ever* OR *handshake older than 2.5 rekey
intervals* — an idle-but-alive session rekeys within ~120 s and stays far
below the threshold; a dead path produces no completions at all and fails
3 probes in ~30 s. Promotion additionally requires increasing ``transfer``
exactly as specified, which an idle keep-alive-only session never shows —
conservative by design.
"""

import logging
import subprocess
import time

logger = logging.getLogger("shomescale-path")

LAN_DIRECT = "lan_direct"
OBSERVED_DIRECT = "obs_direct"
RELAY = "relay"
BLOCKED = "blocked"

PATH_PRIORITY = (LAN_DIRECT, OBSERVED_DIRECT, RELAY, BLOCKED)

DEFAULT_PROBE_INTERVAL = 10.0
DEFAULT_DEMOTE_AFTER = 3
DEFAULT_PROMOTE_HOLD = 300.0
DEFAULT_COOLDOWN = 60.0
COOLDOWN_CAP = 900.0
# 2 WG rekey intervals (120 s) + margin: a live session rekeys well inside.
HANDSHAKE_MAX_AGE = 270.0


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


# ---------------------------------------------------------------------------
# Per-peer machine
# ---------------------------------------------------------------------------

class _PeerTrack:
    def __init__(self, ctx, ladder, now):
        self.ctx = ctx                    # name, pubkey, endpoints by path
        self.ladder = ladder              # e.g. [LAN_DIRECT, OBSERVED_DIRECT, RELAY]
        self.aim = 0
        self.state = ladder[0] if ladder else BLOCKED
        self.fails = 0
        self.last_rx = None
        self.promote_clock = None         # start of current increasing-rx streak
        self.cooldown = DEFAULT_COOLDOWN
        self.next_attempt = None          # when a failed step may be retried
        self.was_retry = False            # last aim change was a retry upward
        self.established_since = None
        self.transitions = []

    def endpoint(self):
        return self.ctx.get(self.ladder[self.aim]) if self.ladder else None


class PathManager:
    """Reads wg evidence, owns the aim/state per peer, emits transitions."""

    def __init__(self, interface="wg0", runner=None, clock=time.monotonic,
                 wall=time.time, probe_interval=DEFAULT_PROBE_INTERVAL,
                 demote_after=DEFAULT_DEMOTE_AFTER,
                 promote_hold=DEFAULT_PROMOTE_HOLD,
                 handshake_max_age=HANDSHAKE_MAX_AGE):
        self.iface = interface
        self.runner = runner or default_runner
        self.clock = clock
        self.wall = wall
        self.probe_interval = probe_interval
        self.demote_after = demote_after
        self.promote_hold = promote_hold
        self.handshake_max_age = handshake_max_age
        self._tracks = {}
        self._last_tick = None

    # ------------------------------------------------------------------ inputs
    def _wg(self, *args):
        rc, out = self.runner(["wg", "show", self.iface] + list(args))
        return out if rc == 0 else ""

    def peer_contexts(self, peers, local_subnet=None, my_nat=None,
                      local_ip=None, exclude_name=None):
        """Build per-peer ladders from a get_peers payload.

        LAN candidate: same-subnet local_endpoint (existing fast path).
        OBSERVED candidate: BOTH sides classified EIM and the control plane
        supplied a fresh ``observed_endpoint``.
        RELAY candidate: the control-plane ``endpoint`` (the address the
        peer is reachable at via the fallback path; S5 turns it into a real
        relay slot).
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
            obs = None
            if my_nat == "eim" and p.get("nat_type") == "eim" \
                    and p.get("observed_endpoint"):
                obs = p["observed_endpoint"]
            ctx = {
                "name": p.get("name"), "pubkey": p.get("pubkey"),
                LAN_DIRECT: lan, OBSERVED_DIRECT: obs, RELAY: p.get("endpoint"),
            }
            ctxs.append(ctx)
        return ctxs

    def sync(self, contexts):
        """Add/refresh track contexts; drop peers that disappeared.

        Existing aim/state survive (no reset on peer-list churn); a new
        peer starts at the top of its ladder.
        """
        now = self.clock()
        seen = set()
        for ctx in contexts:
            key = ctx["pubkey"] or ctx["name"]
            seen.add(key)
            ladder = [p for p in PATH_PRIORITY if ctx.get(p)]
            if not ladder:
                ladder = [BLOCKED]
            tr = self._tracks.get(key)
            if tr is None:
                self._tracks[key] = _PeerTrack(ctx, ladder, now)
            else:
                tr.ctx = ctx
        for key in list(self._tracks):
            if key not in seen:
                del self._tracks[key]

    # ------------------------------------------------------------------- tick
    def tick(self, contexts=None):
        """One probe pass. Returns transitions that happened (possibly [])."""
        now = self.clock()
        if self._last_tick is not None and now - self._last_tick < self.probe_interval:
            return []
        self._last_tick = now
        if contexts is not None:
            self.sync(contexts)

        handshakes = parse_latest_handshakes(self._wg("latest-handshakes"))
        transfer = parse_transfer(self._wg("transfer"))
        endpoints = parse_endpoints(self._wg("endpoints"))

        transitions = []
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

        healthy = hs is not None and age is not None and age <= self.handshake_max_age
        evidence = {"last_handshake_age": None if age is None else round(age, 1),
                    "rx_bytes": rx, "endpoint": endpoints.get(pk),
                    "consecutive_failures": tr.fails}

        if healthy:
            tr.fails = 0
            if tr.established_since is None:
                tr.established_since = now
        else:
            tr.established_since = None
            tr.fails += 1
            evidence["consecutive_failures"] = tr.fails

        # rx streak bookkeeping (promotion evidence)
        if rx is not None and tr.last_rx is not None and rx > tr.last_rx:
            if tr.promote_clock is None:
                tr.promote_clock = now
        else:
            tr.promote_clock = None
        if rx is not None:
            tr.last_rx = rx

        path_name = tr.ladder[tr.aim]

        # demote: 3 consecutive failed probes => one step down (once), or
        # the terminal BLOCKED state when the ladder is exhausted. Once
        # BLOCKED, aim changes are silent — only a *recovery* transition is
        # emitted, so a fully dead peer can never relay↔blocked sawtooth.
        if tr.fails >= self.demote_after:
            if tr.aim < len(tr.ladder) - 1:
                if tr.was_retry:
                    tr.cooldown = min(tr.cooldown * 2, COOLDOWN_CAP)
                tr.was_retry = False
                frm = tr.state
                tr.aim += 1
                tr.fails = 0
                tr.promote_clock = None    # hold must re-accumulate on the new aim
                new_state = tr.ladder[tr.aim]
                tr.next_attempt = now + tr.cooldown
                if tr.state != BLOCKED:
                    if new_state != tr.state:
                        tr.state = new_state
                        tr.transitions.append(_t(tr, frm, new_state, "demote",
                                                 evidence, self.wall))
                        out.append(tr.transitions[-1])
                        logger.info("path %s: %s -> %s (%s)", tr.ctx.get("name"),
                                    frm, new_state, evidence)
                    else:
                        # failed retry upward; state unchanged, evidence kept
                        ev = dict(evidence, cooldown=tr.cooldown)
                        tr.transitions.append(_t(tr, frm, new_state,
                                                 "retry_failed", ev, self.wall))
                        logger.info("path %s: retry of %s failed, back to %s "
                                    "(cooldown %ds)", tr.ctx.get("name"),
                                    tr.ladder[tr.aim - 1], new_state,
                                    int(tr.cooldown))
                return out
            tr.fails = 0
            if tr.state != BLOCKED:
                frm = tr.state
                tr.state = BLOCKED
                tr.next_attempt = now + tr.cooldown
                tr.transitions.append(_t(tr, frm, BLOCKED, "exhausted",
                                         evidence, self.wall))
                out.append(tr.transitions[-1])
                logger.info("path %s: %s -> %s (%s)", tr.ctx.get("name"), frm,
                            BLOCKED, evidence)
            return out

        # recovery: terminal BLOCKED clears as soon as the aimed path is
        # healthy again (a completed handshake is strong evidence).
        if healthy and tr.state == BLOCKED:
            frm = tr.state
            tr.state = path_name
            tr.transitions.append(_t(tr, frm, path_name, "recover",
                                     evidence, self.wall))
            out.append(tr.transitions[-1])
            logger.info("path %s: %s -> %s (recovered: %s)",
                        tr.ctx.get("name"), frm, path_name, evidence)
            return out

        # confirm established direct aim => state takes the aim's name
        if healthy and tr.state != path_name and path_name in (LAN_DIRECT, OBSERVED_DIRECT):
            # promote confirmed only with the transfer-increasing hold
            if tr.promote_clock is not None and \
                    now - tr.promote_clock >= self.promote_hold:
                frm = tr.state
                tr.state = path_name
                tr.transitions.append(_t(tr, frm, path_name, "promote", evidence, self.wall))
                out.append(tr.transitions[-1])
                logger.info("path %s: %s -> %s after %ds increasing transfer (%s)",
                            tr.ctx.get("name"), frm, path_name,
                            int(now - tr.promote_clock), evidence)
                tr.promote_clock = None    # fired; re-accumulate on the next demotion
            return out

        # re-aim attempt while demoted: after cooldown (and only while the
        # current rung is healthy), walk back up one step, at most one step
        # per 3-probe window.
        if tr.aim > 0 and tr.fails == 0 and \
                (tr.next_attempt is None or now >= tr.next_attempt):
            tr.aim -= 1
            tr.was_retry = True
            tr.promote_clock = None        # hold accumulates only on this aim
            tr.next_attempt = now + 3 * self.probe_interval
            logger.info("path %s: retry attempt -> %s (cooldown %ds)",
                        tr.ctx.get("name"), tr.ladder[tr.aim], int(tr.cooldown))
        return out

    # ----------------------------------------------------------------- report
    def cooldown_hit(self, peer_key):
        """Called by the daemon when a retry on this peer fails: doubles cooldown."""
        tr = self._tracks.get(peer_key)
        if tr:
            tr.cooldown = min(tr.cooldown * 2, COOLDOWN_CAP)

    def aims(self):
        """{peer_name: endpoint} the machine currently wants configured."""
        out = {}
        for tr in self._tracks.values():
            ep = tr.endpoint()
            if ep:
                out[tr.ctx.get("name")] = ep
        return out

    def state_snapshot(self):
        """Current per-peer path state for report_path / diagnostics."""
        snap = {}
        for key, tr in self._tracks.items():
            snap[tr.ctx.get("name") or key] = {
                "state": tr.state,
                "aim": tr.ladder[tr.aim],
                "aim_endpoint": tr.endpoint(),
                "fails": tr.fails,
                "cooldown": tr.cooldown,
            }
        return snap

    def path_labels(self):
        """{pubkey: vendor path label} for P7 metrics (direct/relay split).

        Vendor label set (shomescale_metrics.PATHS): direct_ipv4,
        direct_ipv6, relay. BLOCKED peers are OMITTED — a peer with no
        path carries no traffic, and inventing a label for it would
        mislabel zero-byte series as if they were healthy.
        """
        out = {}
        for key, tr in self._tracks.items():
            if tr.state == RELAY:
                out[key] = "relay"
            elif tr.state in (LAN_DIRECT, OBSERVED_DIRECT):
                ep = tr.endpoint() or ""
                host = ep.rsplit(":", 1)[0].strip("[]") if ep else ""
                if host.count(":") >= 2:
                    out[key] = "direct_ipv6"
                else:
                    out[key] = "direct_ipv4"
        return out

    def take_transitions(self):
        """Drain the event log, keeping only real state changes (report_path
        payload: from != to). Same-state retry evidence stays in the log."""
        out = []
        for tr in self._tracks.values():
            out.extend([t for t in tr.transitions if t["from"] != t["to"]])
            tr.transitions = []
        return out


def _t(tr, frm, to, kind, evidence, wall):
    return {
        "peer": tr.ctx.get("name"),
        "from": frm,
        "to": to,
        "kind": kind,
        "evidence": evidence,
        "ts": wall(),
    }
