"""shomescale client: six-rung connection ladder v3 with hysteresis (S4b; R6.2b).

Tiers, best to worst (R1 delta D1 + ADR-relay-dataplane §4 — the direct
tier has two rungs, the relay tier has three):

    LAN_DIRECT      same_subnet() local_endpoint fast path                best
    OBSERVED_DIRECT observed-endpoint / hole-punched direct (both EIM)
    PEER_RELAY      relayed through another tailnet member (stub, below)
    RELAY_UDP       option B: framed UDP relay (70 B header, R6.2a)
    RELAY_TLS       option C: same framing over TCP/TLS — always available
    BLOCKED         terminal — nothing reachable

The relay tier split (R6.2b, t_6de6296b): what S4b called RELAY_TLS (the
control-plane fallback endpoint, S5a's framed TLS relay = ADR option C) is
now the BOTTOM relay rung, and option B (framed UDP through
``shomescale_relayb``) sits directly above it: UDP beats TLS when it
works, TLS is the always-available channel when UDP is blocked. Old name
``DERP_RELAY`` and the v2 names stay importable as aliases carrying the
new values.

**Bring-up starts at RELAY_TLS, not at the top of the ladder** (R1 D2):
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

PEER_RELAY and RELAY_UDP are rungs in the ladder but need an external
dataplane before they materialise for a peer: PEER_RELAY appears only
when the ``relay`` feature flag is on AND the control plane supplies a
``peer_relay_endpoint`` (S5a); RELAY_UDP appears only when this node
holds a live, bound option-B allocation toward that peer (R6.2a
``shomescale_relayb`` shim, surfaced via ``peer_contexts(relay_b=...)``).
With both off (default) the ladder is ``LAN_DIRECT > OBSERVED_DIRECT >
RELAY_TLS > BLOCKED`` and ``RELAY_TLS`` points at the control-plane
endpoint exactly as S4's ``RELAY`` did.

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
import math
import os
import random
import signal
import subprocess
import sys
import threading
import time
import weakref

import shared

logger = logging.getLogger("shomescale-path")

# ---------------------------------------------------------------------------
# D8 — birthday-attack port spraying: candidate-port seam (pure, seedable)
# ---------------------------------------------------------------------------
#
# When both peers sit behind EIM NATs whose mapped port *varies* (an
# EIM-with-variance allocator), aiming a hole-punch at exactly ONE observed
# endpoint succeeds only if the mapping has not moved. Tailscale's answer is
# the birthday spray: each side probes a bounded candidate set of ports and
# the collision probability of two independent k-subsamples of an n-port
# space is 1 - prod(1 - k/(n - i)) ~= 1 - exp(-k^2/n) — the sqrt-law that
# makes a few hundred probes enough to cover a 16384-port space.
#
# ``candidate_ports`` is the pure decision half of that seam: given the one
# endpoint the control plane observed, it returns a deterministic, seeded,
# capped candidate PORT set. The sender half is ``client_punch.Puncher``;
# ladder wiring (when to spray) is D8b.

#: Ephemeral/allocated range the spray samples: 49152..65535 inclusive.
SPRAY_PORT_BASE = 49152
SPRAY_PORT_SPACE = 2 ** 16 - SPRAY_PORT_BASE      # 16384

#: Hard per-attempt packet cap (AC2: spray budget is BOUNDED).
SPRAY_PACKET_CAP = 512

#: Default birthday target hit probability for the per-side budget.
SPRAY_TARGET = 0.9


def birthday_budget(space, target):
    """Per-side probe count so two independent sprays collide w.p. >= target.

    Birthday collision of two k-subsets of an n-space: P ~= 1 - exp(-k^2/n),
    so k >= sqrt(n * -ln(1 - target)).  ``target`` is a probability in
    [0, 1); 0 asks for zero probes. Monotone in both arguments; sqrt-law,
    not linear — covering half the space costs ~sqrt(n/2), not n/2 probes.
    """
    space = int(space)
    if space < 1:
        raise ValueError("port space must be >= 1")
    if not 0.0 <= float(target) < 1.0:
        raise ValueError("target must be a probability in [0, 1)")
    if target == 0.0:
        return 0
    return int(math.ceil(math.sqrt(space * -math.log1p(-float(target)))))


def _observed_port(observed):
    """Extract the port from an int, ``host:port`` or ``[v6]:port`` value."""
    if isinstance(observed, bool):
        raise ValueError("observed port must be an int or host:port string")
    if isinstance(observed, int):
        port = observed
    elif isinstance(observed, str):
        tail = observed.rsplit(":", 1)[-1]
        try:
            port = int(tail)
        except ValueError:
            raise ValueError("observed endpoint has no port: %r" % observed) from None
    else:
        raise ValueError("observed endpoint must be int or str, got %s"
                         % type(observed).__name__)
    if not 1 <= port <= 65535:
        raise ValueError("observed port out of range: %r" % observed)
    return port


def candidate_ports(observed, *, space=SPRAY_PORT_SPACE, budget, rng_seed,
                    cap=SPRAY_PACKET_CAP, base=SPRAY_PORT_BASE):
    """Deterministic birthday-spray candidate PORTS for one observed port.

    Returns a list of ports to probe: ``observed`` first (wire-compat — with
    no variance the list degrades to exactly what hole-punch aims at today),
    then a seeded uniform sample without replacement from the ``space``-port
    allocation range ``[base, base + space - 1]``.

    ``budget`` is either a float probability in (0, 1) — the birthday hit
    target, converted via :func:`birthday_budget` — or an explicit probe
    count >= 1. The resolved count is capped by ``cap`` (AC2) and by the
    sampleable population, so the result is always bounded and distinct.

    Same ``rng_seed`` (CPython's seeded MT19937) yields the same list on
    every run and every platform: the spray is reproducible for tests and
    diagnostics.
    """
    port = _observed_port(observed)
    space = int(space)
    if space < 1 or base < 1 or base + space - 1 > 65535:
        raise ValueError("invalid spray space %d..%d" % (base, base + space - 1))
    if isinstance(budget, float):
        if budget < 0.0:
            raise ValueError("budget probability must be > 0")
        count = birthday_budget(space, budget) if budget < 1.0 else int(budget)
    else:
        count = int(budget)
    if count < 1:
        raise ValueError("spray budget must yield at least one probe")
    population = [p for p in range(base, base + space) if p != port]
    count = min(count, cap, len(population) + 1)     # observed pins one slot
    rng = random.Random(rng_seed)
    return [port] + rng.sample(population, count - 1)


#: D8b defaults for the operator-facing ``port_spray`` feature block.
SPRAY_DEFAULT_BUDGET = 128
SPRAY_DEFAULT_RATE = 10.0
#: Hard clamps: the ladder-owned spray config is BOUNDED no matter what the
#: features.json says (AC2 — a typo cannot turn the node into a port scanner).
SPRAY_RATE_MIN, SPRAY_RATE_MAX = 0.5, 20.0
SPRAY_PEERS_MIN, SPRAY_PEERS_MAX = 1, 16


def spray_config(raw):
    """Clamp a ``port_spray`` feature block to bounded values, or None.

    Accepts the raw features dict; returns None unless the block is present
    AND ``enabled`` is true. Everything else is a bound, not a preference:
    budget is hard-capped at :data:`SPRAY_PACKET_CAP`, pacing at
    :data:`SPRAY_RATE_MAX` packets/s, and concurrency at
    :data:`SPRAY_PEERS_MAX` peers.
    """
    if not isinstance(raw, dict) or not raw.get("enabled"):
        return None
    try:
        budget = int(raw.get("budget", SPRAY_DEFAULT_BUDGET))
        rate = float(raw.get("rate_pps", SPRAY_DEFAULT_RATE))
        peers = int(raw.get("max_peers", 8))
    except (TypeError, ValueError):
        budget, rate, peers = SPRAY_DEFAULT_BUDGET, SPRAY_DEFAULT_RATE, 8
    return {"budget": max(1, min(budget, SPRAY_PACKET_CAP)),
            "rate": max(SPRAY_RATE_MIN, min(rate, SPRAY_RATE_MAX)),
            "max_peers": max(SPRAY_PEERS_MIN, min(peers, SPRAY_PEERS_MAX))}

# ---------------------------------------------------------------------------
# Ladder states (R1 D1). Values are the state names themselves: they are
# what ``report_path`` and ``shomescale diag`` show, and what the QA
# acceptance matrix (NAT-02) pins.
# ---------------------------------------------------------------------------

LAN_DIRECT = "LAN_DIRECT"
OBSERVED_DIRECT = "OBSERVED_DIRECT"
PEER_RELAY = "PEER_RELAY"
RELAY_UDP = "RELAY_UDP"        # option B: framed UDP relay (ADR §4, R6.2a)
RELAY_TLS = "RELAY_TLS"        # option C: same framing over TCP/TLS (S5a)
BLOCKED = "BLOCKED"

#: Ladder order, best -> worst. QA-N NAT-02 pins this exact export
#: (six rungs as of R6.2b t_6de6296b: the relay tier split into
#: RELAY_UDP(B) > RELAY_TLS(C), ADR-relay-dataplane §4).
PATH_ORDER = (LAN_DIRECT, OBSERVED_DIRECT, PEER_RELAY,
              RELAY_UDP, RELAY_TLS, BLOCKED)

#: Rungs whose traffic traverses a relay (labelled ``relay`` for P7
#: metrics and ``[relayed]`` in diag). PEER_RELAY counts: it is a relay
#: even though its dataplane is still a stub.
RELAY_TIERS = (PEER_RELAY, RELAY_UDP, RELAY_TLS)

# Back-compat aliases (S4b / ladder v2 names). They carry the *new* values:
# report_path / diag emit ladder v3 names everywhere, and old callers
# comparing against ``DIRECT_WAN`` keep working (same string object).
DIRECT_LAN = LAN_DIRECT
DIRECT_WAN = OBSERVED_DIRECT
DERP_RELAY = RELAY_TLS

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

# ---------------------------------------------------------------------------
# Exit-node MTU policy (R6.2b, t_6de6296b; ADR §5 "Consequences")
# ---------------------------------------------------------------------------
#
# The exit node runs on a dedicated interface ``wg-exit0`` (never a
# 0.0.0.0/0 route on wg0 — client_routes refuses that). When the pair's
# ladder tier traverses a relay, every exit packet pays the option-B
# overlay header on its way to the relay, so the exit interface MTU must
# come down by the same budget or the underlay fragments:
#
#     wg-exit0 MTU = 1420 (relay-path base budget) - 70 (B header) - 8 = 1342
#
# * 1420 — the WAN overlay budget measured by the S5-0 harness (underlay
#   minus WG/IP/UDP underlay framing on the node-to-relay leg);
# * 70  — the R6.2a option-B header ``magic|ver|vni|src_pub|dst_pub``
#   (== ``shomescale_relayb.HEADER_LEN``; pinned by test);
# * 8   — the WG transport header the exit leg adds (type + receiver
#   index); the ciphertext itself is size-neutral to the inner packet.
#
# RELAY_TLS(C) uses the SAME overlay MTU as RELAY_UDP(B): C's extra frame
# framing rides a TCP/TLS stream (no fragmentation risk), and holding one
# MTU across both rungs means a B<->C demotion never changes the overlay
# MTU (no mid-session path-MTU flap, no silent black-holed DF packets).
# Keeping the MTU at the budget is the clamp: WG itself then never emits
# a datagram the shim+underlay cannot carry, so the shim does not need to
# touch DF bits or rewrite TCP MSS options.

EXIT0_INTERFACE = "wg-exit0"
EXIT0_BASE_MTU = 1420
EXIT0_HEADER_DROP = 70       # option-B overlay header (ADR §4 framing)
EXIT0_WIRE_DROP = 8          # WG transport header on the exit leg
EXIT0_MTU_DIRECT = EXIT0_BASE_MTU - EXIT0_WIRE_DROP                          # 1412
EXIT0_MTU_RELAYED = EXIT0_BASE_MTU - EXIT0_HEADER_DROP - EXIT0_WIRE_DROP     # 1342


def exit0_mtu(tier):
    """MTU for ``wg-exit0`` given the pair's current ladder *tier*.

    Returns None when the tier cannot carry exit traffic: PEER_RELAY has
    no dataplane yet (its exit interplay lands with its own card), and
    BLOCKED carries nothing at all.
    """
    if tier in (RELAY_UDP, RELAY_TLS):
        return EXIT0_MTU_RELAYED
    if tier in (LAN_DIRECT, OBSERVED_DIRECT):
        return EXIT0_MTU_DIRECT
    return None


def exit0_plan_for_tier(tier):
    """Dict the diag/dashboard shows for a peer's exit path, or None.

    Carries the interface, the MTU, whether the path is relayed, and a
    human label naming the tier the exit traffic traverses ("exit over
    RELAY_UDP (relayed)"), so ``shomescale diag`` and report_path both
    state *which* relay the exit traffic crosses at *which* MTU.
    """
    mtu = exit0_mtu(tier)
    if mtu is None:
        return None
    relayed = tier in RELAY_TIERS
    budget = ("%d-%d-%d" % (EXIT0_BASE_MTU, EXIT0_HEADER_DROP, EXIT0_WIRE_DROP)
              if relayed else
              "%d-%d" % (EXIT0_BASE_MTU, EXIT0_WIRE_DROP))
    return {
        "iface": EXIT0_INTERFACE,
        "mtu": mtu,
        # Defense-in-depth for TCP: what an nft TCPMSS clamp-line rule on
        # this interface should clamp to (mtu - IP 20 - TCP 20). The MTU
        # budget itself is already the clamp (see policy note above); this
        # keeps bulk TCP from probing PMTU paths above the budget.
        "mss_clamp": mtu - 40,
        "relayed": relayed,
        "via": tier,
        "label": "exit-via-%s%s mtu=%d (%s)"
                 % (tier, "-relayed" if relayed else "", mtu, budget),
    }


def default_runner(argv, timeout=shared.TOOL_TIMEOUT_PROBE):
    """Bounded ``wg show`` runner for the ladder (R11-Q1).

    The probe loop's whole value is bounded reaction time, so the probe
    tool itself must be bounded: a wedged ``wg`` (netlink congestion,
    interface mid-reconfigure) returns (124, msg) after `timeout` — the
    ladder reads it as a failed probe (``_wg`` only trusts rc==0), logs
    a warning, and keeps ticking. Timeout < PROBE_INTERVAL guarantees a
    hung probe can never consume an entire tick. Missing-binary OSError
    still propagates (callers gate on client_wireguard.is_installed()).
    """
    return shared.tool_runner(argv, timeout=timeout, stderr="ignore",
                              missing_as_error=False, logger=logger)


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
            ts = int(parts[1])
        except ValueError:
            continue          # never mislabel health on a weird line
        # a 0 timestamp means "never handshaked", not epoch-0: an age of
        # wall()-0 (~1.8e9 s) would otherwise masquerade as staleness
        out[parts[0]] = ts if ts else None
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
    def __init__(self, ctx, ladder, now, cooldown=COOLDOWN):
        self.ctx = ctx              # name, pubkey, endpoint per state
        self.ladder = ladder        # e.g. [OBSERVED_DIRECT, RELAY_TLS]
        self.state, self.aim = _bringup(ladder)
        self.fails = 0
        self.last_rx = None
        self.promote_clock = None   # start of current increasing-rx streak
        # Seed from the MANAGER's tuned cooldown, not the module default:
        # a bench that injects cooldown=1.5 must get 1.5 on the very first
        # demote, or the next upward attempt lands at +60 s (t_38500a03:
        # NAT-04's 45 s window was blown by exactly this, deterministically
        # — the module constant won whenever a harness tuned it down).
        self.cooldown = cooldown
        self.next_attempt = None    # when the rung above may next be tried
        self.was_upward = False     # current aim is an unconfirmed promotion
        self.upward_since = None    # when the current aim first failed to
                                    # earn evidence on ITS OWN endpoint
        self.established_since = None
        self.assumed = self.state != BLOCKED   # start rung believed, not seen
        self.last_evidence = {"tier": self.state, "assumed": self.assumed}
        self.last_transition = None
        self.transitions = []
        # D8b spray state (pure bookkeeping; the sender lives in
        # client_punch). None | "due" | "running" | "done"; punch_endpoint
        # is the PONG-confirmed endpoint the DIRECT_WAN aim retargets to.
        # It is ONLY an aim — a handshake on it is still the sole promotion
        # evidence, so a spray can never fake a direct claim.
        self.spray_state = None
        self.punch_endpoint = None
        self.spray_packets = None

    def endpoint(self):
        if self.aim == DIRECT_WAN and self.punch_endpoint:
            return self.punch_endpoint
        return self.ctx.get(self.aim) if self.aim in self.ladder else None


def _bringup(ladder):
    """Where a fresh peer starts: the *lowest* reachable rung (R1 D2).

    RELAY_TLS when present (the always-available channel); otherwise the
    worst rung the peer happens to have. A peer with no endpoint at all is
    BLOCKED from birth — that is the only case where a pair ever starts
    there, and never an intermediate stop for a pair that has a path.
    """
    if not ladder:
        return BLOCKED, BLOCKED
    start = RELAY_TLS if RELAY_TLS in ladder else ladder[-1]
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
                 cooldown_cap=COOLDOWN_CAP, spray=None,
                 upward_probe_hold=None):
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
        # D8b1: how long an upward aim may look healthy ONLY over another
        # endpoint before it collapses (see _probe's aim-evidence gate).
        self.upward_probe_hold = (upward_probe_hold if upward_probe_hold
                                  is not None else
                                  max(3.0 * probe_interval,
                                      2.0 * promote_hold))
        # D8b: bounded birthday-spray config (spray_config() output) or None.
        # None = feature off => the ladder behaves exactly as pre-D8b. An
        # already-clamped config (has "budget") is taken as-is; anything
        # else goes through spray_config() so the bounds are enforced once,
        # at the single point the ladder reads them.
        if spray is None or spray is False:
            self.spray = None
        elif isinstance(spray, dict) and "enabled" not in spray \
                and "budget" in spray:
            self.spray = spray          # already clamped by spray_config()
        else:
            self.spray = spray_config(spray)
        self._tracks = {}
        self._last_tick = None

    # ------------------------------------------------------------------ inputs
    def _wg(self, *args):
        try:
            rc, out = self.runner(["wg", "show", self.iface] + list(args))
        except shared.ToolTimeout as e:
            # Defense in depth (R11-Q1): the shipped default_runner returns
            # the bounded (124, msg) contract, but an injected runner that
            # RAISES on expiry must still not kill the probe loop — a dead
            # probe thread is the "ladder silently stops" failure the
            # timeout policy exists to eliminate. Failed probe == empty
            # evidence; the demotion path handles it like any dead tick.
            logger.warning("ladder probe tool timeout: %s", e)
            return ""
        return out if rc == 0 else ""

    def peer_contexts(self, peers, local_subnet=None, my_nat=None,
                      local_ip=None, exclude_name=None, peer_relay=False,
                      relay_b=None):
        """Build per-peer contexts from a get_peers payload.

        LAN_DIRECT candidate: same-subnet ``local_endpoint`` (LAN fast path).
        OBSERVED_DIRECT candidate: BOTH sides classified EIM and the control
        plane supplied a fresh ``observed_endpoint`` (observed / punched).
        PEER_RELAY candidate: only with the ``relay`` feature flag on AND a
        control-plane ``peer_relay_endpoint`` on the peer (S5a supplies
        both; until then the rung simply never materialises).
        RELAY_UDP candidate (R6.2b): ``relay_b`` — a mapping
        ``{pubkey: "host:port"}`` of peers this node holds a live, BOUND
        option-B allocation toward (the daemon feeds it from
        ``client_relayb.RelayBBridge.ladder_endpoints()``; since R6.2c the
        mapped value is the peer's LOOPBACK INJECTION port — the endpoint
        the WG peer must actually use, because ``generate_conf`` applies
        an aim verbatim and only the shim socket speaks framed B). A
        grant that revokes or a bind that dies simply vanishes from the
        mapping, and the next ``sync`` demotes the peer off the rung
        (R6.2 "demotion on recheck").
        RELAY_TLS candidate: the control-plane ``endpoint`` — the address
        the peer is reachable at via the always-available TLS-framed
        fallback relay (S5a = ADR option C).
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
            rel_b = None
            if relay_b:
                rel_b = relay_b.get(p.get("pubkey"))
            # D8a spray seam: the control plane MAY publish a candidate
            # endpoint set (sized by the mapping-variance observation of
            # the S4c diagnostics module). When the field is absent
            # (older control plane, stable mapping) the set degrades to
            # exactly [observed_endpoint] — wire-compat.
            cands = p.get("observed_candidates") or None
            if cands is None and p.get("observed_endpoint"):
                cands = [p["observed_endpoint"]]
            ctx = {
                "name": p.get("name"), "pubkey": p.get("pubkey"),
                LAN_DIRECT: lan, OBSERVED_DIRECT: wan,
                PEER_RELAY: relay, RELAY_UDP: rel_b,
                RELAY_TLS: p.get("endpoint"),
                "observed_candidates": cands,
            }
            ctxs.append(ctx)
        return ctxs

    def sync(self, contexts):
        """Add/refresh peer contexts; drop peers that disappeared.

        Existing state survives churn (no reset); a NEW peer starts at
        RELAY_TLS per R1 D2. The ladder is recomputed when the candidate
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
                self._tracks[key] = _PeerTrack(ctx, ladder, self.clock(),
                                               self.cooldown0)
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
        if tr.aim != DIRECT_WAN or DIRECT_WAN not in ladder:
            # D8b: a punch override belongs to exactly one DIRECT_WAN
            # attempt; a ladder-shape change invalidates it immediately.
            tr.punch_endpoint = None
            if tr.aim != DIRECT_WAN:
                tr.spray_state = None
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
        # wg reports latest-handshakes in CLOCK_REALTIME, so staleness is
        # measured on the wall clock; self.clock() (often monotonic) paces
        # probes and holds only. Mixing them yields an age of ~ -1.8e9 and
        # a peer that can never be declared dead.
        age = None if hs is None else self.wall() - hs
        xfer = transfer.get(pk)
        rx = xfer[0] if xfer else None

        healthy = (hs is not None and age is not None
                   and age <= self.handshake_max_age)
        # R6.2c: an upward probe is confirmed only by traffic that
        # actually ARRIVED ON THE AIMED LEG. The kernel's endpoint for a
        # peer follows any authenticated packet (roaming), so a live lower
        # relay leg keeps latest-handshakes fresh and transfer climbing
        # while a higher probe is in flight — handshake-freshness alone
        # would false-confirm the rung over relay-forwarded packets. An
        # unknown observed endpoint is evidence-free (old `wg` backends,
        # unit-test stubs): fall back to the classic rule.
        if healthy and tr.aim != tr.state:
            _obs = endpoints.get(pk)
            _aim_ep = tr.endpoint()
            if _obs is not None and _aim_ep is not None and _obs != _aim_ep:
                healthy = False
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
                # D8b: the punch attempt collapsed — drop its aim override
                # and let the NEXT promotion attempt re-spray fresh.
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._retry_failed(tr, evidence))
                return out
            worse = _rung_below(tr.ladder, tr.state)
            if worse:
                frm = tr.state
                tr.state = tr.aim = worse
                tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._emit(tr, frm, worse, "demote", evidence))
                logger.info("path %s: %s -> %s (%s)",
                            tr.ctx.get("name"), frm, worse, evidence)
            else:
                # lowest rung dead: terminal BLOCKED, exactly once
                tr.aim = tr.ladder[-1] if tr.ladder else BLOCKED
                frm = tr.state
                tr.state = BLOCKED
                tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._emit(tr, frm, BLOCKED, "exhausted", evidence))
                logger.info("path %s: %s -> BLOCKED (%s)",
                            tr.ctx.get("name"), frm, evidence)
            return out

        # an upward probe is in flight (aim is one rung above state): commit
        # only with a confirmed handshake + PROMOTE_HOLD of increasing
        # transfer measured on the *aimed* endpoint
        if tr.aim != tr.state:
            # D8b1: the evidence must belong to the AIMED endpoint. While a
            # WAN aim is dead, the settled relay path can keep answering
            # (the splice forwards to the stale tuple), so a globally fresh
            # handshake + growing rx would promote a rung that carries
            # nothing. Require the endpoint we actually hear the peer on to
            # be on the aimed host; until then the hold never accumulates,
            # and an aim that never earns its own evidence collapses like a
            # dead probe so the next attempt can re-aim / re-spray.
            aim_ep = tr.endpoint()
            seen = endpoints.get(pk)
            aim_host = aim_ep.rsplit(":", 1)[0] if aim_ep else None
            seen_host = seen.rsplit(":", 1)[0] if seen else None
            if aim_host is not None and seen_host is not None \
                    and aim_host != seen_host:
                tr.promote_clock = None
                if tr.upward_since is None:
                    tr.upward_since = now
                if now - tr.upward_since >= self.upward_probe_hold:
                    tr.was_upward = False
                    tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)
                    tr.aim = tr.state
                    tr.next_attempt = now + tr.cooldown
                    tr.punch_endpoint = None
                    tr.spray_state = None
                    tr.upward_since = None
                    out.append(self._retry_failed(tr, evidence))
                    logger.info("path %s: aim %s never earned endpoint "
                                "evidence, collapsing to %s",
                                tr.ctx.get("name"), aim_ep, tr.state)
                return out
            tr.upward_since = None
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
                # D8b: the DIRECT_WAN attempt is exactly where a single
                # aimed hole-punch misses under a varying mapping — mark it
                # spray-due. The sender (client_punch.SprayRunner) claims
                # the request, bounds its own budget, and reports back
                # through punch_hit()/spray_finished(); the ladder only ever
                # promotes on WireGuard handshake evidence.
                if above == DIRECT_WAN and self.spray and \
                        tr.ctx.get("observed_candidates"):
                    tr.spray_state = "due"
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

    def observed_candidates(self):
        """{peer_name: [endpoint, ...]} spray candidates per peer (D8a seam).

        Reads the ``observed_candidates`` ctx key; falls back to
        ``[observed_endpoint]`` when the control plane predates the field
        (wire-compat: the candidate set of a stable mapping is exactly the
        one endpoint hole-punch already aims at). Ladder wiring that DECIDES
        when to spray is D8b; this accessor only exposes the seam.
        """
        out = {}
        for tr in self._tracks.values():
            cands = tr.ctx.get("observed_candidates")
            if cands:
                out[tr.ctx.get("name")] = list(cands)
        return out

    # ------------------------------------------------------------ D8b spray
    def _spray_request(self, tr):
        """Build the bounded spray request for one peer, or None."""
        cands = tr.ctx.get("observed_candidates") or []
        host = None
        ports = []
        for ep in cands:
            try:
                h, _, p = str(ep).rpartition(":")
                port = int(p)
            except ValueError:
                continue
            if not h:
                continue
            host = host or h
            if h == host and port not in ports:
                ports.append(port)
        if host is None or not ports or not self.spray:
            return None
        return {"host": host, "ports": ports[:self.spray["budget"]],
                "budget": min(len(ports), self.spray["budget"]),
                "rate": self.spray["rate"]}

    def _by_name(self, peer_name):
        for tr in self._tracks.values():
            if tr.ctx.get("name") == peer_name:
                return tr
        return None

    def spray_requests(self):
        """{peer_name: request} for peers whose DIRECT_WAN attempt wants a
        spray. Pure read — nothing is consumed until :meth:`claim_spray`."""
        out = {}
        for tr in self._tracks.values():
            if tr.spray_state != "due" or not self.spray:
                continue
            req = self._spray_request(tr)
            if req is not None:
                out[tr.ctx.get("name")] = req
        return out

    def claim_spray(self, peer_name):
        """due -> running; returns the request or None (nothing claimable)."""
        tr = self._by_name(peer_name)
        if tr is None or tr.spray_state != "due" or not self.spray:
            return None
        req = self._spray_request(tr)
        if req is None:
            return None
        tr.spray_state = "running"
        return req

    def punch_hit(self, peer_name, endpoint):
        """Sender reports an authenticated PONG from ``endpoint``.

        The only effect is an AIM override of the in-flight DIRECT_WAN
        attempt (plus snapshot/diag visibility). Promotion still happens in
        _probe() solely on WireGuard handshake + hold evidence, so a punch
        hit against a peer that can never answer (e.g. a misclassified
        symmetric NAT) leaves the pair on its relay rung — a spray can never
        fake a direct claim.
        """
        tr = self._by_name(peer_name)
        if (tr is None or tr.spray_state != "running"
                or tr.aim != DIRECT_WAN or not endpoint
                or ":" not in str(endpoint)):
            return False
        tr.punch_endpoint = str(endpoint)
        tr.spray_state = "done"
        return True

    def spray_finished(self, peer_name, packets=None):
        """Sender reports exhaustion without a hit: close the attempt so a
        later promotion can spray again."""
        tr = self._by_name(peer_name)
        if tr is None or tr.spray_state != "running":
            return False
        tr.spray_state = "done"
        tr.spray_packets = packets
        return True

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
                "relayed": tr.state in RELAY_TIERS,
                "exit0": exit0_plan_for_tier(tr.state),
                "fails": tr.fails,
                "cooldown": tr.cooldown,
                "evidence": dict(tr.last_evidence),
                "last_transition": tr.last_transition,
                "netcheck": None,   # S4c fills (mapping_varies_by_dest, ...)
                "spray": (None if self.spray is None else
                          {"state": tr.spray_state,
                           "punch_endpoint": tr.punch_endpoint,
                           "packets": tr.spray_packets}),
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
            if tr.state in RELAY_TIERS:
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
        "connection ladder (tier per peer; bring-up starts at RELAY_TLS):",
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
        tier = p.get("state")
        relayed = p.get("relayed", tier in RELAY_TIERS)
        lines.append("  %s: tier=%s aim=%s@%s fails=%d cooldown=%.0fs%s"
                     % (name, tier, p.get("aim"),
                        p.get("aim_endpoint"), p.get("fails", 0),
                        float(p.get("cooldown", COOLDOWN)),
                        " [relayed]" if relayed else ""))
        lines.append("    ladder=%s" % ">".join(p.get("ladder") or [BLOCKED]))
        lines.append("    evidence: last_handshake_age=%s rx_bytes=%s "
                     "endpoint=%s consecutive_failures=%s assumed=%s"
                     % (ev.get("last_handshake_age"), ev.get("rx_bytes"),
                        ev.get("endpoint"),
                        ev.get("consecutive_failures"),
                        ev.get("assumed")))
        exit0 = exit0_plan_for_tier(tier)
        if exit0:
            lines.append("    exit0: %s" % exit0["label"])
        if lt:
            lines.append("    last_transition: %s %s->%s @%s"
                         % (lt.get("kind"), lt.get("from"), lt.get("to"),
                            lt.get("ts")))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Acceptance pair surface (qa/nat-route-matrix rows NAT-03 / NAT-04 / NAT-08)
# ---------------------------------------------------------------------------
#
# ``ClientPath`` is a single-pair session object driven by the real
# PathManager. Transport is chosen at construction:
#
#   * lab — the QA-H F1 testbed namespaces (qah-client/qah-mid/qah-srv)
#     exist: real kernel WireGuard in qah-client and qah-srv plus a UDP
#     splice in qah-mid. The testbed partitions the FORWARD hook inside
#     qah-mid; splice traffic is input/output there, never forwarded, so
#     a direct-path partition kills direct and leaves the relay tier up
#     (exactly the NAT-04 regime).
#   * sim — no testbed: the datapath is modelled by a scripted ``wg show``
#     runner (relay always flows; direct flows only when flagged). The
#     state machine, thresholds and evidence are the production ones.
#
# ``MeshPair`` is the NAT-08 surface: the R1 §2.6 connectivity matrix as
# policy. A pair whose classification says endpoint-dependent mapping
# (hard NAT) on either side gets NO direct candidate: it connects via the
# relay tier and never attributes a direct handshake.
#
# Harness timers below are TEST-BENCH values (like the L2 netns harness);
# production thresholds remain the module constants (HYSTERESIS).

_QAH = ("qah-client", "qah-mid", "qah-srv")
_QAH_IP = {"client": "10.240.0.1", "srv": "10.240.1.2",
           "relay_c": "10.240.0.2", "relay_s": "10.240.1.1"}
_QAH_MESH = ("100.127.44.11", "100.127.44.12")

#: Embedded in the splice's argv so teardown can identify exactly our lab
#: splices across process trees (quiesce_lab_transports / conftest sweep).
_SPLICE_MARKER = "# shomescale-lab-splice"

#: Bench timers: demote window ~25 + 3*0.4 = 26.2 s, well inside the
#: NAT-04 assertion bound (90 s); production DEMOTE_WINDOW stays 300 s.
_HARNESS = dict(probe_interval=0.4, demote_after=3, promote_hold=1.0,
                cooldown=1.5, handshake_max_age=25.0)


def _ns_argv(ns, argv):
    return ["ip", "netns", "exec", ns] + [str(a) for a in argv]


def _ns_run(ns, argv, timeout=20.0):
    """Bounded netns exec (R11-Q1). A wedged in-namespace command returns
    (124, msg) instead of holding the caller's thread forever — the exact
    wedge the R10 audit reproduced under py-spy (transport ping stuck in
    an unbounded ``subprocess.run``, wait_state never released)."""
    try:
        p = shared.run_tool(_ns_argv(ns, argv), timeout=timeout,
                            capture_output=True, text=True)
    except shared.ToolTimeout as e:
        logger.warning("netns exec timed out in %s: %s", ns, e)
        return 124, str(e)
    return p.returncode, p.stdout + p.stderr


def _qah_lab_ready():
    """True when the QA-H F1 testbed is currently built (fixture active)."""
    try:
        p = shared.run_tool(["ip", "netns", "list"],
                            timeout=shared.TOOL_TIMEOUT_QUICK,
                            capture_output=True, text=True)
    except (OSError, shared.ToolTimeout):
        return False
    return _QAH[0] in p.stdout


def _kill_proc_group(proc, timeout=3.0):
    """Terminate a `ip netns exec ...` Popen AND its forked payload.

    The wrapper forks, so terminate()/kill() only reach iproute2; the
    payload must be reaped via the (private, start_new_session=True)
    process group we started it in."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.warning("splice pid %s refused to die", proc.pid)


def _signal_marker_splices(sig):
    """Send sig to every live process whose cmdline carries our marker."""
    killed = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as fh:
                cmd = fh.read().decode("utf-8", "replace")
        except OSError:
            continue
        if _SPLICE_MARKER in cmd:
            try:
                os.kill(int(entry), sig)
                killed.append(int(entry))
            except OSError:
                pass
    return killed


#: Every live ClientPath (WeakSet: closed/GC'd paths drop out on their own).
_LIVE_PATHS: "weakref.WeakSet[ClientPath]" = weakref.WeakSet()


def quiesce_lab_transports():
    """Deterministic teardown between acceptance rows (t_38500a03).

    A row that fails mid-body (strict-xfail rows DO run their bodies) can
    otherwise leak a lab ClientPath: a daemon thread, two wg0 interfaces
    and a splice that keep touching the shared F1 testbed the next row
    builds on. Close every registered path, then sweep the /proc for any
    marker-carrying splice whose owner died without close()."""
    for path in list(_LIVE_PATHS):
        try:
            path.close()
        except Exception:
            logger.exception("quiesce: ClientPath.close() failed")
    _signal_marker_splices(signal.SIGTERM)
    time.sleep(0.3)
    _signal_marker_splices(signal.SIGKILL)


class _LabTransport:
    """WG endpoints in qah-client/qah-srv + UDP splice in qah-mid."""

    RELAY = "relay"
    DIRECT = "direct"

    _SPLICE = (
        _SPLICE_MARKER + "\n"
        "import socket\n"
        # socket.socket() defaults to SOCK_STREAM — an unconnected TCP
        # socket binds fine but recvfrom answers ENOTCONN forever; be
        # explicit (this exact bug silently killed the first splice).
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('0.0.0.0', 51821))\n"
        # peers' underlay:port is control-plane knowledge (as in a real
        # DERP relay): pre-register it or the first handshake waits for
        # one init from each side and blows the harness demote budget.
        "peer = {'%s': ('%s', 51820), '%s': ('%s', 51820)}\n"
        "side = {'%s': '%s', '%s': '%s'}\n"
        "while True:\n"
        "    d, src = s.recvfrom(65535)\n"
        "    peer[src[0]] = src\n"
        "    other = side.get(src[0])\n"
        "    if other and other in peer:\n"
        "        s.sendto(d, peer[other])\n"
    ) % (_QAH_IP["client"], _QAH_IP["client"], _QAH_IP["srv"],
         _QAH_IP["srv"],
         _QAH_IP["client"], _QAH_IP["srv"], _QAH_IP["srv"],
         _QAH_IP["client"])

    def __init__(self):
        self.stop_evt = threading.Event()
        self.relay = None
        self.pub = {}
        priv = {}
        for side in ("client", "srv"):
            p = shared.run_tool(["wg", "genkey"],
                                timeout=shared.TOOL_TIMEOUT_QUICK,
                                capture_output=True, text=True, check=True)
            priv[side] = p.stdout.strip()
            p = shared.run_tool(["wg", "pubkey"], input=priv[side].encode(),
                                timeout=shared.TOOL_TIMEOUT_QUICK,
                                capture_output=True, check=True)
            self.pub[side] = p.stdout.decode().strip()
        for side, mesh in (("client", _QAH_MESH[0]), ("srv", _QAH_MESH[1])):
            ns = _QAH[0] if side == "client" else _QAH[2]
            _ns_run(ns, ["ip", "link", "del", "wg0"])       # idempotent
            rc, out = _ns_run(ns, ["ip", "link", "add", "wg0",
                                   "type", "wireguard"])
            if rc:
                raise RuntimeError("wg link add in %s: %s" % (ns, out))
            # wireguard-tools >= 20250521 will not fopen files after
            # dropping privileges: feed the key via bash process
            # substitution (same recipe as the S2/S4b L2 harnesses).
            rc, out = _ns_run(ns, ["bash", "-c",
                                   "wg set wg0 private-key <(echo %s) "
                                   "listen-port 51820" % priv[side]])
            if rc:
                raise RuntimeError("wg set private-key in %s: %s" % (ns, out))
            _ns_run(ns, ["ip", "addr", "add", "%s/32" % mesh, "dev", "wg0"])
            _ns_run(ns, ["ip", "link", "set", "wg0", "up"])
        for side, other, mesh in (("client", "srv", _QAH_MESH[1]),
                                  ("srv", "client", _QAH_MESH[0])):
            ns = _QAH[0] if side == "client" else _QAH[2]
            # /32 addressing needs the explicit peer route or the mesh is
            # simply "Network is unreachable"
            _ns_run(ns, ["ip", "route", "add", "%s/32" % mesh, "dev", "wg0"])
            relay_ep = ("%s:51821" % _QAH_IP["relay_c"] if side == "client"
                        else "%s:51821" % _QAH_IP["relay_s"])
            rc, out = _ns_run(ns, ["wg", "set", "wg0", "peer",
                                   self.pub[other], "allowed-ips",
                                   "%s/32" % mesh, "endpoint", relay_ep,
                                   "persistent-keepalive", "25"])
            if rc:
                raise RuntimeError("wg peer in %s: %s" % (ns, out))
        # start_new_session: `ip netns exec` FORKS its payload, so
        # terminate() on the Popen pid would only kill the iproute2 wrapper
        # and orphan the python splice (10 such orphans were found on the
        # shared runner, t_38500a03). A private process group lets close()
        # kill wrapper and payload together. sys.executable (not the host
        # /usr/bin/env python3) so the payload starts warm and identical to
        # the L2 harnesses.
        # subprocess-timeout-policy ALLOWLIST: this is NOT a one-shot tool
        # call — it is the lab splice relay, long-lived BY DESIGN for the
        # whole lab lifetime, with explicit teardown (terminate/kill in
        # close(), killpg sweep by _SPLICE_MARKER in conftest). run_tool()
        # (subprocess.run) cannot host a surviving child, so it stays a
        # Popen; see tests/test_subprocess_timeout_policy.py ALLOWLIST.
        self.relay = subprocess.Popen(
            _ns_argv(_QAH[1], [sys.executable, "-c", self._SPLICE]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        self._wait_splice_ready()
        self._aimed = {}

    def _wait_splice_ready(self, timeout=10.0):
        """Block until the splice actually owns :51821 in qah-mid.

        Without this the first WG handshakes are UDP-dropped on an
        unbound port, and WireGuard's handshake-init rate limiter turns
        those drops into multi-second backoff — slower than the bench
        demote window, so a fresh pair 'exhausts' to BLOCKED before the
        relay tier physically exists (the NAT-04 event trace)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.relay.poll() is not None:
                raise RuntimeError("lab splice exited at startup (rc=%s)"
                                   % self.relay.returncode)
            rc, out = _ns_run(_QAH[1], ["ss", "-uln"])
            if rc == 0 and ":51821" in out:
                return
            time.sleep(0.05)
        raise RuntimeError("lab splice never bound :51821 in %s (%.0fs)"
                           % (_QAH[1], timeout))

    def _prewarm_relay(self, budget=30.0):
        """Handshake the WG session over the relay before any PathManager
        exists, so the first probe tick sees fresh evidence instead of a
        cold interface (see t_38500a03: cold-start backoff > bench demote
        window false-exhausts the assumed bring-up rung on a busy host).

        MEASURED budget (t_8fc6c2f7 D-3): the old 40x0.2 s sleep-loop was
        an ~8 s *sleep* budget, not 8 s of wall-clock tolerance — on a
        loaded shared host a fresh WG handshake routinely needs longer
        than that and the loop false-exhausted (NAT-03 failed suite-only,
        passed standalone). Poll fast, give the handshake real time."""
        deadline = time.monotonic() + budget
        while time.monotonic() < deadline:
            if self.ping():
                return
            time.sleep(0.1)
        raise RuntimeError("lab relay pre-warm failed: mesh ping never "
                           "flowed through the splice within %.0fs" % budget)

    def endpoints(self, which):
        if which == self.RELAY:
            return ("%s:51821" % _QAH_IP["relay_c"],
                    "%s:51821" % _QAH_IP["relay_s"])
        return ("%s:51820" % _QAH_IP["srv"], "%s:51820" % _QAH_IP["client"])

    def apply_aim(self, tier):
        which = self.RELAY if tier in (PEER_RELAY, RELAY_TLS) else self.DIRECT
        eps = self.endpoints(which)
        for idx, side in enumerate(("client", "srv")):
            if self._aimed.get(side) == eps[idx]:
                continue
            ns = _QAH[0] if side == "client" else _QAH[2]
            other = self.pub["srv" if side == "client" else "client"]
            _ns_run(ns, ["wg", "set", "wg0", "peer", other,
                         "endpoint", eps[idx]])
            self._aimed[side] = eps[idx]

    def wg_evidence(self, *args):
        return _ns_run(_QAH[0], ["wg", "show", "wg0"] + list(args))

    def ping(self):
        rc, _ = _ns_run(_QAH[0], ["ping", "-c", "1", "-W", "0.3",
                                  _QAH_MESH[1]])
        return rc == 0

    def close(self):
        if self.relay:
            _kill_proc_group(self.relay)
            self.relay = None
        for ns in (_QAH[0], _QAH[2]):
            _ns_run(ns, ["ip", "link", "del", "wg0"])


class ClientPath:
    """One pair session with the five-state ladder — NAT-03/NAT-04 surface.

    Bring-up starts at RELAY_TLS (R1 D2). ``observe_handshake('direct')``
    feeds completed-handshake evidence for the direct tier; promotion then
    completes on increasing transfer within the bench hold. ``wait_state``
    measures real seconds and returns the monotonic timestamp at arrival,
    so acceptance rows publish MEASURED timers (R4 §8), never vendor ones.
    """

    def __init__(self, client="pair-A", peer="pair-B", transport=None):
        self._name = peer
        mode = transport or ("lab" if _qah_lab_ready() else "sim")
        self.mode = mode
        self._stop = threading.Event()
        self._direct_ok = False          # sim: does the direct path flow?
        self._now = 1000.0               # sim fake clock
        self._rx = 0
        self._events = []
        if mode == "lab":
            self._lab = _LabTransport()
            self._pub = self._lab.pub["srv"]
            wan = "%s:51820" % _QAH_IP["srv"]
            derp = "%s:51821" % _QAH_IP["relay_c"]
            self._runner = lambda argv: self._lab.wg_evidence(*argv[3:])
            self._clock = time.time
        elif mode == "sim":
            self._lab = None
            self._pub = "sim0pubkey0000000000000000000000000000000000000="
            wan = "198.51.100.9:51820"
            derp = "203.0.113.5:51820"
            self._runner = self._sim_runner
            self._clock = lambda: self._now
        else:
            raise ValueError("transport must be 'lab' or 'sim'")
        ctx = {"name": self._name, "pubkey": self._pub, LAN_DIRECT: None,
               OBSERVED_DIRECT: wan, PEER_RELAY: None, RELAY_TLS: derp}
        self._pm = PathManager(interface="wg0", runner=self._runner,
                               clock=self._clock, wall=self._clock,
                               **_HARNESS)
        self._pm.sync([ctx])
        if self._lab:
            self._lab.apply_aim(RELAY_TLS)
            self._lab._prewarm_relay()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="clientpath-%s" % peer)
        self._thread.start()
        _LIVE_PATHS.add(self)

    # ------------------------------------------------------- lifecycle
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ------------------------------------------------------------------ loop
    def _loop(self):
        while not self._stop.wait(0.1):
            lab = self._lab          # close() may drop it under us
            if lab:
                self._events.extend(self._pm.tick())
                snap = self._pm.state_snapshot().get(self._name) or {}
                tier = snap.get("aim")
                if tier:
                    lab.apply_aim(tier)
                lab.ping()           # keepalive + transfer evidence
            else:
                self._now += 0.3          # sim clock at 3x real time
                self._events.extend(self._pm.tick())

    def _track(self):
        return next(iter(self._pm._tracks.values()), None)

    def _sim_runner(self, argv):
        what = str(argv[-1])
        tr = self._track()
        aimed_direct = bool(tr) and tr.aim.startswith("DIRECT")
        # sim transport: the relay tier always flows (bring-up premise);
        # the direct tier flows only once observed reachable
        up = (not aimed_direct) or self._direct_ok
        if what == "latest-handshakes":
            ts = int(self._now) if up else 0
            return 0, "%s\t%d\n" % (self._pub, ts)
        if what == "transfer":
            if up:
                self._rx += 1000
            return 0, "%s\t%d\t%d\t0\n" % (self._pub, self._rx, self._rx)
        if what == "endpoints":
            return 0, "%s\t%s\n" % (self._pub, "198.51.100.9:51820"
                                    if aimed_direct else
                                    "203.0.113.5:51820")
        return 1, ""

    def _sim_pump(self, fake_seconds):
        """Advance the fake clock and drive ticks (promotion holds are
        measured on the simulated clock)."""
        deadline = self._now + fake_seconds
        while self._now < deadline:
            self._now += 0.25
            self._events.extend(self._pm.tick())

    # ------------------------------------------------------------- surface
    def state(self):
        snap = self._pm.state_snapshot().get(self._name) or {}
        return snap.get("state", BLOCKED)

    def observe_handshake(self, kind="direct"):
        """A completed handshake on the named path class.

        'direct' is the promotion evidence of NAT-03: the bottom rung is
        first CONFIRMED with real evidence (R1 D2 order — a pair that has
        never handshaked anywhere has no 'direct promotion' to speak of,
        and aiming at direct pre-splice only burns WG init backoff), then
        the direct endpoint is installed and the ladder walks up on
        measured transfer within the bench hold. 'relay' simply confirms
        the bottom rung.
        """
        if kind == "direct":
            self._direct_ok = True
            if self._lab:
                self.wait_state((OBSERVED_DIRECT, LAN_DIRECT, PEER_RELAY,
                                 RELAY_TLS), timeout=20)
            tr = self._track()
            if tr is not None:
                tr.aim = _rung_above(tr.ladder, tr.state) or tr.state
            if self._lab:
                self._lab.apply_aim(OBSERVED_DIRECT)
            self.wait_state((OBSERVED_DIRECT, LAN_DIRECT), timeout=45)
        else:
            if not self._lab:
                self._sim_pump(2)
        return self.state()

    def wait_state(self, states, timeout=120):
        wanted = (states,) if isinstance(states, str) else tuple(states)
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            if self.state() in wanted:
                return time.monotonic()
            time.sleep(0.2)
        raise AssertionError(
            "pair %s never reached %r in %.0fs (state=%s, events=%r)"
            % (self._name, wanted, timeout, self.state(),
               [(e["from"], e["to"], e["kind"]) for e in self._events[-8:]]))

    def ping(self):
        if self._lab:
            return self._lab.ping()
        return self.state() != BLOCKED

    def counters(self):
        snap = self._pm.state_snapshot().get(self._name) or {}
        state = snap.get("state", BLOCKED)
        path = ("direct" if state.startswith("DIRECT")
                else "blocked" if state == BLOCKED else "relay")
        ev = snap.get("evidence") or {}
        return {"path": path, "tier": state,
                "rx_bytes": ev.get("rx_bytes"),
                "consecutive_failures": ev.get("consecutive_failures")}

    def close(self):
        self._stop.set()
        _LIVE_PATHS.discard(self)
        lab, self._lab = self._lab, None   # _loop() holds a local ref
        if lab:
            lab.close()
        if self._thread.is_alive():
            self._thread.join(timeout=5)


# ---------------------------------------------------------------------------
# NAT-08 — pairwise connectivity matrix (R1 §2.6) as ladder policy
# ---------------------------------------------------------------------------

_STUN_BINDING = bytes.fromhex("00010000") + b"\x53\x34\x42\x73" + \
    bytes(12)   # type=Binding Request, len=0, our own 16-byte "txn"


def _stun_mapped(addr, port, timeout=1.5):
    """Minimal STUN Binding request → mapped (ip, port) or None."""
    import socket as _socket
    try:
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(_STUN_BINDING, (addr, port))
        data, _ = s.recvfrom(2048)
    except OSError:
        return None
    if len(data) < 20 or data[:2] != b"\x01\x01":
        return None
    off = 20
    while off + 4 <= len(data):
        atype, alen = int.from_bytes(data[off:off + 2], "big"), \
            int.from_bytes(data[off + 2:off + 4], "big")
        body = data[off + 4:off + 4 + alen]
        if atype in (0x0001, 0x0020) and len(body) >= 8:
            family = int.from_bytes(body[2:4], "big")
            pport = int.from_bytes(body[4:6], "big")
            raw = body[6:10]
            if atype == 0x0020:      # XOR-MAPPED-ADDRESS
                pport ^= 0x2112A83C >> 16
                cookie = int.from_bytes(data[4:8], "big")
                ip = bytes(b ^ ((cookie >> (24 - 8 * i)) & 0xFF)
                           for i, b in enumerate(raw))
            else:
                ip = raw
            if family in (1, 2):
                return "%d.%d.%d.%d" % tuple(ip), pport
        off += 4 + alen + (alen % 2)
    return None


def _classify_edm(netcheck, responders):
    """EDM (hard NAT) from the netcheck dict, else from live STUN evidence
    across >=2 responders (R1 D6: classification needs >=2 observations)."""
    nc = netcheck() if callable(netcheck) else netcheck
    if isinstance(nc, dict) and "mapping_varies_by_dest" in nc:
        return bool(nc["mapping_varies_by_dest"])
    mapped = [m for m in (_stun_mapped(a, p) for a, p in (responders or ()))
              if m]
    return len(mapped) >= 2 and len({m[1] for m in mapped}) >= 2


class MeshPair:
    """A pair brought up under the pairwise outcome matrix (NAT-08).

    easy×easy may go direct; anything with a hard-NAT side is relayed, by
    CANDIDATE POLICY (no direct candidate is ever installed), which is why
    ``direct_handshakes()`` stays 0 — the machine cannot be blamed for a
    path it was never given.
    """

    def __init__(self, client_netcheck=None, peer_netcheck=None,
                 responders=()):
        self._edm = bool(_classify_edm(client_netcheck, responders)) or \
            bool(_classify_edm(peer_netcheck, responders))
        self._name = "mesh-peer"
        self._pub = "simmeshpub00000000000000000000000000000000000000="
        self._direct_hs = 0
        self._direct_ok = False          # only easy×easy pairs ever flow direct
        self._now = 1000.0
        self._rx = 0
        wan = None if self._edm else "198.51.100.77:51820"
        ctx = {"name": self._name, "pubkey": self._pub, LAN_DIRECT: None,
               OBSERVED_DIRECT: wan, PEER_RELAY: None,
               RELAY_TLS: "203.0.113.77:51820"}
        self._pm = PathManager(interface="wg0", runner=self._runner,
                               clock=lambda: self._now,
                               wall=lambda: self._now, **_HARNESS)
        self._pm.sync([ctx])

    def _runner(self, argv):
        what = str(argv[-1])
        if what == "latest-handshakes":
            return 0, "%s\t%d\n" % (self._pub,
                                    int(self._now) if self._direct_ok
                                    else int(self._now))
        if what == "transfer":
            self._rx += 1000
            return 0, "%s\t%d\t%d\t0\n" % (self._pub, self._rx, self._rx)
        if what == "endpoints":
            return 0, "%s\t%s\n" % (self._pub,
                                    "203.0.113.77:51820")
        return 1, ""

    def connect(self, timeout=60):
        """Bring the pair up: the sim clock advances at 10x so a 10 s
        hold completes in real 1 s; timeout is real seconds."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for _ in range(4):
                self._now += 0.25
                self._pm.tick()
            if not self._edm:
                self._direct_ok = True
            tr = next(iter(self._pm._tracks.values()))
            if tr.state == OBSERVED_DIRECT:
                self._direct_hs = max(self._direct_hs, 1)
            if (tr.aim == tr.state and tr.established_since is not None
                    and (tr.next_attempt or 0) <= self._now
                    and (self._edm or tr.state == OBSERVED_DIRECT)):
                break
            time.sleep(0.05)
        return self.state()

    def state(self):
        snap = self._pm.state_snapshot().get(self._name) or {}
        return snap.get("state", BLOCKED)

    def direct_handshakes(self):
        return self._direct_hs
