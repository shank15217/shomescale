"""shomescale client: seven-rung connection ladder v4 with per-rung
hysteresis (S4b; R6.2b; R10 default-adaptive).

Tiers, best to worst (R10 decision t_3c1ed27c D1):

    LAN_DIRECT      directory-advertised local candidate(s) (same real
                    prefix first = lan_same_subnet, routed-local second =
                    lan_routed), committed on completed WG handshake      best
    OBSERVED_DIRECT observed-endpoint / hole-punched direct (both EIM)
    PUBLIC_DIRECT   the peer's DIRECTORY public endpoint — a DIRECT rung
                    (pre-R10 this sat in the RELAY_TLS slot; the decision
                    named it honestly and moved it)
    PEER_RELAY      relayed through another tailnet member (stub, below)
    RELAY_UDP       UDP relay: framed UDP 42042 (70 B header, R6.2a;
                    dev shorthand 'Option B')
    RELAY_TLS       TLS relay: same framing over TLS/TCP 443 (dev
                    shorthand 'Option C'). Materialized in v1.1.x by
                    t_78be214a (client_relayc shim + co-located
                    --relay-tls relay): the bottom rung that exists for
                    networks dropping every UDP except DNS; when the
                    directory advertises no TLS relay the honest bottom
                    stays RELAY_UDP-or-BLOCKED with an explicit
                    blocked_reason
    BLOCKED         terminal — nothing reachable, always with a reason

**Bring-up is LOCAL-FIRST (R10 D1, replaces relay-first)**: a peer with
LAN candidates starts at LAN_DIRECT; otherwise at its lowest available
rung. A dead LAN costs one bounded ~20-40 s detour (LAN demotes after 2
failed probes, handshake_max_age 90 s, promote_hold 0 s); a live LAN is
committed the moment a completed handshake plus one healthy probe are
observed. Promotion walks *up* on evidence; demotion walks *down*.

**Default behaviour (R10 D3)**: the ladder is built by default
(``adaptive_path`` is the first default-on dataplane feature);
``safe_mode`` does not disable it — endpoint re-aim never touches the
default route or ``ip_forward``, so the ladder runs in safe mode too.

The relay tier split (R6.2b, t_6de6296b): the UDP relay (framed UDP
through ``shomescale_relayb``) sits directly above the TLS relay: UDP
beats TLS when it works, TLS is the always-available channel when UDP is
blocked. R10 made RELAY_TLS honest: it is the REAL TLS relay rung, and
v1.1.x (t_78be214a) materialized it — the client shim is
``client_relayc`` toward the co-located ``--relay-tls`` server, and the
directory endpoint keeps its own rung (PUBLIC_DIRECT) instead of wearing
a relay's clothes. Old name
``DERP_RELAY`` and the v2 names stay importable as aliases carrying the
new values.

Ranking is absolute (R1 D1): a direct path always outranks a peer-relayed
path, and peer-relayed outranks a relay, even when the worse path was
established first. The machine enforces this by construction: transitions
are strictly between adjacent rungs of the peer's own ladder, state follows
rank order, and a better rung is only *committed* after it shows completed
handshakes of its own.

PEER_RELAY and RELAY_UDP are rungs in the ladder but need an external
dataplane before they materialise for a peer: PEER_RELAY appears only
when the ``relay`` feature flag is on AND the control plane supplies a
``peer_relay_endpoint`` (S5a); RELAY_UDP appears only when this node
holds a live, bound option-B allocation toward that peer (R6.2a
``shomescale_relayb`` shim, surfaced via ``peer_contexts(relay_b=...)``).
With neither (the stock v1.1.0 deployment) the typical ladder is
``LAN_DIRECT > PUBLIC_DIRECT > BLOCKED`` — no fake relay rung in the
middle, and BLOCKED always carries a reason.

All health evidence comes from ``wg show`` only — latest-handshakes,
transfer, endpoints. The single exception is the R10 ACTIVE HANDSHAKE
KICK (audit M3a): at most one packet per peer per probe tick toward the
peer's mesh address, and ONLY to force a kernel handshake attempt whose
completion is then judged like any other — a kick is never promotion
evidence (AC4 holds). Hysteresis is per-rung (R10 D3; exported via
``HYSTERESIS`` including the ``per_rung`` table):

- ``PROBE_INTERVAL`` (10 s) between health probes;
- LAN rungs demote after ``LAN_DEMOTE_AFTER`` (2) failed probes with a
  ``LAN_HANDSHAKE_MAX_AGE`` (90 s) backstop; WAN/relay demote after
  ``DEMOTE_AFTER`` (3) with ``HANDSHAKE_MAX_AGE`` (270 s), so the
  worst-case WAN death-detection window stays
  ``HANDSHAKE_MAX_AGE + DEMOTE_AFTER * PROBE_INTERVAL`` = 300 s
  (``DEMOTE_WINDOW``);
- promote one rung when the aimed rung shows a completed handshake on
  ITS OWN endpoint; WAN/relay also require the transfer to be
  increasing for ``PROMOTE_HOLD`` (300 s), LAN commits at
  ``LAN_PROMOTE_HOLD`` (0 s = handshake + 1 healthy probe), at most one
  rung per 3-probe window;
- after a demotion or a failed promotion, the next rung above may only be
  tried once ``COOLDOWN`` (60 s) has passed; a *failed promotion* doubles
  the cooldown (cap ``COOLDOWN_CAP`` 900 s); demotions off LAN additionally
  hit an anti-flap floor: ``LAN_COOLDOWN_FLOOR`` (120 s) minimum between
  LAN attempts once ``LAN_DEMOTES_FOR_FLOOR`` (2) LAN demotions happened
  inside ``LAN_COOLDOWN_FLOOR_WINDOW`` (600 s) — a flapping path produces
  one transition per doubling window, never a sawtooth;
- every transition carries the evidence that caused it and is reported to
  the control plane via ``report_path`` (``state_snapshot`` includes the
  per-peer ladder, tier, aim, LAN sub-label, blocked reason and last
  evidence so a dashboard can explain *why* a pair sits where it does).

Probe semantics note (kernel WG): ``latest-handshakes`` only advances on
handshake completion, and keep-alives do not touch it, so "dead" is decided
as *no completed handshake ever* OR *handshake older than the rung's max
age* (plus the kick check above, which turns a silent rung into two failed
probes ~20-30 s after a mid-session death instead of the measured
240-290 s). Promotion additionally requires increasing ``transfer`` on
WAN/relay rungs, which an idle keep-alive-only session never shows —
conservative by design there; LAN commits without it (hold 0 s) because a
completed handshake on a private candidate that passed the aim guard is
the boundary the decision chose (D2/D4).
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
#: R10 (decision t_3c1ed27c D1): the peer's DIRECTORY public endpoint is a
#: direct rung, not a relay. Pre-R10 it sat in the RELAY_TLS slot
#: (``peer_contexts``: RELAY_TLS = p["endpoint"]), which made every
#: "relayed" label a lie and made relay-first mean public-endpoint-first.
PUBLIC_DIRECT = "PUBLIC_DIRECT"
PEER_RELAY = "PEER_RELAY"
RELAY_UDP = "RELAY_UDP"        # UDP relay (ADR §4, R6.2a; 'Option B')
# RELAY_TLS = the TLS relay: framed payloads over TLS/TCP 443
# (shomescale_relay core, client_relayc shim). Materialized in v1.1.x
# (t_78be214a): the rung appears exactly when the control plane
# provisioned the pair (netmap relay_tls_alloc) and this node's relay
# connection is live; the honest bottom without a TLS relay stays
# RELAY_UDP-or-BLOCKED.
RELAY_TLS = "RELAY_TLS"
BLOCKED = "BLOCKED"

#: Ladder order, best -> worst. QA-N NAT-02 pins this exact export
#: (R10 t_622988db: seven entries — PUBLIC_DIRECT split out of RELAY_TLS
#: per decision D1; RELAY_TLS holds the real TLS relay rung since v1.1.x
#: (t_78be214a), PEER_RELAY stays as the reserved stub).
PATH_ORDER = (LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT,
              PEER_RELAY, RELAY_UDP, RELAY_TLS, BLOCKED)

#: Rung classes for the per-rung hysteresis table (D3). LAN ranks candidates
#: from the directory advertisement; WAN rungs are the observed/public
#: directs; RELAY_* traverse someone else's box.
WAN_RUNGS = (OBSERVED_DIRECT, PUBLIC_DIRECT)

#: Rungs whose traffic traverses a relay (labelled ``relay`` for P7
#: metrics and ``[relayed]`` in diag). PEER_RELAY counts: it is a relay
#: even though its dataplane is still a stub.
RELAY_TIERS = (PEER_RELAY, RELAY_UDP, RELAY_TLS)

#: Rungs that CLAIM an underlay leg (everything between the two floors).
#: R11.1 DEFECT-EDGE-RX: honesty bookkeeping (roam_suspect / roam_demote)
#: only ever applies to these — relay tiers and BLOCKED already say the
#: truth about where bytes ride.
DIRECT_TIERS = (LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT)
# OBSERVED_DIRECT is exported as DIRECT_WAN too (back-compat alias above);
# the tuple already contains it by value.

#: Honesty demote target: the relay rung the shim observation actually
#: points at. A settled DIRECT rung whose kernel endpoint is observed on
#: the loopback underlay for the whole demote window has POSITIVE proof
#: its bytes ride a local relay shim — option-B UDP (client_relayb) or
#: the TLS client shim (client_relayc), in that preference order.
#: PEER_RELAY is deliberately never a target (reserved stub: no working
#: dataplane to land on).
def _best_relay_rung(ladder):
    for rung in (RELAY_UDP, RELAY_TLS):
        if rung in (ladder or ()):
            return rung
    return None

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

# R11: upward promotion evidence must be ATTRIBUTED to the aimed underlay:
# a latest-handshake strictly newer than the upward-aim start, observed on
# a tick whose kernel endpoint equals the aimed endpoint (the kernel stamps
# endpoint and latest-handshake from the same authenticated packet). While
# an option-B relay binding is alive, relayed keepalives inject from the
# loopback shim and roam the observed endpoint back to it — a loopback
# observation inside an upward window is EXPECTED roaming: unattributed,
# not counter-evidence (zeroing it is what pinned pairs on RELAY_UDP
# forever). An upward aim that earns no fresh on-aim handshake within this
# window collapses like a dead probe instead of outliving the relay.
DIRECT_EVIDENCE_HOLD = 10.0      # s floor; window = 3 probe intervals (R11)
_RELAY_UNDERLAY_HOSTS = frozenset(("127.0.0.1", "::1", "[::1]"))
COOLDOWN = 60.0            # s before the rung above may be (re)tried
COOLDOWN_CAP = 900.0       # doubling cap after a failed promotion
# 2 WG rekey intervals (120 s) + margin: a live session rekeys well inside.
HANDSHAKE_MAX_AGE = 270.0

# --- R10 per-rung timings (decision t_3c1ed27c D3) -------------------------
# The WAN/relay values above stay EXACTLY as before (NAT-04 re-pins them);
# the LAN rung gets the fast table because a wrong LAN claim is cheap to
# test and expensive to sit on (the v1.0.0 live bug was a permanent pin).
LAN_DEMOTE_AFTER = 2             # two failed probes (~20 s) off a LAN rung
LAN_HANDSHAKE_MAX_AGE = 90.0     # s; active kick keeps live idles fresh,
                                 # so a lower backstop cannot false-demote
LAN_PROMOTE_HOLD = 0.0           # commit on completed handshake + 1 healthy
                                 # probe (no 300 s transfer hold upward)
LAN_COOLDOWN_FLOOR = 120.0       # s: minimum gap between LAN attempts once
LAN_DEMOTES_FOR_FLOOR = 2        # this many LAN demotes happen inside
LAN_COOLDOWN_FLOOR_WINDOW = 600.0  # this window (anti-flap floor)
#: Active handshake kick (audit M3a): on a settled DIRECT rung, when the
#: latest-handshake age exceeds KICK_AGE_FACTOR * probe_interval, one
#: packet to the peer's internal IP forces a kernel handshake attempt;
#: the NEXT tick judges the new latest-handshakes — an age still above the
#: threshold means the kick produced no completion and the probe counts
#: failed even below the rung's handshake_max_age. <=1 kick per peer per
#: probe tick, skipped on relay rungs, NEVER promotion evidence (AC4).
KICK_AGE_FACTOR = 2
#: Mobile idle profile (D3): ladder probes are wg-show reads (free), the
#: on-wire cost is kicks/spray — while a mobile-profile pair is settled
#: and idle, kicks back off by this factor (10 s -> 30 s) and spray never
#: fires. Constants ship now; the Android client itself is a later
#: milestone (decision row 13).
PATH_PROFILES = {
    "desktop": {"idle_probe_backoff": 1.0, "idle_spray": True},
    "mobile": {"idle_probe_backoff": 3.0, "idle_spray": False},
}
PATH_PROFILE_DEFAULT = "desktop"
#: D3 transition-refetch bounding (audit risk 2): forced refetches driven
#: by path transitions coalesce at the node — burst this many, then at
#: least this many seconds between them (token bucket). Later transitions
#: are served by the next natural peer tick.
REFETCH_BURST = 3
REFETCH_MIN_GAP = 15.0

#: Worst-case death-detection window at default (WAN/relay) thresholds:
#: handshake staleness dominates, then DEMOTE_AFTER probes confirm.
#: Published so the netns tests and ``diag`` quote the same numbers the
#: machine enforces. LAN_* death detection is the per-rung table below.
DEMOTE_WINDOW = HANDSHAKE_MAX_AGE + DEMOTE_AFTER * PROBE_INTERVAL

#: Machine-readable thresholds for report_path / diag / the NAT-04 row.
#: The FLAT keys are the pre-R10 contract (kept, WAN/relay class values);
#: the ``per_rung`` map publishes the R10 D3 table.
HYSTERESIS = {
    "probe_interval": PROBE_INTERVAL,
    "demote_after": DEMOTE_AFTER,
    "promote_hold": PROMOTE_HOLD,
    "cooldown": COOLDOWN,
    "cooldown_cap": COOLDOWN_CAP,
    "handshake_max_age": HANDSHAKE_MAX_AGE,
    "demote_window": DEMOTE_WINDOW,
    "lan_demote_after": LAN_DEMOTE_AFTER,
    "lan_handshake_max_age": LAN_HANDSHAKE_MAX_AGE,
    "lan_promote_hold": LAN_PROMOTE_HOLD,
    "lan_cooldown_floor": LAN_COOLDOWN_FLOOR,
    "kick_age_factor": KICK_AGE_FACTOR,
    "refetch_burst": REFETCH_BURST,
    "refetch_min_gap": REFETCH_MIN_GAP,
    "per_rung": {
        "LAN_DIRECT": {"probe_interval": PROBE_INTERVAL,
                       "demote_after": LAN_DEMOTE_AFTER,
                       "handshake_max_age": LAN_HANDSHAKE_MAX_AGE,
                       "promote_hold": LAN_PROMOTE_HOLD,
                       "cooldown": COOLDOWN, "cooldown_cap": COOLDOWN_CAP,
                       "cooldown_floor": LAN_COOLDOWN_FLOOR},
        "WAN": {"probe_interval": PROBE_INTERVAL,
                "demote_after": DEMOTE_AFTER,
                "handshake_max_age": HANDSHAKE_MAX_AGE,
                "promote_hold": PROMOTE_HOLD,
                "cooldown": COOLDOWN, "cooldown_cap": COOLDOWN_CAP},
        "RELAY": {"probe_interval": PROBE_INTERVAL,
                  "demote_after": DEMOTE_AFTER,
                  "handshake_max_age": HANDSHAKE_MAX_AGE,
                  "promote_hold": PROMOTE_HOLD,
                  "cooldown": COOLDOWN, "cooldown_cap": COOLDOWN_CAP},
    },
}

#: R10-DIAG: rung -> timing-class. ``HYSTERESIS["per_rung"]`` gains an
#: entry under every ladder rung name (besides the class keys the pre-R10
#: contract used), so status/metrics quote per-rung timings with the SAME
#: names the ladder prints.
RUNG_CLASSES = {LAN_DIRECT: "LAN_DIRECT", OBSERVED_DIRECT: "WAN",
                PUBLIC_DIRECT: "WAN", PEER_RELAY: "RELAY",
                RELAY_UDP: "RELAY", RELAY_TLS: "RELAY"}
_PER_RUNG = HYSTERESIS["per_rung"]
assert isinstance(_PER_RUNG, dict)   # typing alias (mypy) — same object
for _rung, _cls in RUNG_CLASSES.items():
    _PER_RUNG.setdefault(_rung, dict(_PER_RUNG[_cls]))
del _rung, _cls

#: Ladder-rank encoding for the ``shomescaled_peer_path_rung`` gauge:
#: higher = better path quality; 0 = BLOCKED. One numeric series per peer
#: avoids stale per-rung label series when a peer transitions.
RUNG_RANK = {LAN_DIRECT: 6, OBSERVED_DIRECT: 5, PUBLIC_DIRECT: 4,
             PEER_RELAY: 3, RELAY_UDP: 2, RELAY_TLS: 1, BLOCKED: 0}

#: Honest ladder footnotes (audit rule: never render a fake rung).
#: The v1.1.0 "no TLS relay tier" caveat retired when the TLS relay
#: shipped (t_78be214a, v1.1.x); what stays honest is that the rung only
#: exists where the directory actually advertises a TLS relay.
RUNG_NOTES = {RELAY_TLS: "TLS relay ships since v1.1.x: the rung exists "
                         "only when the directory advertises one "
                         "(server --relay-tls); PEER_RELAY is still a "
                         "reserved stub"}

#: Closed set of blocked_reason codes (docs + metrics label set).
BLOCKED_REASONS = ("no_path", "all_rungs_dead")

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
    if tier in (LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT):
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


def _rungs_above(ladder, state):
    """Better rungs of *this* ladder above ``state``, adjacent-first.

    R11: probing may SKIP a rung whose recent attempt failed (probe order
    is free); commits stay evidence-bound — a rung is only ever entered on
    its own attributed handshake, so a two-rung recovery commit carries
    full proof for the rung it names.
    """
    return sorted((s for s in ladder if _rank(s) < _rank(state)),
                  key=_rank, reverse=True)


# ---------------------------------------------------------------------------
# Per-peer machine
# ---------------------------------------------------------------------------

class _PeerTrack:
    def __init__(self, ctx, ladder, now, cooldown=COOLDOWN):
        self.ctx = ctx              # name, pubkey, endpoint per state
        self.ladder = ladder        # e.g. [OBSERVED_DIRECT, PUBLIC_DIRECT]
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
        # R10-DIAG: bounded ring of REAL rung changes (from != to) — the
        # LOCAL operator history ``shomescale status/diag`` renders. The
        # drained ``transitions`` list serves report_path; this ring
        # survives the drain, capped so a flapping peer cannot grow it.
        self.recent = []
        self.recent_cap = 8
        self.last_rx_growth = None   # wall clock of last observed rx rise
        self.evidence_wall = None    # wall clock of last evidence sample
        self.kick_last_reply = None  # reply outcome of the most recent kick
        # D8b spray state (pure bookkeeping; the sender lives in
        # client_punch). None | "due" | "running" | "done"; punch_endpoint
        # is the PONG-confirmed endpoint the DIRECT_WAN aim retargets to.
        # It is ONLY an aim — a handshake on it is still the sole promotion
        # evidence, so a spray can never fake a direct claim.
        self.spray_state = None
        self.punch_endpoint = None
        self.spray_packets = None
        # --- R10 multi-candidate LAN state (decision D1/D2) ---------------
        # LAN_DIRECT may carry an ORDERED candidate list (from the seam
        # client_candidates.peer_local_candidates, aim-guarded and ranked
        # same-prefix-first). A stale candidate costs its probe slot, not
        # the rung: on consecutive failures we rotate to the next
        # un-cooled candidate first and only then demote off LAN.
        lan = ctx.get(LAN_DIRECT)
        self.lan_eps = list(lan) if isinstance(lan, (list, tuple)) else []
        self.lan_idx = 0
        self.lan_cool = {}          # endpoint -> earliest next-use (clock)
        self.lan_demotes = []       # clock stamps of LAN-rung demotions
        # R10 active-kick bookkeeping: last_kick = clock of the last kick
        # (rate limit); kick_judge = this tick's tightened freshness bar
        # when the kick just fired (consumed once by _probe).
        self.last_kick = None       # clock of the last kick (idle backoff)
        self.kick_judge = None
        # Real-kernel WG completes a NEW handshake only at rekey (~120 s)
        # or session re-establishment — data packets/keepalives/pings do
        # NOT advance latest-handshakes (empirically verified in the netns
        # lab). So post-kick liveness is judged on THREE signals: fresh
        # handshake, rx_bytes growth (the kick's ping reply rides the leg),
        # or the kicker's own ping-reply bool. A rung that never carried
        # any traffic (carrying False) cannot distinguish a blackhole from
        # a mesh-silent peer, so the kick does not tighten its classic
        # max-age rule — the anti-flap guard for pure-WG endpoints.
        self.carrying = False       # this rung demonstrably delivered rx
        self.kick_responded = False  # kicker ping got a reply this tick
        # R10 fast-reaim bookkeeping for sync_aims() + diag sub-label.
        self._aim_sig = object()    # never equals a real signature
        # --- R11 upward-attribution bookkeeping ----------------------------
        # aim_epoch: wall instant the current upward aim started. Promotion
        # evidence is attributed only by a handshake strictly newer than it
        # observed ON the aimed endpoint (kernel stamps endpoint+handshake
        # from the same authenticated packet) — an endpoint that merely
        # equals the aim is our own sync_aims write echo and proves nothing.
        self.aim_epoch = None
        self.aim_unattr = 0         # R11: unattributed probes this window
        self.aim_direct_at = None   # wall of last on-aim-underlay handshake
        # Wall instant we last OBSERVED the endpoint on the relay shim.
        # Attribution additionally requires hs strictly newer than it: a
        # handshake stamped by a relay packet is a relay event even when
        # the sampled endpoint has since been re-written to the aim (our
        # own sync_aims re-assert). last_roam_wall closes that race.
        self.last_roam_wall = None
        # --- R11.1 DEFECT-EDGE-RX bookkeeping ------------------------------
        # True when the PREVIOUS sample observed this peer's kernel
        # endpoint on a relay underlay (loopback shim). The rx-growth
        # attribution branch assumes "relay bytes always roam first";
        # sync_aims' own re-assert can erase that roam stamp inside one
        # tick, so a relay packet landing in the sample->write window
        # fakes an on-aim rx signal. Suppress rx attribution after an
        # underlay observation.
        self.prev_sample_underlay = False
        # Live roamed DIRECT flow: last sample saw the endpoint on a
        # non-aim, non-shim, non-settled-leg tuple that DEMONSTRABLY just
        # delivered (rx growth within a session, or a completed
        # handshake). sync_aims must not overwrite that tuple with the
        # static aim (live-flow destruction, live lab: edge->pi blackhole);
        # protection STICKS while the kernel endpoint still rides the
        # armed tuple but LAPSES after handshake_max_age of silence — the
        # age at which the kernel itself calls a session dead — so a flow
        # that goes dark for good cannot pin the endpoint forever
        # (DEFECT-1 anti-pinning).
        self.live_roam_ep = None
        self.live_roam_at = None   # when the flow last PROVED itself
        # transfer ledger sampled on sync_aims' own cadence: catches
        # flows that roam in BETWEEN probe ticks (10 s probe vs 1 s
        # re-assert cadence).
        self.sync_rx_seen = None
        # Previous sample's latest-handshake value (handshake-movement
        # detection for the live-roam predicate above).
        self.last_hs_seen = None
        # Full-resolution wall of the last sync_aims write that OVERWROTE
        # an endpoint observation differing from the aim (a
        # wrote-over-roam erase). Attribution requires evidence strictly
        # newer than it: bytes/handshakes stamped before an erase carry
        # no information about the post-write leg.
        self.wrote_over_roam_at = None
        # Wall of the previous _probe sample (the rx-attribution interval
        # bound against wrote_over_roam_at).
        self.last_sample_wall = None
        # Honesty marker for a SETTLED direct rung whose sampled kernel
        # endpoint sits on the relay underlay (bytes demonstrably ride
        # the shim under a DIRECT label — DEFECT-EDGE-RX symptom 1).
        # Carried into last_evidence so diag/why never present the tier
        # as confirmed while the marker is up.
        self.roam_suspect = False
        # Wall of the first shim-only observation of the current
        # sustained streak (cleared by any attributed / non-underlay
        # observation). roam_demote requires the WHOLE demote window to
        # be shim-only with zero attributed samples.
        self.settled_shim_since = None
        # R11 v5: wall of the last observed rx growth (hold-streak cadence
        # guard: flat SAMPLES between keepalive answers must not reset the
        # window clock, but a truly frozen transfer must).
        self.last_rx_growth_wall = None
        # Wall of our own LAST endpoint re-assert to the kernel (sync_aims).
        # Attribution additionally requires the handshake stamp at or after
        # that second: with `wg`'s integer-second latest-handshakes the
        # direct response lands in the SAME second as the re-assert, and
        # every relayed packet that lands after a re-assert roams the
        # endpoint off the aim before the next sample (sample-then-write
        # loop order), so an endpoint==aim sample whose handshake is at or
        # after the last write second is a response ON the aimed leg
        # (response-on-challenged-path). last_roam_wall (strict) removes
        # the sub-second-before-write race.
        self.aim_write_wall = None
        # Endpoint observation unknown this window (old `wg` backends and
        # unit stubs print `none`): evidence-free, so the window falls
        # back to the classic rule (no attribution requirement, no
        # attribution timeout) — same contract as the R6.2c gate.
        self.aim_ep_unknown = False
        # R11: rung -> consecutive unattributed upward attempts. A rung
        # earns a skip after two; adjacent-first stays the default so the
        # ladder is climbed rung-by-rung with evidence, but a permanently
        # dead middle rung can no longer pin the climb beneath it (the
        # second RELAY_UDP pin). Cleared on any commit or full strike.
        self.skip_until = {}
        # Honest BLOCKED (D1): the terminal rung always carries a reason.
        self.blocked_reason = ("no_path" if not ladder else None)
        # Wall-clock entry into BLOCKED: recovery requires a handshake
        # completed AFTER this instant — the dead rung's own stale
        # latest-handshake (age still below max_age right after the
        # demote) must never resurrect it (R0 exactly-one-transition).
        self.blocked_since = None
        # A1: rung -> wall-clock instant a failed probe DEMOTED off it.
        # Re-promoting back ONTO a rung condemned this lifetime requires
        # a handshake completed AFTER that instant (mirror of
        # blocked_since). On a total partition the frozen
        # latest-handshake of the just-live session is NOT evidence the
        # dead rung recovered: LAN's 0 s promote hold and the D8b1
        # endpoint gate are both inert while zero packets flow anywhere
        # (no roaming moves the kernel endpoint off the manually-set
        # endpoint, and kick-condemn needs ``carrying``, which _emit
        # resets on every transition). A real recovery completes a NEW
        # handshake (rekey / session re-establishment), which passes this
        # gate — the live-leg case (R0) is unaffected.
        self.condemned_at = {}

    def _lan_ep(self):
        if not self.lan_eps:
            return None
        return self.lan_eps[min(self.lan_idx, len(self.lan_eps) - 1)]

    def sub_label(self, rung, endpoint):
        """Diag sub-label for a LAN endpoint (lan_same_subnet/lan_routed)."""
        if rung != LAN_DIRECT or not endpoint:
            return None
        return (self.ctx.get("lan_sub_labels") or {}).get(endpoint)

    def endpoint(self):
        if self.aim == DIRECT_WAN and self.punch_endpoint:
            return self.punch_endpoint
        if self.aim == LAN_DIRECT and self.lan_eps:
            return self._lan_ep()
        return self.ctx.get(self.aim) if self.aim in self.ladder else None


def _bringup(ladder):
    """Where a fresh peer starts (R10 D1: LOCAL-FIRST).

    With LAN candidates present, start there — the home case is the common
    case, and a dead LAN now costs one bounded ~20-40 s detour instead of
    the v1.0.0 permanent pin (and instead of the pre-R10 relay/public-start
    that cost >= 300 s PROMOTE_HOLD to climb back to LAN). Without LAN
    candidates, keep the historical rule on the peer's own ladder: the
    reserved RELAY_TLS slot when the peer has it (acceptance harnesses
    materialise it explicitly), else its worst rung. A peer with no
    endpoint at all is BLOCKED from birth — the only birth-BLOCK case, and
    never an intermediate stop for a pair that has a path.
    """
    if not ladder:
        return BLOCKED, BLOCKED
    if LAN_DIRECT in ladder:
        return LAN_DIRECT, LAN_DIRECT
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
                 upward_probe_hold=None, direct_evidence_hold=None,
                 kicker=None,
                 profile=PATH_PROFILE_DEFAULT):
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
        # R10 active handshake kick: fn(peer_name, internal_ip) sends ONE
        # packet toward the peer's mesh address (the daemon runs `ping
        # -c1`). Purely a forcing function for the kernel handshake — it
        # never contributes promotion evidence (AC4). None = kick off
        # (unit harnesses, relay-only deployments); detection then rides
        # the handshake_max_age backstop as before.
        self.kicker = kicker
        prof = PATH_PROFILES.get(str(profile or PATH_PROFILE_DEFAULT))
        if prof is None:
            logger.warning("unknown path_profile %r; using %s", profile,
                           PATH_PROFILE_DEFAULT)
            prof = PATH_PROFILES[PATH_PROFILE_DEFAULT]
        self.profile = (profile if str(profile) in PATH_PROFILES
                        else PATH_PROFILE_DEFAULT)
        self.idle_backoff = prof["idle_probe_backoff"]
        self.idle_spray = prof["idle_spray"]
        # D8b1: how long an upward aim may look healthy ONLY over another
        # endpoint before it collapses (see _probe's aim-evidence gate).
        self.upward_probe_hold = (upward_probe_hold if upward_probe_hold
                                  is not None else
                                  max(3.0 * probe_interval,
                                      2.0 * promote_hold))
        # R11: how long an upward aim may run WITHOUT any handshake
        # attributed to its own underlay before it collapses like a dead
        # probe, and how fresh that attribution must still be at commit.
        self.direct_evidence_hold = (
            direct_evidence_hold if direct_evidence_hold is not None
            else max(3.0 * probe_interval, DIRECT_EVIDENCE_HOLD))
        # R11.1 DEFECT-EDGE-RX 1: how long a SETTLED direct rung may keep
        # a shim-only endpoint streak (bytes observed on the relay
        # underlay, zero attributed samples) before the honesty rule
        # demotes it (kind=roam_demote). Mirrors the DEMOTE_WINDOW
        # formula (handshake backstop + demote cadence) so the rung is
        # never condemned faster than a genuinely dead leg would be
        # condemned by the classic fail path.
        self.roam_demote_window = (handshake_max_age
                                   + demote_after * probe_interval)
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
                      relay_b=None, relay_tls=None, gateway_ip=None):
        """Build per-peer contexts from a get_peers payload.

        LAN_DIRECT candidates (R10): the aim-guarded, ordered list from
        ``client_candidates.peer_local_candidates`` — the directory-
        advertised ``local_endpoints[]`` (same real prefix first, then
        routed-local private candidates; older single-``local_endpoint``
        peers degrade to exactly that one candidate). NO same-subnet gate
        anymore: same_subnet is a ranking hint, and the commit evidence is
        the completed WG handshake the machine observes (AC4). No
        candidates => no LAN rung (fail-closed).
        OBSERVED_DIRECT candidate: BOTH sides classified EIM and the control
        plane supplied a fresh ``observed_endpoint`` (observed / punched).
        PUBLIC_DIRECT candidate (R10): the directory ``endpoint`` — the
        peer's public address. It is a DIRECT rung; pre-R10 it was
        mislabeled RELAY_TLS.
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
        RELAY_TLS candidate (v1.1.x, t_78be214a): ``relay_tls`` — a mapping
        ``{pubkey: "host:port"}`` of peers this node can reach through the
        TLS relay (the daemon feeds it from
        ``client_relayc.RelayCService.ladder_endpoints()``; the mapped
        value is the peer's LOOPBACK INJECTION port, same R6.2c rule as
        RELAY_UDP — only the shim socket speaks the framed protocol).
        A pair the control plane de-provisioned (revoke, ACL change) or a
        dropped relay connection makes the entry vanish and the next
        ``sync`` demotes off the rung. Without a TLS-relay-enabled
        directory the map is empty and the honest bottom of the ladder
        stays RELAY_UDP-or-BLOCKED (honest by construction).
        """
        import client_candidates
        ctxs = []
        for p in peers:
            if exclude_name and p.get("name") == exclude_name:
                continue
            lan_eps, lan_labels = [], {}
            for c in client_candidates.peer_local_candidates(
                    p, local_ip=local_ip or "", local_subnet=local_subnet,
                    gateway_ip=gateway_ip, now=self.wall()):
                if c.endpoint in lan_eps:
                    continue
                lan_eps.append(c.endpoint)
                lan_labels[c.endpoint] = c.sub_label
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
            rel_c = None
            if relay_tls:
                rel_c = relay_tls.get(p.get("pubkey"))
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
                # mesh address for the active handshake kick (R10 D3)
                "internal_ip": p.get("internal_ip"),
                LAN_DIRECT: lan_eps or None,
                "lan_sub_labels": lan_labels,
                OBSERVED_DIRECT: wan,
                PUBLIC_DIRECT: p.get("endpoint"),
                PEER_RELAY: relay, RELAY_UDP: rel_b,
                RELAY_TLS: rel_c,       # TLS relay shim (t_78be214a)
                "observed_candidates": cands,
            }
            ctxs.append(ctx)
        return ctxs

    def sync(self, contexts):
        """Add/refresh peer contexts; drop peers that disappeared.

        Existing state survives churn (no reset); a NEW peer starts at
        LAN_DIRECT when it has candidates, else its lowest available rung
        (R10 D1 local-first). The ladder is recomputed when the candidate
        set changes shape: new candidates simply add rungs above the peer's
        current state (which the machine walks up on evidence), while the
        disappearance of the *aimed* or *state* rung forces a one-rung
        fallback so a peer can never aim at an endpoint that no longer
        exists.

        Thread note (R10 path thread): the daemon may call ``tick`` from a
        dedicated thread while this method runs on the main loop; iterate
        over copies so a concurrent add/del can never raise mid-loop.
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
                # Refresh LAN candidate bookkeeping from the fresh payload;
                # keep the rotation cursor in-bounds and preserve cooldowns
                # for endpoints that are still in the (possibly shrunk) list.
                lan = ctx.get(LAN_DIRECT)
                new_eps = list(lan) if isinstance(lan, (list, tuple)) else []
                if new_eps:
                    keep = set(new_eps)
                    tr.lan_cool = {k: v for k, v in tr.lan_cool.items()
                                   if k in keep}
                    cur = tr._lan_ep() if tr.lan_eps else None
                    tr.lan_eps = new_eps
                    tr.lan_idx = (new_eps.index(cur)
                                  if cur in new_eps else 0)
                else:
                    tr.lan_eps, tr.lan_idx, tr.lan_cool = [], 0, {}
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
            tr.blocked_reason = "no_path"
            if old_state != BLOCKED:
                out.append(self._emit(tr, old_state, BLOCKED, "exhausted",
                                      tr.last_evidence))
            return out
        if tr.state == BLOCKED:
            # the ladder grew again (peer came back to the netmap with an
            # endpoint): re-seat on the bring-up rung and re-derive
            # honestly from evidence. The move OUT of BLOCKED is a real
            # state change and must stay visible (report_path + refetch).
            new_state, new_aim = _bringup(ladder)
            tr.state, tr.aim = new_state, new_aim
            tr.was_upward = False
            tr.assumed = True
            tr.fails = 0
            tr.blocked_reason = None
            if old_state != new_state:
                out.append(self._emit(tr, old_state, new_state, "recover",
                                      tr.last_evidence))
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

        # R10 active handshake kick (D3, "kick THEN judge"): a settled
        # direct rung whose handshake aged past the kick threshold gets
        # ONE forcing packet, synchronously (the daemon's kicker is a
        # blocking ``ping -c1 -W1``), and the freshness judgement below
        # reads the POST-kick latest-handshakes. A live-but-idle session
        # completes the handshake within the kick and stays healthy on
        # THIS tick; a blackholed rung shows nothing and fails THIS tick.
        # That is what holds the R0 bound: >2x interval to arm the kick,
        # then LAN_DEMOTE_AFTER (2) same-or-next-tick fails — a mid-session
        # LAN death is decided within 3 probe ticks of the drop.
        kick_now = False
        for tr in list(self._tracks.values()):
            _hs = handshakes.get(tr.ctx.get("pubkey"))
            _age = None if _hs is None else self.wall() - _hs
            if self._kick_due(tr, now, _age):
                kick_now = True
        if kick_now:
            handshakes = parse_latest_handshakes(
                self._wg("latest-handshakes"))

        # Copy: the daemon's main loop may sync() concurrently (R10 path
        # thread), and dict mutation during iteration would raise.
        for _key, tr in list(self._tracks.items()):
            transitions.extend(self._probe(tr, handshakes, transfer,
                                           endpoints, now))
        return transitions

    # ------------------------------------------------------ per-rung timings
    def _th(self, rung):
        """(demote_after, handshake_max_age, promote_hold) for *rung*.

        LAN_* runs the fast D3 table (2 probes / 90 s age / 0 s hold); WAN
        and relay rungs keep the constructor-tuned values so acceptance
        benches (``_HARNESS``) stay deterministic. A tuned-down bench can
        only make LAN *more* aggressive (min), never more sluggish.
        """
        if rung == LAN_DIRECT:
            return (min(self.demote_after, LAN_DEMOTE_AFTER),
                    min(self.handshake_max_age, LAN_HANDSHAKE_MAX_AGE),
                    min(self.promote_hold, LAN_PROMOTE_HOLD))
        return (self.demote_after, self.handshake_max_age, self.promote_hold)

    def _next_upward(self, tr, now):
        """R11 upward aim: the nearest better rung that is NOT still
        condemned by a recent failed attempt.

        Adjacent-first keeps the classic one-rung-per-window climb, but a
        failed attempt no longer re-anchors the climb to that rung: with
        [LAN_DIRECT, PUBLIC_DIRECT, RELAY_UDP] and PUBLIC permanently dead
        (NAT<->NAT, exactly what live S2 measured), the next window skips
        the dead middle rung and LAN is finally attempted. Probe order is
        free; commits stay evidence-bound (the rung entered on LAN's own
        attributed handshake — never a free skip onto unproven ground).
        """
        for rung in _rungs_above(tr.ladder, tr.state):
            if tr.skip_until.get(rung, 0) < 2:
                return rung
        # Every higher rung carries two unattributed attempts: the strike
        # ledger resets so no rung can be pinned out forever (fair cycle),
        # and the climb restarts adjacent-first, rung by rung.
        tr.skip_until.clear()
        above = _rungs_above(tr.ladder, tr.state)
        return above[0] if above else None

    def _rotate_lan(self, tr, now):
        """Candidate-then-cooldown: move the LAN aim to the next candidate
        that is not per-candidate cooled. The failed candidate gets the
        base cooldown before it may be re-aimed again (a stale candidate
        costs its probe slot, not the rung, and never becomes a scan).
        Returns the new endpoint, or None when nothing may rotate to."""
        n = len(tr.lan_eps)
        if n < 2:
            return None
        failed = tr._lan_ep()
        if failed is not None:
            tr.lan_cool[failed] = now + self.cooldown0
        for _ in range(n):
            tr.lan_idx = (tr.lan_idx + 1) % n
            ep = tr.lan_eps[tr.lan_idx]
            if ep == failed:
                continue
            if tr.lan_cool.get(ep, 0.0) <= now:
                return ep
        return None

    def _lan_attempt_gap(self, tr, now):
        """Cooldown until LAN_DIRECT may be attempted again, applying the
        anti-flap floor (D3): once LAN_DEMOTES_FOR_FLOOR demotions off the
        LAN rung happen inside LAN_COOLDOWN_FLOOR_WINDOW, attempts cannot
        come back faster than LAN_COOLDOWN_FLOOR apart."""
        tr.lan_demotes = [t for t in tr.lan_demotes
                          if now - t <= LAN_COOLDOWN_FLOOR_WINDOW]
        gap = tr.cooldown
        if len(tr.lan_demotes) >= LAN_DEMOTES_FOR_FLOOR:
            gap = max(gap, LAN_COOLDOWN_FLOOR)
        return gap

    def _kick_due(self, tr, now, age):
        """Active-kick policy (R10 D3): settled direct rung, handshake
        older than KICK_AGE_FACTOR * probe_interval (or never completed),
        at most ONE kick per probe tick, backoff while a mobile-profile
        pair is idle. Returns True when the kick fired."""
        if not self.kicker or tr.state == BLOCKED:
            return False
        # R11: a pair SETTLED on a relay tier with an upward DIRECT aim in
        # flight is exactly where a forcing function is missing: without a
        # kick, an idle pair has no handshake pressure on the aimed leg and
        # the window runs to its attribution timeout on silence. The kick
        # stays liveness-only (AC4): it never promotes, and when the direct
        # leg is dead the fail lands in the was_upward collapse (retry +
        # per-rung skip), never a demotion off the healthy relay tier.
        upward_from_relay = (tr.aim != tr.state
                             and tr.state in RELAY_TIERS
                             and tr.aim not in RELAY_TIERS
                             and tr.aim != BLOCKED)
        if tr.aim != tr.state and not upward_from_relay:
            return False
        if tr.state in RELAY_TIERS and not upward_from_relay:
            return False
        ip = tr.ctx.get("internal_ip")
        if not ip:
            return False
        backoff = 1.0
        if self.idle_backoff > 1.0 and tr.established_since is not None \
                and tr.promote_clock is None:
            backoff = self.idle_backoff      # mobile: idle on-wire probes 30s
        # R0 timing note (this card, deliberate deviation inside D3's
        # envelope): the decision words the kick threshold generically as
        # age > 2x probe_interval, but with a 10 s probe tick the WORST
        # phase alignment then demotes a blackholed LAN at drop+50 s —
        # outside the same decision's row-R0 bound ("<== 40s, exactly one
        # transition", release-defining). Factor 2 stays for WAN/relay
        # (their ~30-50 s detection feeds the unchanged 3/270 s windows);
        # the LAN rung kicks once its handshake misses ONE probe tick,
        # putting worst-case LAN detection at drop+30 s (aligned+phase).
        factor = 1.0 if tr.state == LAN_DIRECT else KICK_AGE_FACTOR
        threshold = factor * self.probe_interval * backoff
        if age is not None and age <= threshold:
            return False
        if tr.last_kick is not None and \
                now - tr.last_kick < self.probe_interval * backoff:
            return False   # <=1 kick per probe tick (mobile: per 3 x tick)
        try:
            resp = self.kicker(tr.ctx.get("name"), ip)
        except Exception:
            return False                     # kick is best-effort, never fatal
        tr.last_kick = now
        tr.kick_responded = bool(resp)       # daemon kicker: ping reply bool
        tr.kick_last_reply = bool(resp)      # R10-DIAG: last kick outcome
        # A ping reply is end-to-end proof the mesh leg delivered traffic;
        # record it as carrying evidence so a later blackhole kick can
        # condemn the rung even if no probe tick observed rx growth yet.
        if tr.kick_responded:
            tr.carrying = True
        # This tick's freshness judgement tightens to the kick threshold:
        # we JUST tried to force a handshake, so a rung that is still not
        # freshly handshaked is DEAD for this probe — even if its age is
        # below the rung's (much longer) max-age backstop. A live session
        # shows age ~0 post-kick and passes; this is the rule that makes
        # the ~2-3 tick mid-session detection real, and a kick can still
        # never PROMOTE anything (AC4): it only ever denies health.
        tr.kick_judge = threshold
        return True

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
        tx = xfer[1] if xfer else None

        rx_grew = (rx is not None and tr.last_rx is not None
                   and rx > tr.last_rx)
        if rx_grew:
            tr.carrying = True      # this rung's leg demonstrably delivered
            tr.last_rx_growth = self.wall()   # R10-DIAG: transfer age
        demote_after, max_age, _state_hold = self._th(tr.state)
        _d2, _m2, aim_hold = self._th(tr.aim)   # promotion hold belongs to
                                                # the rung being committed
        healthy = (hs is not None and age is not None and age <= max_age)
        # Health ledger (demotion) vs commitment evidence (promotion) are
        # deliberately different predicates. latest-handshakes advances
        # only at rekeys (~120 s kernel WG; pings/data NEVER complete a
        # handshake — empirically verified in the netns lab), so an aged
        # handshake must not condemn a leg that is demonstrably alive:
        #   ALIVE = fresh handshake | (rx growth WITH a session) | ping
        # reply. rx bytes are authenticated data: growth proves the leg
        # only for a peer whose session exists (latest-handshakes set —
        # session creation IS a handshake); rx growth with NO handshake at
        # all is impossible kernel output and stays strictly judged.
        # A blackholed path answers none of the three, so every demotion
        # bound (R0) is unchanged. Promotion still requires the fresh
        # handshake (healthy): rx without a completed handshake has never
        # committed a rung (TestPromotionEvidenceInsufficient).
        alive = healthy or (rx_grew and hs is not None)
        # R10 kick judgement (synchronous, same tick): tick() kicked and
        # re-read latest-handshakes BEFORE this probe. Post-kick liveness =
        # fresh handshake OR rx growth OR kicker ping reply (real kernel WG
        # does not re-handshake on pings — verified empirically). A rung
        # that demonstrably carried traffic and now answers NONE of the
        # three is a failed probe even below the rung's long max-age
        # backstop; a never-carried rung stays on classic rules (a silent
        # mesh peer is indistinguishable from a blackhole there).
        if tr.kick_judge is not None:
            aged = age is None or age > tr.kick_judge
            if tr.kick_responded:
                alive = True      # the mesh answered THIS tick: reachable
            elif aged and tr.carrying and not rx_grew:
                alive = False
                healthy = False
            tr.kick_responded = False
            tr.kick_judge = None
        # R6.2c/R11: an upward probe is confirmed only by evidence that
        # ATTRIBUABLELY arrived on the aimed leg. The kernel stamps the
        # peer's endpoint AND latest-handshake from the same authenticated
        # packet, so attribution = a handshake strictly newer than the aim
        # start observed while the endpoint equals the aim. Endpoint
        # equality alone is our own sync_aims write echo (researchkat
        # R11-Fix A). A live lower relay leg keeps latest-handshakes fresh
        # and transfer climbing while a higher probe is in flight —
        # freshness/rx alone would false-confirm the rung over
        # relay-forwarded packets. An unknown observed endpoint is
        # evidence-free (old `wg` backends, unit-test stubs): classic rule.
        # R11.1: endpoint observation hoisted — the attribution gate,
        # the settled-rung honesty rule AND the live-roam exemption all
        # read the SAME sample.
        _obs = endpoints.get(pk)
        _obs_host = _obs.rsplit(":", 1)[0] if _obs else None
        _aim_ep = tr.endpoint()     # aim's endpoint (== settled rung's while settled)
        # endpoint of the SETTLED leg (where the live session rides
        # now): observations there are expected-roam, never
        # counter-evidence against an upward aim.
        _state_ep = tr.ctx.get(tr.state)
        if tr.aim != tr.state:
            if _obs is None or _aim_ep is None:
                tr.aim_ep_unknown = True   # evidence-free: classic rules
            elif _obs is not None and _aim_ep is not None:
                _aim_host = _aim_ep.rsplit(":", 1)[0]
                if _obs_host == _aim_host:
                    if _aim_host in _RELAY_UNDERLAY_HOSTS:
                        # The aim IS the relay shim: observation == aim
                        # means the packet arrived on the aimed underlay
                        # BY CONSTRUCTION (the shim is that underlay).
                        # The freshness watermarks protect DIRECT aims
                        # from relay-roaming evidence; applying them to
                        # a relay aim would veto legitimate TLS->B
                        # climbs whose session handshake predates the
                        # window (endpoint unchanged => kernel does NOT
                        # re-handshake).
                        if hs is not None:
                            # stamp the OBSERVATION, not the handshake
                            # event: the freshness window asks "did we
                            # attribute on-aim evidence recently?", and a
                            # live session that does not re-handshake
                            # must not starve it (R11 live-S2).
                            tr.aim_direct_at = self.wall()
                            tr.aim_unattr = -1
                    elif hs is not None and (
                            tr.aim_epoch is None or hs > tr.aim_epoch) and (
                            tr.last_roam_wall is None
                            or hs > tr.last_roam_wall) and (
                            tr.aim_write_wall is None
                            or hs > tr.aim_write_wall) and (
                            tr.wrote_over_roam_at is None
                            or hs > tr.wrote_over_roam_at):
                        # R11 LIVE-S2 fix: stamp the OBSERVATION time,
                        # not the handshake event. The kernel does not
                        # re-handshake a session whose endpoint is
                        # already right (rekey ~120 s), so an hs-valued
                        # stamp ages past direct_evidence_hold and
                        # starves every commit on a PUBLIC leg whose
                        # handshake completed early in the window. The
                        # attribution predicates above (hs strictly
                        # newer than epoch/roam/write, endpoint==aim)
                        # are the proof; the stamp marks when we saw it.
                        # R11.1 DEFECT-EDGE-RX 2: the write predicate is
                        # STRICT on the full-resolution wall. `wg`'s
                        # latest-handshakes is whole-second floored, so
                        # the old `hs >= int(aim_write_wall)` admitted
                        # any relayed packet that completed a handshake
                        # in the SAME second as a re-assert — exactly the
                        # re-aim erasure race (the write erased that
                        # packet's shim stamp, so endpoint==aim again).
                        # A direct response completing in the write's
                        # own second is rejected too; it costs at most
                        # one sample interval, after which the kernel has
                        # re-initiated past the write (handshake branch)
                        # or the clean-interval rx branch attributes.
                        # wrote_over_roam_at additionally condemns any
                        # handshake stamped before the LAST re-assert
                        # that overwrote a differing endpoint observation.
                        tr.aim_direct_at = self.wall()
                        tr.aim_unattr = -1
                    elif (hs is not None and rx is not None
                          and tr.last_rx is not None and rx > tr.last_rx
                          and not tr.prev_sample_underlay
                          and (tr.wrote_over_roam_at is None
                               or (tr.last_sample_wall is not None
                                   and tr.wrote_over_roam_at
                                   <= tr.last_sample_wall))):
                        # R11: rx-growth attribution. A LIVE session does
                        # not re-handshake when the path heals (kernel
                        # rekeys only ~120 s), so handshake freshness
                        # alone can never prove a recovered direct leg
                        # (netns L2 proved this: hs frozen, pings flowing).
                        # The kernel stamps the peer endpoint from EVERY
                        # authenticated packet's source, so observing
                        # endpoint == aim at sample time WHILE rx climbs
                        # means the newest packet rode the aimed
                        # underlay: a relayed packet would have
                        # re-stamped the shim (the roam branch) instead.
                        # This is the same kernel fact DEFECT-1
                        # weaponized, and it still refuses the
                        # review-#3 write echo: an echo alone has no rx
                        # growth (relay bytes always roam first).
                        # R11.1 DEFECT-EDGE-RX 2: "always roam first"
                        # holds against the KERNEL, not against our own
                        # sync_aims rewrite — a relay packet landing in
                        # the sample->write window roams the endpoint to
                        # the shim and the same tick's re-assert erases
                        # that stamp before the next sample. The two
                        # guards above restore the precondition: no
                        # underlay observation at the previous sample,
                        # and no wrote-over-roam erase inside this
                        # sample interval. A window-landing relay packet
                        # trips at least one of them; a clean direct
                        # interval trips neither.
                        tr.aim_direct_at = self.wall()
                        tr.aim_unattr = -1
                elif _obs_host in _RELAY_UNDERLAY_HOSTS or (
                        _state_ep is not None and _obs == _state_ep):
                    # R11 DEFECT-1: the option-B shim injects every relayed
                    # keepalive from 127.0.0.1:<port>, so while the binding
                    # is alive the kernel endpoint ROAMS back to the shim
                    # mid-window. That value is correct and deliberate
                    # (client_relayb) and expected here: it is NEUTRAL —
                    # neither attributed to the aim (that would be the
                    # D8b1 relay-as-direct false positive) nor
                    # counter-evidence against it (zeroing it is what
                    # pinned pairs on RELAY_UDP forever: the aimed direct
                    # leg could never hold while the shim kept re-stamping
                    # and the pair looked dead). It DOES water-mark the
                    # roam: any handshake not strictly newer than this
                    # observation is a relay event, never aim evidence.
                    tr.last_roam_wall = self.wall()
                elif alive:
                    alive = False
                    healthy = False
        if (tr.aim != tr.state and not tr.aim_ep_unknown):
            # R11: count EVERY window tick that earned no attribution
            # (write echo, shim roam, unknown-source silence...); a tick
            # that did attribute resets the ledger to zero. demote_after
            # consecutive unattributed ticks collapse the window on the
            # LEGACY fail cadence — while the relay's own freshness keeps
            # alive/healthy honest (a roam tick is NEUTRAL, never a miss,
            # so the settled relay tier can never demote under a probe).
            tr.aim_unattr = max(0, tr.aim_unattr + 1) if tr.aim_unattr >= 0 else 0
        # R11.1 DEFECT-EDGE-RX 1: honesty for SETTLED direct rungs. The
        # attribution machinery above only runs while aim != state, so a
        # settled DIRECT rung with a live relay leg used to sit on its
        # label forever: the shim keeps latest-handshake fresh and rx
        # climbing, the classic health verdict never fails, and diag
        # showed tier=LAN_DIRECT while the SAMPLED kernel endpoint was
        # 127.0.0.1:<shim> — bytes demonstrably riding the relay under a
        # DIRECT label (DEFECT-EDGE-RX symptom 1). Every settled-direct
        # tick now classifies its endpoint observation:
        #   * loopback (relay underlay)  -> shim-only sample, mark the
        #     rung assumed and sustain the streak;
        #   * any real underlay tuple    -> attributed, streak + marker
        #     die (a genuinely-carried direct rung keeps its MTU/tier —
        #     this rule NEVER fires on it);
        #   * unknown endpoint (old wg)  -> evidence-free, no judgement.
        # The demote itself (kind=roam_demote, below the promotion
        # section) requires the WHOLE roam_demote_window shim-only with
        # zero attributed samples and lands on the peer's best RUNG THE
        # EVIDENCE ACTUALLY PROVES: its own relay tier.
        if tr.aim == tr.state and tr.state in DIRECT_TIERS:
            if (_aim_ep is not None
                    and _aim_ep.rsplit(":", 1)[0]
                    in _RELAY_UNDERLAY_HOSTS):
                pass    # legitimately loopback-aimed rung (co-located
                        # LAN candidate): observation==own underlay is
                        # attributed BY CONSTRUCTION, same rule as an
                        # upward relay aim. Never honesty-demote it.
            elif _obs is None:
                pass    # evidence-free backend: keep the last verdict
            elif _obs_host in _RELAY_UNDERLAY_HOSTS:
                tr.roam_suspect = True
                if tr.settled_shim_since is None:
                    tr.settled_shim_since = self.wall()
            else:
                tr.roam_suspect = False
                tr.settled_shim_since = None
        else:
            tr.roam_suspect = False
            tr.settled_shim_since = None
        # R11.1 DEFECT-EDGE-RX 3: live-roamed-direct-flow bookkeeping
        # (every tick, window or not) for sync_aims' anti-erase guard.
        # An observation on a NON-own, NON-shim, NON-settled-leg tuple
        # that demonstrably delivered this very tick (rx growth within a
        # session, or a completed handshake movement) is a working
        # direct flow the kernel roamed to on its own (live lab: edge
        # correctly roamed pi01 onto the working NAT tuple
        # 71.163.206.121:27535, two-way traffic). The static aim write
        # destroys it (edge->pi 100% loss during upward windows and
        # across the promote transition); the flow is the proof of its
        # own liveness and the exemption expires with the observation.
        # Shim roams NEVER arm the exemption (DEFECT-1 anti-pinning).
        if (_obs is not None and _aim_ep is not None
                and _obs != _aim_ep
                and _obs_host not in _RELAY_UNDERLAY_HOSTS
                and not (_state_ep is not None and _obs == _state_ep)):
            _flow_fresh = ((rx_grew and hs is not None)
                           or (hs is not None
                               and tr.last_hs_seen is not None
                               and hs > tr.last_hs_seen))
            if _flow_fresh:
                tr.live_roam_ep = _obs
                tr.live_roam_at = self.wall()
            elif (_obs == tr.live_roam_ep
                  and tr.live_roam_at is not None
                  and self.wall() - tr.live_roam_at
                  < self.handshake_max_age):
                pass    # same tuple, recently proved: STICKY (sessions
                        # have silent intervals; a 25 s keepalive cadence
                        # must not open a write gap)
            else:
                tr.live_roam_ep = None
                tr.live_roam_at = None
        elif _obs is not None:
            # endpoint back on the aim, on the settled leg, or on the
            # relay underlay (relay demonstrably carries now): nothing
            # to protect, re-asserts proceed.
            tr.live_roam_ep = None
            tr.live_roam_at = None
        tr.last_hs_seen = hs
        # The rx-attribution guard feeds on THIS tick's observation for
        # the NEXT tick's judgement (see the rx branch in the gate).
        tr.prev_sample_underlay = (_obs_host is not None
                                   and _obs_host in _RELAY_UNDERLAY_HOSTS)
        tr.last_sample_wall = self.wall()
        evidence = {"tier": tr.state, "assumed": tr.assumed,
                    "last_handshake_age": None if age is None else round(age, 1),
                    "rx_bytes": rx, "tx_bytes": tx,
                    "endpoint": endpoints.get(pk),
                    "consecutive_failures": tr.fails}
        tr.evidence_wall = self.wall()       # R10-DIAG: sample freshness
        if tr.state == LAN_DIRECT or tr.aim == LAN_DIRECT:
            evidence["sub_label"] = tr.sub_label(
                tr.aim if tr.aim != tr.state else tr.state,
                tr.endpoint())

        if alive:
            tr.fails = 0
            tr.assumed = False     # evidence confirmed, not merely believed
            if tr.established_since is None:
                tr.established_since = now
        else:
            tr.established_since = None
            tr.fails += 1
        evidence["consecutive_failures"] = tr.fails
        if tr.roam_suspect:
            # R11.1: honesty marker. The alive verdict above was the
            # RELAY's freshness, not this rung's: while the sampled
            # endpoint sits on the relay underlay the DIRECT tier is
            # ASSUMED, never confirmed. diag/why render the marker so a
            # label can never be presented as trusted under a shim
            # observation, and roam_demote decides the rung's fate.
            evidence["roam_suspect"] = True
            evidence["assumed"] = True
            tr.assumed = True
        tr.last_evidence = evidence

        # rx streak bookkeeping (promotion evidence)
        # R11 v5: inside an upward window, a rx-FLAT tick must not break
        # the hold streak while rx has grown RECENTLY (<= 3 probe ticks).
        # Both legs answer on a ~25 s keepalive cadence while we probe
        # every 10 s: most ticks sample no new bytes, so a per-tick
        # increasing-rx streak could never complete 300 s and the PUBLIC
        # leg starved 29 min on the live lab (no collapse, healthy, aim
        # held — the hold clock just kept resetting). GROWTH must still
        # START the streak and keep re-appearing: a pair whose transfer
        # is truly frozen (health without transfer — keepalive handshakes
        # only) never promotes, the classic contract, because the hold
        # lapses after 3 probe intervals. Attribution (direct_fresh)
        # remains the proof the bytes rode the aimed underlay.
        _rx_grew = (rx is not None and tr.last_rx is not None
                    and rx > tr.last_rx)
        if _rx_grew:
            tr.last_rx_growth_wall = self.wall()
        if _rx_grew or (tr.aim != tr.state
                        and tr.last_rx_growth_wall is not None
                        and self.wall() - tr.last_rx_growth_wall
                        <= 3.0 * self.probe_interval):
            if tr.promote_clock is None:
                tr.promote_clock = now
        else:
            tr.promote_clock = None
        if rx is not None:
            tr.last_rx = rx

        if tr.state == BLOCKED:
            # terminal until the aimed (lowest) rung is healthy again; a
            # completed handshake is strong evidence, so recovery is
            # immediate (exit-BLOCKED hold 0 s, D3). Silence while
            # blocked: no rung<->blocked sawtooth. The handshake must be
            # NEWER than the BLOCKED entry: the dead rung's own stale
            # latest-handshake still reads "below max age" for a while
            # after the demote, and trusting it would resurrect the very
            # path we just condemned (R0's exactly-one-transition).
            if healthy and hs is not None and (
                    tr.blocked_since is None or hs > tr.blocked_since):
                frm = tr.state
                tr.state = tr.aim
                tr.blocked_reason = None
                tr.blocked_since = None
                out.append(self._emit(tr, frm, tr.state, "recover", evidence))
                logger.info("path %s: %s -> %s (recovered: %s)",
                            tr.ctx.get("name"), frm, tr.state, evidence)
            return out

        # demotion: DEMOTE_AFTER consecutive failed probes (2 on LAN_*).
        # An unconfirmed upward probe collapsing is NOT a state change:
        # collapse back onto the settled rung, emit evidence-only
        # ``retry_failed``, and double the cooldown — a forced path change
        # stays one transition.
        if tr.fails >= demote_after:
            tr.fails = 0
            tr.promote_clock = None    # hold re-accumulates on the new aim
            # R10 D1: a dead LAN CANDIDATE costs its probe slot, not the
            # rung. Rotate to the next uncooled candidate before demoting
            # off LAN (evidence-only event; the rung itself is unchanged).
            if tr.aim == LAN_DIRECT and LAN_DIRECT in tr.ladder:
                new_ep = self._rotate_lan(tr, now)
                if new_ep is not None:
                    tr.upward_since = None
                    # R11: rotation moves the aim endpoint — evidence
                    # attributed to the old candidate must not commit the
                    # new one.
                    tr.aim_direct_at = None
                    out.append(self._emit(tr, tr.state, tr.state,
                                          "lan_rotation", evidence))
                    logger.info("path %s: LAN candidate %s dead, rotating to "
                                "%s (same rung, no transition)",
                                tr.ctx.get("name"),
                                evidence.get("endpoint"), new_ep)
                    return out
            if tr.was_upward:
                tr.was_upward = False
                tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)
                # R11: the failure condemns the ATTEMPTED rung for an
                # EXTRA window beyond its own retry cooldown: the next
                # window must aim PAST a dead middle rung (LAN recovery
                # behind a dead PUBLIC), not re-anchor onto it.
                tr.skip_until[tr.aim] = tr.skip_until.get(tr.aim, 0) + 1  # R11
                tr.aim = tr.state
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                if tr.state == LAN_DIRECT:
                    tr.lan_demotes.append(now)
                    tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                else:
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
                tr.skip_until.clear()   # R11: new settled rung, new climb
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                if frm == LAN_DIRECT:
                    tr.lan_demotes.append(now)
                    tr.lan_idx = 0     # next LAN attempt re-walks best-first
                    tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                else:
                    tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._emit(tr, frm, worse, "demote", evidence))
                logger.info("path %s: %s -> %s (%s)",
                            tr.ctx.get("name"), frm, worse, evidence)
            else:
                # lowest rung dead: terminal BLOCKED, exactly once, with an
                # honest reason (R10 D1 — never a silent fake-relay stop).
                tr.aim = tr.ladder[-1] if tr.ladder else BLOCKED
                frm = tr.state
                tr.state = BLOCKED
                tr.skip_until.clear()   # R11: terminal reset of the climb map
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                tr.blocked_reason = "all_rungs_dead"
                if frm == LAN_DIRECT:
                    tr.lan_demotes.append(now)
                    tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                else:
                    tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._emit(tr, frm, BLOCKED, "exhausted", evidence))
                logger.info("path %s: %s -> BLOCKED (%s)",
                            tr.ctx.get("name"), frm, evidence)
            return out

        # an upward probe is in flight (aim is one rung above state): commit
        # with a confirmed handshake on the aimed endpoint; the transfer
        # hold applies per rung (LAN aims commit at hold 0 s = completed
        # handshake + 1 healthy probe; WAN/relay keep PROMOTE_HOLD).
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
            _seen_leg = tr.ctx.get(tr.state)
            # R11: any packet roams the kernel endpoint to its source, so
            # an observation on the RELAY SHIM or on the SETTLED leg's own
            # underlay tuple is the EXPECTED roam, not counter-evidence
            # against the upward aim. The settled-leg check is the FULL
            # host:port tuple: co-located deployments (directory + edge on
            # one public IP, live lab) otherwise classify a legitimate
            # :51820 observation as a relay-leg roam on :42042 and
            # starve every upward commit (R11 live demo 1).
            shim_roam = ((seen_host in _RELAY_UNDERLAY_HOSTS
                          or (_seen_leg is not None and seen == _seen_leg))
                         and aim_host is not None and aim_host != seen_host)
            if aim_host is not None and seen_host is not None \
                    and aim_host != seen_host and not shim_roam:
                tr.promote_clock = None
                if tr.upward_since is None:
                    tr.upward_since = now
                if now - tr.upward_since >= self.upward_probe_hold:
                    tr.was_upward = False
                    tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)
                    tr.skip_until[tr.aim] = tr.skip_until.get(tr.aim, 0) + 1  # R11
                    failed = tr.aim
                    tr.aim = tr.state
                    tr.aim_epoch = None
                    tr.aim_direct_at = None
                    tr.last_roam_wall = None
                    tr.aim_ep_unknown = False
                    tr.aim_write_wall = None
                    if tr.state == LAN_DIRECT:
                        tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                    else:
                        tr.next_attempt = now + tr.cooldown
                    tr.punch_endpoint = None
                    tr.spray_state = None
                    tr.upward_since = None
                    out.append(self._retry_failed(tr, evidence))
                    logger.info("path %s: aim %s never earned endpoint "
                                "evidence, collapsing to %s",
                                tr.ctx.get("name"), failed, tr.state)
                return out
            # R11 attribution timeout: an upward aim that has earned NO
            # on-underlay handshake yet (or whose attribution lapsed) may
            # not outlive the window. This is the DEAD-CANDIDATE bound:
            # it caps how long a blackholed direct leg can disturb egress
            # before the pair is back on the (untouched, still-carrying)
            # relay. The shim-roam ticks that produced the original DEFECT-1
            # pin land here once their aim has proven itself — a LIVE direct
            # leg re-proves itself every sync_aims re-assert instead.
            if (not tr.aim_ep_unknown
                    and tr.aim_unattr >= self.demote_after):
                tr.was_upward = False
                tr.cooldown = min(tr.cooldown * 2, self.cooldown_cap)
                tr.skip_until[tr.aim] = tr.skip_until.get(tr.aim, 0) + 1  # R11
                failed = tr.aim
                tr.aim = tr.state
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                if tr.state == LAN_DIRECT:
                    tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                else:
                    tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                tr.upward_since = None
                out.append(self._retry_failed(tr, evidence))
                logger.info("path %s: upward aim %s earned no on-underlay "
                            "handshake within %ds, collapsing to %s",
                            tr.ctx.get("name"), failed,
                            int(self.direct_evidence_hold), tr.state)
                return out
            if shim_roam:
                # Neutral tick: hold does not accumulate without attributed
                # evidence; the pair keeps carrying on the relay meanwhile.
                return out
            tr.upward_since = None
            hold_ok = (aim_hold <= 0.0
                       or (tr.promote_clock is not None
                           and now - tr.promote_clock >= aim_hold))
            # A1: a rung condemned earlier this lifetime (demote/exhausted)
            # may only be re-promoted onto with a handshake completed AFTER
            # the condemnation — mirror of the blocked_since guard in the
            # BLOCKED branch. While zero packets flow anywhere the frozen
            # latest-handshake of the just-live session otherwise re-qualifies
            # as "healthy" inside every rung's max-age window (LAN hold 0 +
            # endpoint gate inert: the kernel endpoint never roams off the
            # manually-set endpoint), so the descent saw-tooths back onto the
            # just-condemned rung. Silence here holds the aim instead: if the
            # peer rekeys (a NEW handshake) the promotion proceeds normally;
            # if the handshake ages out the classic fail/collapse path runs
            # unchanged.
            condemned = tr.condemned_at.get(tr.aim)
            # R11: commit additionally requires attribution — a handshake
            # observed ON the aimed underlay, strictly after the aim
            # started (aim_direct_at is written only by that rule in the
            # gate above), still fresh inside the window. Kills the
            # own-write-echo + stale-relay-handshake false promotion
            # (cold/newly advertised LAN candidate at LAN_PROMOTE_HOLD=0).
            direct_fresh = ((tr.aim_direct_at is not None
                             and self.wall() - tr.aim_direct_at
                             <= self.direct_evidence_hold)
                            or tr.aim_ep_unknown)
            if healthy and hold_ok and direct_fresh and (
                    condemned is None
                    or (hs is not None and hs > condemned)):
                frm = tr.state
                tr.state = tr.aim
                tr.was_upward = False
                tr.cooldown = self.cooldown0
                tr.skip_until.clear()   # R11: climbed; re-walk the ladder
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                out.append(self._emit(tr, frm, tr.state, "promote", evidence))
                logger.info("path %s: %s -> %s after %ds on-endpoint evidence (%s)",
                            tr.ctx.get("name"), frm, tr.state,
                            int(now - (tr.promote_clock or now)), evidence)
                tr.promote_clock = None
            return out

        # R11.1 DEFECT-EDGE-RX 1: honesty demote of a SETTLED direct rung
        # whose whole demote window was shim-only (endpoint observed on
        # the relay underlay, zero attributed samples). Positive proof
        # the bytes ride the relay -> land on the peer's best relay rung
        # (kind=roam_demote), never a silent one-rung guess. Only ever
        # reached while healthy (an unhealthy rung takes the classic
        # fail/demote path above); the demoted rung is condemned via
        # _emit, so re-climbing it needs a NEW attributed handshake —
        # no oscillation once attribution is honest.
        if (tr.roam_suspect and tr.aim == tr.state
                and tr.state in DIRECT_TIERS
                and tr.settled_shim_since is not None
                and self.wall() - tr.settled_shim_since
                >= self.roam_demote_window):
            worse = _best_relay_rung(tr.ladder)
            if worse and worse != tr.state:
                frm = tr.state
                tr.state = tr.aim = worse
                tr.skip_until.clear()
                tr.aim_epoch = None
                tr.aim_direct_at = None
                tr.last_roam_wall = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                tr.roam_suspect = False
                tr.settled_shim_since = None
                tr.wrote_over_roam_at = None
                if frm == LAN_DIRECT:
                    tr.lan_demotes.append(now)
                    tr.lan_idx = 0
                    tr.next_attempt = now + self._lan_attempt_gap(tr, now)
                else:
                    tr.next_attempt = now + tr.cooldown
                tr.punch_endpoint = None
                tr.spray_state = None
                out.append(self._emit(tr, frm, worse, "roam_demote",
                                      evidence))
                logger.info("path %s: %s -> %s (roam_demote: whole demote "
                            "window observed on relay underlay, %s)",
                            tr.ctx.get("name"), frm, worse, evidence)
                return out

        # settled and healthy: try the next rung up, at most one rung per
        # 3-probe window and never before the cooldown has elapsed
        if healthy:
            # R11.1: while a shim-observation streak is up (roam_suspect)
            # do NOT open an upward window: the window's sync_aims
            # re-assert would erase the very shim stamps the honesty
            # rule reads, and the demote decision is already armed.
            above = None if tr.roam_suspect else self._next_upward(tr, now)
            mobile_idle = (self.idle_backoff > 1.0
                           and tr.promote_clock is None
                           and tr.established_since is not None)
            if above and (tr.next_attempt is None or now >= tr.next_attempt):
                tr.aim = above
                tr.was_upward = True
                tr.promote_clock = None    # hold accumulates only on new aim
                tr.aim_epoch = self.wall()  # R11 attribution reference
                tr.aim_unattr = 0
                # R11: the endpoint-evidence clock belongs to the WINDOW.
                # Collapses that re-anchor onto the settled rung must not
                # leak upward_since into the next window — a stale stamp
                # made the very first mismatched tick collapse a fresh aim
                # (instant 1-tick death of every retry after a mismatch).
                tr.upward_since = None
                tr.aim_direct_at = None
                tr.aim_ep_unknown = False
                tr.aim_write_wall = None
                tr.wrote_over_roam_at = None
                # R11.1: fresh window, fresh write watermark — a roam
                # erase from a PREVIOUS window must not veto the new
                # one. live_roam_ep / prev_sample_underlay / last_hs_seen
                # are deliberately NOT cleared: they are re-derived from
                # THIS tick's sample every probe, and a live roamed flow
                # observed on the very tick the window opens is the
                # freshest possible anti-erase evidence (the live lab
                # showed the window-open write destroying exactly that).
                tr.next_attempt = now + 3 * self.probe_interval * (
                    self.idle_backoff if mobile_idle else 1.0)
                # D8b: the DIRECT_WAN attempt is exactly where a single
                # aimed hole-punch misses under a varying mapping — mark it
                # spray-due. The sender (client_punch.SprayRunner) claims
                # the request, bounds its own budget, and reports back
                # through punch_hit()/spray_finished(); the ladder only ever
                # promotes on WireGuard handshake evidence. R10: a mobile
                # profile never sprays while the pair is IDLE (battery) —
                # bring-up (not yet established) still sprays.
                if above == DIRECT_WAN and self.spray and \
                        tr.ctx.get("observed_candidates") and \
                        (self.idle_spray or not mobile_idle):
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
                "sub_label": tr.sub_label(tr.state, tr.endpoint())
                             if tr.state == tr.aim else
                             tr.sub_label(tr.aim, tr.endpoint()),
                "blocked_reason": tr.blocked_reason,
                "ladder": list(tr.ladder),
                "relayed": tr.state in RELAY_TIERS,
                "exit0": exit0_plan_for_tier(tr.state),
                "fails": tr.fails,
                "cooldown": tr.cooldown,
                "evidence": dict(tr.last_evidence),
                "last_transition": tr.last_transition,
                "transitions": list(tr.recent),
                "reason": _peer_why(tr),
                "handshake_age_s": tr.last_evidence.get(
                    "last_handshake_age"),
                "rx_bytes": tr.last_evidence.get("rx_bytes"),
                "tx_bytes": tr.last_evidence.get("tx_bytes"),
                "transfer_age_s": (
                    None if tr.last_rx_growth is None else
                    round(max(0.0, self.wall() - tr.last_rx_growth), 1)),
                "evidence_age_s": (
                    None if tr.evidence_wall is None else
                    round(max(0.0, self.wall() - tr.evidence_wall), 1)),
                "kick": (None if tr.last_kick is None else {
                    "last_kick_age_s": round(
                        max(0.0, self.clock() - tr.last_kick), 1),
                    "last_reply": tr.kick_last_reply}),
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
            elif tr.state in (LAN_DIRECT, OBSERVED_DIRECT, PUBLIC_DIRECT):
                ep = tr.endpoint() or ""
                host = ep.rsplit(":", 1)[0].strip("[]") if ep else ""
                if host.count(":") >= 2:
                    out[key] = "direct_ipv6"
                else:
                    out[key] = "direct_ipv4"
        return out

    # ------------------------------------------------------------ R10 hooks
    def sync_aims(self, apply_fn):
        """Push each peer's CURRENT aim straight to the interface (fast
        re-aim between netmap syncs — the transition must not wait for the
        next peer fetch to reach wg0).

        Calls ``apply_fn(pubkey, endpoint)`` only for peers whose
        (rung, endpoint) changed since the previous call. BLOCKED peers
        and endpoint-less aims are skipped (the kernel keeps the last
        endpoint; the next full conf sync is authoritative and will drop
        or re-aim the peer). Failures are the caller's problem — the
        daemon logs and carries on; the ladder never blocks on an apply.

        R11.1 DEFECT-EDGE-RX: while ANY upward window is open this does
        one extra ``wg show endpoints`` read per call to (a) watermark
        writes that erase a roam stamp (wrote-over-roam, feeding the
        attribution honesty predicates in _probe) and (b) skip writes
        that would destroy a live roamed direct flow. The read is
        evidence-free-tolerant: an unavailable endpoint listing simply
        disables the watermark, exactly like an old `wg` backend.
        """
        # R11.1: single endpoint + transfer snapshot for the whole call
        # (only when at least one window is open; the settled path is
        # untouched). The transfer ledger lets the anti-erase guard run
        # at the 1 s re-assert cadence instead of the 10 s probe cadence.
        observed = None
        transfer = None
        if any(tr.aim != tr.state for tr in self._tracks.values()):
            observed = parse_endpoints(self._wg("endpoints"))
            transfer = parse_transfer(self._wg("transfer"))
        for tr in list(self._tracks.values()):
            ep = tr.endpoint()
            sig = (tr.aim, ep)
            # R11: during an upward window re-assert EVERY call. The
            # kernel endpoint roams back to the relay shim whenever a
            # relayed keepalive lands; without a re-write the aimed direct
            # leg never sends again, no handshake completes on it, and the
            # pair pins on the relay (DEFECT-1). The re-write is also the
            # handshake forcing function: the kernel re-initiates when the
            # endpoint actually changed.
            if tr._aim_sig == sig and tr.aim == tr.state:
                continue
            cur = observed.get(tr.ctx["pubkey"]) \
                if observed is not None else None
            # R11.1: rx ledger on the re-assert cadence. A flow that
            # roams in BETWEEN probe ticks (10 s probe vs 1 s re-assert)
            # must still be protected before the very next write: rx
            # growth on the re-assert's own transfer read, with the
            # endpoint NOW sitting on a foreign real tuple, re-arms the
            # exemption. Shim tuples never arm it (DEFECT-1).
            if transfer is not None and cur is not None:
                rx = transfer.get(tr.ctx["pubkey"])
                if (rx is not None and tr.sync_rx_seen is not None
                        and rx > tr.sync_rx_seen and cur != ep
                        and cur.rsplit(":", 1)[0]
                        not in _RELAY_UNDERLAY_HOSTS
                        and cur != tr.ctx.get(tr.state)):
                    tr.live_roam_ep = cur
                    tr.live_roam_at = self.wall()
                tr.sync_rx_seen = rx
            elif transfer is None:
                # No window this call: drop the baseline. A growth
                # comparison ACROSS a window gap measures the gap, not
                # freshness — arming on it would be a false positive.
                tr.sync_rx_seen = None
            # R11.1 DEFECT-EDGE-RX 3: never overwrite a LIVE roamed direct
            # flow (edge lab: the re-assert replaced the correctly-roamed
            # NAT tuple 71.163.206.121:27535 — two-way traffic — with the
            # unreachable static aim :51820 and black-holed egress for
            # the whole window). Protected == target is a DIRECT-class
            # aim (a RELAY-class re-assert degrades gracefully to the
            # relay — never blackhole-class), THIS fresh pre-read still
            # sits on the armed tuple, AND that tuple proved itself
            # within handshake_max_age (the kernel's own session-death
            # age, so a flow that goes dark for good cannot pin the
            # endpoint). NOTE: _aim_sig is deliberately NOT updated on
            # this path, so the write resumes the moment protection
            # lapses or the endpoint leaves the tuple (shim roams are
            # never armed — re-asserts keep firing, DEFECT-1
            # anti-pinning). This also covers the promote transition:
            # the tick that commits a rung on host-level evidence for a
            # roamed tuple must not instantly overwrite the tuple that
            # evidence arrived on.
            if (ep and tr.state != BLOCKED and tr.aim in DIRECT_TIERS
                    and cur and cur != ep and cur == tr.live_roam_ep
                    and tr.live_roam_at is not None
                    and self.wall() - tr.live_roam_at
                    < self.handshake_max_age):
                continue
            tr._aim_sig = sig
            if ep and tr.state != BLOCKED and tr.ctx.get("pubkey"):
                if tr.aim != tr.state:
                    # R11.1 DEFECT-EDGE-RX 2: wrote-over-roam watermark,
                    # gated on writes that ACTUALLY CHANGE the kernel
                    # endpoint. A write that overwrites a differing
                    # tuple erases a roam stamp: whatever packet put it
                    # there could have ridden the relay, so every
                    # rx/handshake signal stamped before this instant is
                    # unattributable to the aimed leg — record the full-
                    # resolution instant; the attribution branches
                    # require evidence strictly newer than it. NO-OP
                    # re-asserts (kernel already on the aim) change
                    # nothing: they must NOT advance the watermarks, or
                    # the kernel's whole-second-floored latest-handshake
                    # of the re-initiation the re-assert provoked can
                    # never be strictly newer than a watermark that
                    # advances every second (starving the R11-v5
                    # cadence recovery this fix must preserve).
                    # Evidence-free listing (observed is None) leaves
                    # both watermarks alone — the window then runs the
                    # classic no-attribution rules anyway.
                    cur = observed.get(tr.ctx["pubkey"]) \
                        if observed is not None else None
                    if observed is not None and cur != ep:
                        tr.wrote_over_roam_at = self.wall()
                        tr.aim_write_wall = self.wall()
                apply_fn(tr.ctx["pubkey"], ep)

    def link_change(self):
        """Roaming / interface-change hook (R10 D3, audit M4).

        New network = new evidence: per-peer attempt cooldowns are
        exempted (next_attempt reset), the immediate re-probe is re-armed
        (the next ``tick`` is not held back by the interval gate), and the
        stale handshake age means the next tick also KICKS every settled
        direct rung. Honest by construction: this re-probes; it promotes
        nothing — a commit still requires a completed handshake.
        """
        now = self.clock()
        for tr in self._tracks.values():
            tr.next_attempt = now
            tr.last_kick = None
        self._last_tick = None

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
        if frm != to:
            # R10-DIAG: the local ring keeps compact entries only (no
            # evidence blob) and is capped per peer.
            tr.recent.append({"kind": kind, "from": frm, "to": to,
                              "ts": t["ts"]})
            del tr.recent[:-tr.recent_cap]
        # Any emitted transition re-proves the leg: the new aim/candidate
        # must grow rx on ITS OWN before the kick judgement tightens again.
        tr.carrying = False
        tr.kick_responded = False
        if to == BLOCKED:
            tr.blocked_since = t["ts"]
        elif frm == BLOCKED:
            tr.blocked_since = None
        # A1: the rung a failed probe just demoted OFF is condemned at
        # this instant; _probe's promotion gate only trusts a handshake
        # newer than the stamp (mirror of blocked_since above).
        # R11.1: roam_demote condemns too — a rung condemned by honest
        # shim observation may only be re-entered on a NEW attributed
        # handshake, else the frozen relay freshness would re-promote
        # the very label we just corrected (oscillation).
        if kind in ("demote", "exhausted", "roam_demote") and frm != to:
            tr.condemned_at[frm] = t["ts"]
        tr.last_transition = {"kind": kind, "from": frm, "to": to,
                              "ts": t["ts"]}
        return t


def _peer_why(tr):
    """One-line "why is this pair here" for the current rung (diag).

    Derived ONLY from ladder bookkeeping (transition ring, assumed flag,
    blocked_reason) — it never invents a cause the state machine did not
    record.
    """
    if tr.state == BLOCKED:
        return "blocked: %s" % (tr.blocked_reason or "no_path")
    # R11.1 DEFECT-EDGE-RX: while the sampled kernel endpoint sits on
    # the relay underlay, a DIRECT tier is NEVER presented as trusted —
    # the why line states the assumption and what arms next. This
    # outranks the transition ring on purpose: "RELAY_UDP->LAN_DIRECT
    # via promote" is exactly the sentence that lied in the live lab.
    _ev = tr.last_evidence or {}
    if _ev.get("roam_suspect"):
        return ("%s ASSUMED: sampled endpoint %s is on the relay "
                "underlay (bytes relay-carried; label unconfirmed; "
                "roam_demote armed)" % (tr.state, _ev.get("endpoint")))
    if tr.recent:
        lt = tr.recent[-1]
        return "%s->%s via %s" % (lt["from"], lt["to"], lt["kind"])
    if tr.assumed:
        return ("born on %s (assumed; awaiting first handshake evidence)"
                % tr.state)
    return "settled on %s (confirmed handshake)" % tr.state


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
        "connection ladder (tier per peer; bring-up is LOCAL-FIRST, R10):",
        "  thresholds (WAN/relay): probe=%.0fs demote_after=%d "
        "promote_hold=%.0fs cooldown=%.0fs cap=%.0fs handshake_max_age=%.0fs "
        "demote_window=%.0fs"
        % (th["probe_interval"], th["demote_after"], th["promote_hold"],
           th["cooldown"], th["cooldown_cap"], th["handshake_max_age"],
           th["demote_window"]),
        "  thresholds (LAN): demote_after=%d handshake_max_age=%.0fs "
        "promote_hold=%.0fs cooldown_floor=%.0fs kick_age=%dx probe"
        % (th.get("lan_demote_after", 2),
           th.get("lan_handshake_max_age", 90.0),
           th.get("lan_promote_hold", 0.0),
           th.get("lan_cooldown_floor", 120.0),
           th.get("kick_age_factor", 2)),
    ]
    if not snapshot:
        lines.append("  no peers (path engine off or no peers yet)")
        return "\n".join(lines)
    for name in sorted(snapshot):
        p = snapshot[name]
        ev = p.get("evidence") or {}
        lt = p.get("last_transition")
        tier = p.get("state")
        relayed = p.get("relayed", tier in RELAY_TIERS)
        sub = p.get("sub_label") or ev.get("sub_label")
        lines.append("  %s: tier=%s%s aim=%s@%s fails=%d cooldown=%.0fs%s"
                     % (name, tier,
                        ("/" + sub) if sub else "",
                        p.get("aim"),
                        p.get("aim_endpoint"), p.get("fails", 0),
                        float(p.get("cooldown", COOLDOWN)),
                        " [relayed]" if relayed else (
                            # R11.1 DEFECT-EDGE-RX: a DIRECT tier with the
                            # sampled endpoint on the relay underlay is
                            # never rendered bare.
                            " [label ASSUMED: sampled endpoint on relay "
                            "underlay]" if ev.get("roam_suspect")
                            else "")))
        if tier == BLOCKED and p.get("blocked_reason"):
            lines.append("    blocked_reason=%s" % p["blocked_reason"])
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
        why = p.get("reason")
        if why:
            lines.append("    why: %s" % why)
        for h in (p.get("transitions") or [])[-3:]:
            lines.append("    history: %s %s->%s @%s"
                         % (h.get("kind"), h.get("from"), h.get("to"),
                            h.get("ts")))
        kick = p.get("kick")
        if kick:
            lines.append("    kick: last=%.0fs ago reply=%s"
                         % (float(kick.get("last_kick_age_s") or 0.0),
                            kick.get("last_reply")))
    lines.append("  note: %s" % RUNG_NOTES[RELAY_TLS])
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


#: R10-AUDIT-CODE Q1/Q2 (t_0e29f46d): every lab subprocess probe is bounded.
#: The py-spy wedge was exactly this call blocked forever inside
#: `ip netns exec`, holding the pair thread so wait_state's own deadline
#: never got a poll back. Values are generous for healthy commands
#: (ping -W 1, arping, cat) and finite for broken ones.
_NS_RUN_TIMEOUT = 30.0
_QAH_LIST_TIMEOUT = 10.0


def _ns_run(ns, argv, timeout=_NS_RUN_TIMEOUT):
    """Bounded netns exec (R11-Q1 + R11-Q2). A wedged in-namespace command
    returns (124, msg) instead of holding the caller's thread forever — the
    exact wedge the R10 audit reproduced under py-spy (transport ping stuck
    in an unbounded ``subprocess.run``, wait_state never released). Routes
    through the shared tool facade so the R11-Q1 policy gate sees it."""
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
                            timeout=_QAH_LIST_TIMEOUT,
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
        proc = self.relay
        if proc is None:  # R11-Q5: total narrowing for the loop below
            raise RuntimeError("lab splice not started")
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("lab splice exited at startup (rc=%s)"
                                   % proc.returncode)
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
