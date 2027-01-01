"""R6.2a — ADR option B relay: clear-header UDP relay + loopback-only shim.

Implements the data plane chosen by ``docs/adr-relay-dataplane.md``
(Accepted 2026-12-21): option B — a 70-byte cleartext overlay header in
front of the untouched WireGuard datagram, plus a node-side shim that
speaks plain WG to the kernel over loopback UDP. Option C
(``shomescale_relay.py``, TLS framing) is *B over TLS* and owns the TCP
fallback tier; ladder wiring is R6.2b (t_6de6296b) and is NOT done here.

Wire formats
------------
Data frame (UDP, ``HEADER_LEN`` = 2 + 1 + 3 + 32 + 32 = 70 bytes, then the
opaque WG datagram — the relay never parses the payload)::

    magic(2)=0x5348 | ver(1) | vni(3) | src_pub(32) | dst_pub(32) | wg...

Control frames share the relay's UDP port but carry a DIFFERENT magic
(0x5343, "SC") so a spoofed data header can never be parsed as control and
vice versa. ``ver`` is 1 for both::

    magic(2)=0x5343 | ver(1) | type(1) | body...
    BIND     = vni(3) | my_pub(32) | peer_pub(32)
    CHALLENGE= vni(3) | my_pub(32) | challenge(16) | bind_lifetime(4)
    ANSWER   = vni(3) | my_pub(32) | challenge(16)
    ACK      = vni(3) | my_pub(32) | steady_lifetime(4)
    ERR      = vni(3) | my_pub(32) | code(1)

This mirrors the Tailscale ``BindUDPRelayEndpoint`` -> ``Challenge`` ->
``Answer`` allocation handshake with ``BindLifetime`` /
``SteadyStateLifetime`` (ADR §4).

Authority model (ADR §2.5, D11, gate G13)
-----------------------------------------
* **The control plane grants pair-bound allocations**; the relay never
  invents one. :meth:`RelayBServer.grant` is the control-plane sync hook
  (tests call it directly; production feeds it from the authenticated
  control channel). One vni binds exactly one peer pair.
* **Never forward ungranted (vni, src, dst)**: a data frame forwards only
  if its *ordered* tuple belongs to the allocation granted for that vni.
  The vni is the sealed allocation id — the only in-packet authority —
  so a forged header with a wrong vni or a wrong pair is counted as
  spoofed and dropped. WireGuard crypto remains the payload
  authentication (the relay is blind either way).
* The bind handshake proves the binder obtained its challenge through the
  (authenticated) control plane: the relay issues a server-chosen
  16-byte challenge; the shim echoes it back via its
  ``challenge_fetcher`` channel; without the answer no binding goes
  active. Revocation: :meth:`RelayBServer.ungrant` drops the allocation
  and its bindings instantly.
* **Roaming**: WG roams its source tuple, so every *valid* data frame
  refreshes the source side's binding tuple (ADR §2.3 fixes A's
  black-hole-on-roam defect). The allocation itself is untouched by a
  tuple change.
* **No amplification/reflection**: data frames never trigger a reply;
  control replies are same-size-class and only follow a BIND for a
  granted allocation, answered to the requesting socket.

Security posture (inherited from S5/T8, non-negotiable)
-------------------------------------------------------
* The relay and the shim **never hold key material**: this module imports
  no key store and no rotation code, handles only 32-byte *public* keys,
  and relays payloads byte-identical (asserted in tests).
* Per-source packet-rate limit, per-destination bounded queue with
  drop-oldest, and a spoofed-header/VNI counter family in
  :meth:`RelayBServer.stats`.
* The shim's injection sockets bind **127.0.0.1 only** (loopback-only
  shim, ADR §4); the underlay socket is the single network-facing socket.

Durability
----------
Granted allocations and learned bindings persist to a JSON state file
(atomic tmp+rename write, G7) and reload on restart, so a relay restart
does not revoke the control plane's grants; in-flight challenges do not
survive (a pending bind simply restarts).
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import select
import socket
import struct
import tempfile
import threading
import time
from typing import Callable, Deque, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------

#: Data-plane magic: "SH" (shomescale header). 0x5348 per the ADR.
DATA_MAGIC = 0x5348
#: Control-plane magic on the same UDP port: "SC". Distinct from
#: DATA_MAGIC so the two frame families can never be confused.
CTRL_MAGIC = 0x5343
#: Protocol version carried by both frame families.
B_VERSION = 1

#: 2(magic)+1(ver)+3(vni)+32(src)+32(dst) = 70 (ADR §4).
DATA_HDR = struct.Struct("!HB3s32s32s")
HEADER_LEN = DATA_HDR.size
assert HEADER_LEN == 70

#: Largest WG datagram we will carry inside the 70-byte header.
MAX_PAYLOAD = 64 * 1024
#: A UDP datagram shorter than this cannot hold a valid frame; drop early.
MIN_FRAME = HEADER_LEN

_CTRL_HDR = struct.Struct("!HB")           # magic, (ver folded into check), type
_B_BIND = struct.Struct("!3s32s32s")      # vni, my, peer
_B_CHALLENGE = struct.Struct("!3s32s16sI")  # vni, my, challenge, lifetime
_B_ANSWER = struct.Struct("!3s32s16s")    # vni, my, challenge
_B_ACK = struct.Struct("!3s32sI")         # vni, my, steady_lifetime
_B_ERR = struct.Struct("!3s32sB")         # vni, my, code

# Control frame types.
BIND, CHALLENGE, ANSWER, ACK, ERR = 1, 2, 3, 4, 5
# ERR codes.
ERR_NO_GRANT, ERR_BAD_ANSWER, ERR_REVOKED = 1, 2, 3

#: Handshake lifetimes (seconds) — the BindLifetime / SteadyStateLifetime
#: pair from the ADR. Defaults follow Tailscale's bindUDP constants
#: (30 s bind window, 3 min steady state refreshed by traffic).
BIND_LIFETIME = 30.0
STEADY_LIFETIME = 300.0

#: Client-side challenge re-arm budget (R6.2 residual, t_c93ed488). A lost
#: CHALLENGE/ACK datagram, or a server that expired/re-armed our challenge
#: (BIND is idempotent server-side: every re-BIND issues a FRESH challenge
#: and a re-posted CHALLENGE replaces the outstanding one), used to fail
#: the whole bind on one timeout and be retried only at the bridge's
#: refresh cadence. bind_peer now re-arms in-hand up to this many times
#: (re-BIND on a wait timeout; re-fetch + re-ANSWER on a server
#: re-post/rejected answer); the cap keeps a dead peer failing fast.
BIND_MAX_REARMS = 2

#: Total wall-clock budget for one bind_peer() call, as a multiple of the
#: per-phase ``timeout`` (fix t_c21d5611). With BIND_MAX_REARMS the
#: re-arm loop costs up to (1 + max_rearms) full per-phase waits: the
#: netns L2-B row-3 blackhole (no CHALLENGE can ever return) turned a
#: timeout=6.0 bind into 3 x 6 s = 18 s of blocking, past the harness's
#: 15 s report window — the shim's outcome JSON was never written.
#: The loop is now also bounded by an ABSOLUTE deadline: every wait is
#: capped to the time left, so a hopeless bind is cut off at
#: ``timeout * DEADLINE_FACTOR``. 2.0 x covers the motivating recovery
#: exactly (one lost datagram = two full waits; fetches are ms-scale
#: against these budgets), keeps the re-BIND ladder fully reachable when
#: phases complete early, and drops the dead-peer worst case from
#: 3 x timeout to 2 x timeout — the harness runner's timeout=6.0 bind
#: now reports at ~12 s, inside its 15 s window.
DEADLINE_FACTOR = 2.0

#: Server ERR codes a re-arm can plausibly fix: BAD_ANSWER means our
#: ANSWER echoed a challenge the server no longer holds (expired or
#: replaced) — fetching a fresh one is the recovery. NO_GRANT/REVOKED are
#: control-plane verdicts: retrying cannot help, fail immediately.
_ERR_RETRYABLE = frozenset({ERR_BAD_ANSWER})

#: Per-source packet-rate limit and burst (refuses UDP floods per source).
RATE_PPS = 1000.0
RATE_BURST = 200.0
#: Per-destination pending-packet queue bound; overflow drops OLDEST.
PEER_QUEUE_BOUND = 256
#: Bucket-table hygiene (F-1): per-source token buckets are evicted after
#: this idle TTL (swept on the hot path) and the table is hard-capped at
#: MAX_SOURCE_BUCKETS entries. A source beyond the cap is throttled on a
#: shared GLOBAL aggregate bucket instead of growing the table, so
#: spoofed/rotating sources cannot grow it without bound. Eviction applies
#: to ALL entries, including pre-grant ones created before parsing.
BUCKET_IDLE_TTL = 60.0
MAX_SOURCE_BUCKETS = 4096
#: Minimum seconds between idle-bucket sweeps.
BUCKET_SWEEP_INTERVAL = 1.0
#: Debounced-persistence tuning (t_cf2ad5a2). A mutation marks state dirty;
#: the saver thread sleeps SAVE_DEBOUNCE first so a 100Hz+ control-plane
#: churn coalesces into ~1 write per window, and its loop wakes at least
#: every SAVE_FLUSH_INTERVAL so dirty state is never older than that bound.
SAVE_DEBOUNCE = 0.010
SAVE_FLUSH_INTERVAL = 0.250

VNI_MAX = 0xFFFFFF


class HeaderError(ValueError):
    """Malformed / hostile overlay header (bad magic, ver, length, vni)."""


class GrantError(ValueError):
    """Control-plane grant rejected (bad key length, vni collision...)."""


# ---------------------------------------------------------------------------
# Frame codec (pure functions — unit-testable without sockets)
# ---------------------------------------------------------------------------

def _check_vni(vni: int) -> None:
    if not isinstance(vni, int) or isinstance(vni, bool):
        raise HeaderError("vni must be an int")
    if not 0 <= vni <= VNI_MAX:
        raise HeaderError("vni %r outside 24-bit range" % (vni,))


def _check_pub(name: str, key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise HeaderError("%s must be 32 raw bytes" % name)


def encode_data_frame(vni: int, src_pub: bytes, dst_pub: bytes,
                      payload: bytes) -> bytes:
    """70-byte option-B header + opaque WG datagram."""
    _check_vni(vni)
    _check_pub("src_pub", src_pub)
    _check_pub("dst_pub", dst_pub)
    if len(payload) > MAX_PAYLOAD:
        raise HeaderError("payload %d > MAX_PAYLOAD" % len(payload))
    return DATA_HDR.pack(DATA_MAGIC, B_VERSION, vni.to_bytes(3, "big"),
                         bytes(src_pub), bytes(dst_pub)) + bytes(payload)


def parse_data_frame(buf: bytes) -> Tuple[int, bytes, bytes, bytes]:
    """Return ``(vni, src_pub, dst_pub, payload)`` or raise HeaderError.

    Every rejection here counts as a SPOOFED/BAD header at the call site:
    magic, version, minimum length and payload cap are checked BEFORE any
    per-allocation state is touched.
    """
    if len(buf) < MIN_FRAME:
        raise HeaderError("frame shorter than %d-byte header" % HEADER_LEN)
    magic, ver, vni_b, src, dst = DATA_HDR.unpack_from(buf, 0)
    if magic != DATA_MAGIC:
        raise HeaderError("bad data magic 0x%04x" % magic)
    if ver != B_VERSION:
        raise HeaderError("unsupported version %d" % ver)
    payload = buf[HEADER_LEN:]
    if len(payload) == 0:
        raise HeaderError("empty WG payload")
    if len(payload) > MAX_PAYLOAD:
        raise HeaderError("payload over cap")
    return int.from_bytes(vni_b, "big"), src, dst, payload


def _pack_ctrl(ctype: int, body: bytes) -> bytes:
    # magic(2) | ver(1) | type(1) | body — ver sits before type on the wire.
    return struct.pack("!HB", CTRL_MAGIC, B_VERSION) + struct.pack("B",
                                                                   ctype) + body


def parse_control_frame(buf: bytes) -> Tuple[int, bytes]:
    """Return ``(type, body_bytes)`` for a control frame or raise HeaderError."""
    if len(buf) < 4:
        raise HeaderError("control frame too short")
    magic, ver = struct.unpack_from("!HB", buf, 0)
    if magic != CTRL_MAGIC:
        raise HeaderError("not a control frame (magic 0x%04x)" % magic)
    if ver != B_VERSION:
        raise HeaderError("unsupported control version %d" % ver)
    ctype = buf[3]
    if ctype not in (BIND, CHALLENGE, ANSWER, ACK, ERR):
        raise HeaderError("unknown control type %d" % ctype)
    return ctype, buf[4:]


# ---------------------------------------------------------------------------
# Token bucket (per-source rate limiter; same shape as S5a's)
# ---------------------------------------------------------------------------

class TokenBucket:
    __slots__ = ("capacity", "rate", "_tokens", "_last")

    def __init__(self, capacity: float, rate: float):
        self.capacity = float(capacity)
        self.rate = float(rate)
        self._tokens = float(capacity)
        self._last = time.monotonic()

    def allow(self, amount: float = 1.0) -> bool:
        now = time.monotonic()
        self._tokens = min(self.capacity,
                           self._tokens + (now - self._last) * self.rate)
        self._last = now
        if self._tokens >= amount:
            self._tokens -= amount
            return True
        return False

    @property
    def last_seen(self) -> float:
        """Monotonic timestamp of the last allow() (idle-TTL eviction)."""
        return self._last


# ---------------------------------------------------------------------------
# Server-side structures
# ---------------------------------------------------------------------------

class Allocation:
    """Pair-bound allocation granted by the control plane (D11).

    One vni == exactly one unordered key pair; forwarding authority is the
    ORDERED tuple check :meth:`covers` (G13).
    """

    __slots__ = ("vni", "a", "b", "generation", "granted_at")

    def __init__(self, vni: int, a: bytes, b: bytes, generation: int = 1):
        self.vni = vni
        self.a = a
        self.b = b
        self.generation = generation
        self.granted_at = time.time()

    def covers(self, src: bytes, dst: bytes) -> bool:
        """Ordered (src, dst) belongs to this pair (both directions)."""
        return ((src == self.a and dst == self.b)
                or (src == self.b and dst == self.a))

    def involves(self, pub: bytes) -> bool:
        return pub in (self.a, self.b)


class Binding:
    """One side of an allocation bound to a network tuple.

    ``state`` walks ``pending`` (BIND seen, challenge outstanding) ->
    ``active`` (ANSWER echoed). ``tuple`` is re-learned from every valid
    data frame, which is what makes WG roaming safe under option B.
    """

    __slots__ = ("vni", "pub", "peer", "tuple", "state", "challenge",
                 "expires")

    def __init__(self, vni: int, pub: bytes, peer: bytes):
        self.vni = vni
        self.pub = pub
        self.peer = peer
        self.tuple: Optional[Tuple] = None
        self.state = "pending"
        self.challenge: Optional[bytes] = None
        self.expires = 0.0

    @property
    def active(self) -> bool:
        return self.state == "active" and time.monotonic() < self.expires


class _DestQueue:
    """Bounded per-destination out-queue, drop-OLDEST on overflow.

    Owns its OWN wakeup condition: a producer notifying this queue must
    wake *this destination's* writer.  A shared Condition + notify() lets
    another destination's writer consume the wakeup and park the packet
    until the 0.5 s poll timeout (the ~1-in-600k tail in the s5b report).
    """

    def __init__(self, bound: int):
        self.bound = bound
        self.q: Deque[Tuple[Optional[Tuple], Optional[bytes]]] = \
            collections.deque()
        self.cv = threading.Condition()
        #: R8-P1D reclaim: set by ungrant / generation rotation. A closed
        #: queue is never served again — queued ciphertext of a revoked
        #: generation must not deliver, not even after a later re-grant.
        self.closed = False

    def push(self, dest_tuple: Tuple, frame: bytes) -> bool:
        dropped = False
        while len(self.q) >= self.bound:
            self.q.popleft()
            dropped = True
        self.q.append((dest_tuple, frame))
        return dropped


class _PeerState:
    """Shim-side per-peer bookkeeping (socket = identity of the peer)."""

    __slots__ = ("vni", "inject", "port", "state", "event", "challenge",
                 "err", "wait_phase", "repost", "quiesced")

    def __init__(self, vni: int, inject: socket.socket, port: int):
        self.vni = vni
        self.inject = inject
        self.port = port
        self.state = "added"
        self.event = threading.Event()
        self.challenge: Optional[bytes] = None
        self.err: Optional[int] = None
        # R11 DEFECT-1: while True, data frames from this peer are NOT
        # injected into WG. Injected packets are authenticated from the
        # shim's loopback source and ROAM the kernel peer endpoint onto
        # the shim port, which vetoes upward direct-probe evidence
        # (client_path.PathManager._reconcile_quiesce). Control frames
        # and bind refresh are unaffected, so the binding survives the
        # quiesce window.
        self.quiesced = False
        # Which wait of the handshake is live ("challenge" | "ack" | None):
        # lets _on_ctrl tell a re-posted CHALLENGE (server re-armed us)
        # apart from noise, and refresh() scope the retry to one phase.
        self.wait_phase: Optional[str] = None
        # Re-posted CHALLENGE seen while waiting for the ACK.
        self.repost = False

    def refresh(self) -> None:
        """Re-arm mid-handshake: clear the last phase's verdict (timeout
        or retryable ERR) and the re-post flag, WITHOUT touching
        wait_phase — used when the server re-posted our CHALLENGE while
        we were waiting for the ACK."""
        self.err = None
        self.repost = False
        self.event.clear()


# ---------------------------------------------------------------------------
# RelayBServer
# ---------------------------------------------------------------------------

class RelayBServer:
    """UDP relay forwarding ONLY control-plane-granted (vni, src, dst).

    Threading mirrors ``shomescale_relay.RelayServer``: one receive thread,
    one writer thread per active destination, all sockets non-blocking
    enough that no peer can wedge the loop.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0,
                 state_path: Optional[str] = None,
                 grant_lookup: Optional[Callable[[int, bytes, bytes],
                                                 bool]] = None,
                 bind_lifetime: float = BIND_LIFETIME,
                 steady_lifetime: float = STEADY_LIFETIME,
                 rate_pps: float = RATE_PPS,
                 rate_burst: float = RATE_BURST,
                 peer_queue_bound: int = PEER_QUEUE_BOUND,
                 max_source_buckets: int = MAX_SOURCE_BUCKETS,
                 bucket_idle_ttl: float = BUCKET_IDLE_TTL,
                 bucket_sweep_interval: float = BUCKET_SWEEP_INTERVAL,
                 global_rate_pps: Optional[float] = None,
                 global_burst: Optional[float] = None):
        self.host = host
        self.port = port
        self.state_path = state_path
        #: Optional live re-check against the control plane at bind time;
        #: return False to refuse (revocation between grant and bind).
        self.grant_lookup = grant_lookup
        self.bind_lifetime = bind_lifetime
        self.steady_lifetime = steady_lifetime
        self.rate_pps = rate_pps
        self.rate_burst = rate_burst
        self.peer_queue_bound = peer_queue_bound
        self.max_source_buckets = int(max_source_buckets)
        self.bucket_idle_ttl = float(bucket_idle_ttl)
        self.bucket_sweep_interval = float(bucket_sweep_interval)
        #: Aggregate limiter for sources WITHOUT their own bucket once the
        #: table is at capacity (F-1). Sized generously: it protects the
        #: table, while per-source buckets still throttle floods.
        self._global_bucket = TokenBucket(
            RATE_BURST * 16.0 if global_burst is None else float(global_burst),
            RATE_PPS * 16.0 if global_rate_pps is None
            else float(global_rate_pps))
        self._last_sweep = time.monotonic()

        # ---- Locking discipline (t_cf2ad5a2) --------------------------------
        # TWO locks, deliberately never held at the same time, so there is no
        # lock ORDER to get wrong and deadlock is structurally impossible:
        #
        #   _bucket_lock (Lock): guards ONLY the per-source token-bucket
        #     table (_buckets, _last_sweep) — the per-frame hot path in
        #     _source_allowed and the F-1 sweep. No I/O, no nesting.
        #
        #   _state_lock (RLock): guards the bind/persistence state
        #     (_allocations, _bindings, _queues, _dirty). Held by grant /
        #     ungrant, the bind/answer handlers and the data-path insert.
        #     NEVER held across file I/O: _save_state serializes the JSON
        #     snapshot under it, then does mkstemp+write+os.replace outside
        #     it (R6.2 defect: the old single RLock was held across
        #     mkstemp+json+rename, so a >100Hz grant/ungrant control-plane
        #     churn kept it ~100% duty and starved the recv thread until
        #     the kernel RX buffer overflowed and dropped BINDs).
        #
        # Persistence writes themselves run on the debounced saver thread;
        # hot paths only _mark_dirty() under _state_lock (dict bookkeeping,
        # microseconds).
        self._bucket_lock = threading.Lock()
        self._allocations: Dict[int, Allocation] = {}
        self._bindings: Dict[Tuple[int, bytes], Binding] = {}
        self._buckets: Dict[str, TokenBucket] = {}
        self._queues: Dict[Tuple[int, bytes], _DestQueue] = {}
        #: R8-P1D reclaim: writer threads indexed by queue key so ungrant /
        #: generation rotation can retire (join) them, not just orphan them.
        self._writers: Dict[Tuple[int, bytes], threading.Thread] = {}
        self._state_lock = threading.RLock()

        # Debounced persistence: dirty flag under _state_lock + wakeup Event
        # for the saver thread (Event is never held as a lock).
        self.save_debounce = float(SAVE_DEBOUNCE)
        self.save_flush_interval = float(SAVE_FLUSH_INTERVAL)
        self._dirty = False
        #: Mutation counter for _allocations/_bindings (under _state_lock).
        #: _save_state snapshots seq-before/seq-after: invariant while the
        #: snapshot holds the lock; if the F-3 sync is ever removed the
        #: check fires and the save is counted in save_errors.
        self._state_seq = 0
        #: Single-writer guard around the file I/O in _save_state. Held ONLY
        #: by the saver thread (and the shutdown flush after it joined);
        #: recv/control paths never acquire it. See _save_state.
        self._save_io = threading.Lock()
        self._saver_wakeup = threading.Event()
        self._saver_running = False
        self._saver_thread: Optional[threading.Thread] = None

        self._counters: collections.Counter[str] = collections.Counter()
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._recv_thread: Optional[threading.Thread] = None
        self._stopping = False

        if state_path:
            self._load_state()

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.2)
        self._sock = sock
        self.host, self.port = sock.getsockname()
        self._running = True
        self._recv_thread = threading.Thread(target=self._recv_loop,
                                             name="relayb-recv", daemon=True)
        self._recv_thread.start()
        if self.state_path and self._saver_thread is None:
            self._saver_running = True
            self._saver_thread = threading.Thread(target=self._saver_loop,
                                                  name="relayb-saver",
                                                  daemon=True)
            self._saver_thread.start()

    def stop(self) -> None:
        self._running = False
        self._stopping = True
        self._saver_running = False
        self._saver_wakeup.set()  # wake the saver so it observes the stop
        if self._saver_thread is not None:
            self._saver_thread.join(timeout=2.0)
            self._saver_thread = None
        with self._state_lock:
            retired = self._retire_all_locked()
        # Discard queued frames (they die with the process) and join every
        # writer so no thread outlives stop() (R8-P1D).
        for _dq, th in retired:
            if th is not None:
                th.join(timeout=2.0)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._recv_thread is not None:
            self._recv_thread.join(timeout=2.0)
            self._recv_thread = None
        self._sock = None
        if self.state_path:
            # F-3 + t_cf2ad5a2: synchronous final flush on clean exit so no
            # acknowledged state stays only in the debounce window. Runs
            # after the recv thread joined: no concurrent bind mutations.
            self._save_state(wait=True)

    # -- queue/writer reclaim (R8-P1D) -----------------------------------------

    def _retire_vni_locked(self, vni: int):
        """Callers hold _state_lock. Remove + close every out-queue of
        ``vni`` and take its writer threads: revoked ciphertext must never
        survive ungrant or a generation rotation. Returns
        ``[(dq, thread), ...]`` to join OUTSIDE the lock."""
        retired = []
        for key in [k for k in self._queues if k[0] == vni]:
            dq = self._queues.pop(key)
            th = self._writers.pop(key, None)
            dq.closed = True
            dq.q.clear()
            with dq.cv:
                dq.cv.notify_all()
            retired.append((dq, th))
        return retired

    @staticmethod
    def _join_retired(retired) -> None:
        """Join retired writers OUTSIDE _state_lock: writers hold only their
        own cv + a socket sendto, so a join waits at most one in-flight
        send — never a control-plane deadlock."""
        me = threading.current_thread()
        for _dq, th in retired:
            if th is not None and th is not me:
                th.join(timeout=2.0)

    def _retire_all_locked(self):
        """stop() path: retire every queue. Same contract as
        _retire_vni_locked (caller holds _state_lock)."""
        retired = []
        for key in list(self._queues):
            dq = self._queues.pop(key)
            th = self._writers.pop(key, None)
            dq.closed = True
            dq.q.clear()
            with dq.cv:
                dq.cv.notify_all()
            retired.append((dq, th))
        return retired

    # -- control-plane surface ----------------------------------------------

    def grant(self, vni: int, a: bytes, b: bytes,
              generation: int = 1) -> Allocation:
        """Record a pair-bound allocation from the control plane."""
        _check_vni(vni)
        _check_pub("a", a)
        _check_pub("b", b)
        if a == b:
            raise GrantError("cannot allocate a node to itself")
        retired = []
        with self._state_lock:
            old = self._allocations.get(vni)
            if old is not None and (old.a, old.b) != (a, b):
                raise GrantError(
                    "vni %d already bound to a different pair" % vni)
            alloc = Allocation(vni, bytes(a), bytes(b), generation)
            self._allocations[vni] = alloc
            self._state_seq += 1
            if old is not None and old.generation != generation:
                # generation rotation invalidates old bindings AND the old
                # generation's queued ciphertext/writer (R8-P1D)
                for key in [k for k in self._bindings if k[0] == vni]:
                    del self._bindings[key]
                retired = self._retire_vni_locked(vni)
            self._mark_dirty()
        self._join_retired(retired)
        return alloc

    def ungrant(self, vni: int) -> bool:
        """Revoke an allocation instantly (control-plane revocation path).
        R8-P1D: revocation also removes the vni's out-queues and retires
        its writer threads — queued ciphertext must not sit in memory to be
        delivered after a later re-grant."""
        retired = []
        with self._state_lock:
            existed = self._allocations.pop(vni, None) is not None
            keys = [k for k in self._bindings if k[0] == vni]
            for key in keys:
                del self._bindings[key]
            retired = self._retire_vni_locked(vni)
            if existed or keys or retired:
                self._state_seq += 1
            self._mark_dirty()
        self._join_retired(retired)
        return existed

    def allocation(self, vni: int) -> Optional[Allocation]:
        return self._allocations.get(vni)

    def challenge_for(self, vni: int, pub: bytes) -> Optional[bytes]:
        """Control-plane fetch channel for the outstanding bind challenge.

        Production: the node retrieves its challenge over its AUTHENTICATED
        control connection — echoing it back is the "possession" proof that
        the binder is the granted node. Tests read it from the same server.
        """
        b = self._bindings.get((vni, bytes(pub)))
        return b.challenge if b else None

    def binding_view(self, vni: int,
                     pub: bytes) -> Optional[Dict[str, object]]:
        b = self._bindings.get((vni, bytes(pub)))
        if b is None:
            return None
        return {"state": b.state, "tuple": b.tuple,
                "peer": b.peer.hex(), "active": b.active}

    def stats(self) -> Dict[str, int]:
        out = dict(self._counters)
        out["allocations"] = len(self._allocations)
        out["bindings"] = sum(1 for b in self._bindings.values() if b.active)
        # R8-P1D reclaim observability: live out-queues / writer threads.
        out["queues"] = len(self._queues)
        out["writers"] = len(self._writers)
        out["source_buckets"] = len(self._buckets)
        return out

    # -- receive loop ---------------------------------------------------------

    def _recv_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while self._running:
            try:
                buf, addr = sock.recvfrom(HEADER_LEN + MAX_PAYLOAD)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._dispatch(buf, addr)
            except Exception:  # never let one datagram wedge the loop
                self._counters["recv_errors"] += 1

    def _dispatch(self, buf: bytes, addr: Tuple) -> None:
        if len(buf) >= 2 and int.from_bytes(buf[:2], "big") == CTRL_MAGIC:
            self._on_control(buf, addr)
            return
        self._on_data(buf, addr)

    def _source_allowed(self, addr: Tuple) -> bool:
        ip = addr[0]
        now = time.monotonic()
        with self._bucket_lock:  # bucket table ONLY; never nests _state_lock
            if now - self._last_sweep >= self.bucket_sweep_interval:
                self._evict_idle_buckets(now)
            bucket = self._buckets.get(ip)
            if bucket is None:
                if len(self._buckets) >= self.max_source_buckets:
                    # F-1: table full — throttle the newcomer on the global
                    # aggregate instead of creating a new dict entry.
                    self._counters["bucket_global"] += 1
                    return self._global_bucket.allow()
                bucket = self._buckets[ip] = TokenBucket(self.rate_burst,
                                                         self.rate_pps)
        return bucket.allow()

    def _evict_idle_buckets(self, now: float) -> None:
        """Drop per-source buckets idle longer than the TTL (F-1).

        Runs on the hot path under the lock, at most once per sweep
        interval. ALL entries are eligible — including the pre-grant ones
        the control path creates before parsing — so the table is bounded
        memory by construction (idle TTL + hard cap + global fallback).
        """
        self._last_sweep = now
        ttl = self.bucket_idle_ttl
        stale = [ip for ip, b in self._buckets.items() if now - b.last_seen > ttl]
        for ip in stale:
            del self._buckets[ip]
        if stale:
            self._counters["bucket_evictions"] += len(stale)

    # -- control path -----------------------------------------------------------

    def _on_control(self, buf: bytes, addr: Tuple) -> None:
        if not self._source_allowed(addr):
            self._counters["rate_limited"] += 1
            return
        try:
            ctype, body = parse_control_frame(buf)
        except HeaderError:
            self._counters["bad_control"] += 1
            return
        if ctype == BIND:
            self._on_bind(body, addr)
        elif ctype == ANSWER:
            self._on_answer(body, addr)
        else:
            # CHALLENGE/ACK/ERR are server->client frames; ignore echoes.
            self._counters["control_ignored"] += 1

    def _send_ctrl(self, ctype: int, body: bytes, addr: Tuple) -> None:
        sock = self._sock
        if sock is not None:
            try:
                sock.sendto(_pack_ctrl(ctype, body), addr)
            except OSError:
                pass

    def _err(self, vni_b: bytes, my: bytes, code: int, addr: Tuple,
             name: str) -> None:
        self._counters[name] += 1
        self._send_ctrl(ERR, _B_ERR.pack(vni_b, my, code), addr)

    def _on_bind(self, body: bytes, addr: Tuple) -> None:
        try:
            vni_b, my, peer = _B_BIND.unpack(body)
        except struct.error:
            self._counters["bad_control"] += 1
            return
        vni = int.from_bytes(vni_b, "big")
        alloc = self._allocations.get(vni)
        if alloc is None or not alloc.involves(my) or not alloc.involves(peer) \
                or my == peer:
            self._err(vni_b, my, ERR_NO_GRANT, addr, "bind_no_grant")
            return
        if self.grant_lookup is not None \
                and not self.grant_lookup(vni, my, peer):
            self._err(vni_b, my, ERR_REVOKED, addr, "bind_revoked")
            return
        with self._state_lock:  # F-3: insert/mutate under the saver's lock
            binding = self._bindings.get((vni, my))
            if binding is None or binding.peer != peer:
                binding = self._bindings[(vni, my)] = Binding(vni, my, peer)
            # A re-BIND on an ACTIVE binding (roam/refresh) must not cut the
            # data path mid-session: keep serving, hand out a fresh
            # challenge, and let the ANSWER refresh the steady lifetime.
            binding.challenge = os.urandom(16)
            if not binding.active:
                binding.state = "pending"
                binding.expires = time.monotonic() + self.bind_lifetime
            self._counters["binds"] += 1
            payload = _B_CHALLENGE.pack(vni_b, my, binding.challenge,
                                        int(self.bind_lifetime))
        self._send_ctrl(CHALLENGE, payload, addr)

    def _on_answer(self, body: bytes, addr: Tuple) -> None:
        try:
            vni_b, my, chal = _B_ANSWER.unpack(body)
        except struct.error:
            self._counters["bad_control"] += 1
            return
        vni = int.from_bytes(vni_b, "big")
        # F-3: grant/ungrant mutate _allocations/_bindings under the state
        # lock from control-plane threads, and the saver snapshot iterates
        # them under the same lock — unlocked iteration could die mid-sweep
        # (RuntimeError) and lose the ACK right after -> bind retry storm.
        # t_cf2ad5a2: persist is only a dirty-mark here; the file write runs
        # on the debounced saver thread, off this hot path. No reply is sent
        # under the lock (no network I/O while holding it).
        with self._state_lock:
            binding = self._bindings.get((vni, my))
            alloc = self._allocations.get(vni)
            reply = None
            if alloc is None:
                self._counters["answer_no_grant"] += 1
                reply = (ERR, _B_ERR.pack(vni_b, my, ERR_REVOKED))
            elif (binding is None or binding.challenge is None
                    or not _const_eq(binding.challenge, chal)):
                self._counters["bind_bad_answer"] += 1
                reply = (ERR, _B_ERR.pack(vni_b, my, ERR_BAD_ANSWER))
            else:
                binding.state = "active"
                binding.tuple = addr
                binding.expires = time.monotonic() + self.steady_lifetime
                binding.challenge = None
                self._counters["binds_active"] += 1
                self._state_seq += 1
                self._mark_dirty()
        if reply is not None:
            self._send_ctrl(reply[0], reply[1], addr)
            return
        self._send_ctrl(ACK,
                        _B_ACK.pack(vni_b, my, int(self.steady_lifetime)),
                        addr)

    # -- data path -----------------------------------------------------------

    def _on_data(self, buf: bytes, addr: Tuple) -> None:
        self._counters["rx_data"] += 1
        try:
            vni, src, dst, _payload = parse_data_frame(buf)
        except HeaderError:
            # bad magic/version/length: a spoofed or malformed header.
            self._counters["spoofed_header"] += 1
            return
        alloc = self._allocations.get(vni)
        if alloc is None:
            # Header shape is valid but nobody granted this vni: a
            # spoofed/unknown allocation id.
            self._counters["spoofed_vni"] += 1
            return
        if not alloc.covers(src, dst):
            # vni is real but this (src, dst) is not the granted pair —
            # an attacker trying to *make the relay* forward. G13.
            self._counters["ungranted_tuple"] += 1
            return
        if not self._source_allowed(addr):
            self._counters["rate_limited"] += 1
            return
        now = time.monotonic()
        with self._state_lock:
            # Roaming: a valid frame re-learns its source tuple (ADR: this
            # is exactly what option A could not do).
            srcb = self._bindings.get((vni, src))
            if srcb is None:
                srcb = self._bindings[(vni, src)] = Binding(vni, src, dst)
                srcb.state = "active"
                self._state_seq += 1
            if srcb.active:
                srcb.tuple = addr
                srcb.expires = now + self.steady_lifetime
            dstb = self._bindings.get((vni, dst))
            if dstb is None or not dstb.active or dstb.tuple is None:
                # The pair IS granted, but this destination has never
                # bound at this generation: nothing to forward toward.
                self._counters["unknown_dest"] += 1
                return
            dest_tuple = dstb.tuple
            dstb.expires = now + self.steady_lifetime
            key = (vni, dst)
            dq = self._queues.get(key)
            if dq is None:
                dq = self._queues[key] = _DestQueue(self.peer_queue_bound)
                th = threading.Thread(target=self._writer, args=(key, dq),
                                      name="relayb-writer-%x" % (vni,),
                                      daemon=True)
                self._writers[key] = th
                th.start()
            dropped = dq.push(dest_tuple, buf)
        if dropped:
            self._counters["queue_drops"] += 1
        else:
            self._counters["enqueued"] += 1
        with dq.cv:
            dq.cv.notify()

    def _writer(self, key: Tuple[int, bytes],
                dq: Optional["_DestQueue"] = None) -> None:
        if dq is None:
            dq = self._queues.get(key)
        if dq is None:
            return  # defensive: queue vanished before we started
        while self._running:
            with dq.cv:
                while not dq.q:
                    # R8-P1D: closed (ungrant/generation rotation) RETIRES
                    # the writer — no park-on-empty for a dead queue.
                    if dq.closed or not self._running:
                        return
                    dq.cv.wait(timeout=0.5)
                if dq.closed:
                    return  # discard, never deliver revoked-generation frames
                if not dq.q:
                    continue  # _running flipped; outer loop exits
                item = dq.q.popleft()
            if dq.closed:
                return  # revoked while we held the frame: drop, do not send
            dest_tuple, frame = item
            if frame is None or dest_tuple is None:
                return  # sentinel on shutdown
            sock = self._sock
            if sock is None:
                return
            try:
                sock.sendto(frame, dest_tuple)
                self._counters["fwd"] += 1
            except OSError:
                self._counters["send_errors"] += 1

    # -- persistence -----------------------------------------------------------

    def _mark_dirty(self) -> None:
        """Flag state as changed. Callers hold _state_lock (grant/ungrant/
        answer); this is dict bookkeeping + an Event set — no I/O, so the
        recv hot path never waits on the disk."""
        self._dirty = True
        self._saver_wakeup.set()

    def _saver_loop(self) -> None:
        """Debounced persistence writer (t_cf2ad5a2).

        Wakes on dirty-marks (or at most every save_flush_interval so dirty
        state has a bounded age), sleeps save_debounce FIRST so a >100Hz
        control-plane churn coalesces into ~one write per window, then
        serializes under _state_lock and writes outside it. Serialization
        races are counted (save_errors), never fatal to the loop.
        """
        while self._saver_running:
            self._saver_wakeup.wait(timeout=self.save_flush_interval)
            self._saver_wakeup.clear()
            if not self._saver_running:
                break
            # Debounce window: mutations during it merge into this save.
            self._saver_wakeup.wait(timeout=self.save_debounce)
            self._saver_wakeup.clear()
            if not self._dirty:
                continue
            try:
                self._save_state()
            except Exception:
                self._counters["save_errors"] += 1

    def _save_state(self, wait: bool = False) -> None:
        path = self.state_path
        if path is None:
            return
        # Single-writer discipline (F-3 half two): exactly one save may be
        # in flight. The debounced saver is the only steady-state writer, so
        # the non-blocking acquire always succeeds; restore the pre-F-3
        # pattern of unsynchronized saves from every mutating thread and the
        # storm test goes red again (verified 10/10 at t_cf2ad5a2). The hot
        # paths never touch _save_io (only this method does), so it is never
        # on the recv critical path. wait=True is the shutdown flush, which
        # must not be skipped.
        if wait:
            self._save_io.acquire()
        elif not self._save_io.acquire(blocking=False):
            self._counters["save_errors"] += 1
            self._counters["concurrent_save_conflicts"] += 1
            return  # _dirty stays set; the saver retries next cycle
        try:
            self._save_state_locked(path)
        finally:
            self._save_io.release()

    def _save_state_locked(self, path: str) -> None:
        # F-3 sync point (t_cf2ad5a2 split): the snapshot iterates
        # _allocations/_bindings under the SAME lock their mutators use —
        # without it the iteration is only incidentally safe under the CPython
        # GIL and torn on free-threaded / alternative runtimes. Everything
        # below the lock is plain file I/O on the private `blob`, so the
        # lock is never held across mkstemp/write/os.replace (that is what
        # starved the recv thread before).
        with self._state_lock:
            self._dirty = False  # re-marks during the write set it again
            seq0 = self._state_seq
            data = {
                "version": 1,
                "allocations": [
                    {"vni": a.vni, "a": a.a.hex(), "b": a.b.hex(),
                     "generation": a.generation}
                    for a in self._allocations.values()
                ],
                "bindings": [
                    {"vni": b.vni, "pub": b.pub.hex(), "peer": b.peer.hex(),
                     "tuple": list(b.tuple) if b.tuple else None,
                     # store in WALL time: monotonic is per-boot only
                     "expires": time.time() + (b.expires - time.monotonic())}
                    for b in self._bindings.values() if b.active and b.tuple
                ],
            }
            blob = json.dumps(data)
            # Sequence guard: while the lock is held no mutator can run, so
            # seq0 cannot move — the fixed path pays two int reads. Any
            # future refactor that serializes OUTSIDE the lock (or a
            # free-threaded runtime where the GIL no longer makes the
            # unlocked comprehension incidentally atomic) moves seq0 mid-
            # snapshot: raise -> counted in save_errors, storm test red.
            if self._state_seq != seq0:
                raise RuntimeError(
                    "bind state mutated during unlocked snapshot")
        # Unique per-save temp file (mkstemp: O_EXCL, mode 0600) in the same
        # directory, then atomic rename. Concurrent saves cannot collide on
        # a fixed ".tmp" name and the state file never lands
        # group/world-readable under the default umask.
        fd, tmp = tempfile.mkstemp(
            dir=os.path.dirname(os.path.abspath(path)),
            prefix=os.path.basename(path) + ".tmp")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(blob)
            os.replace(tmp, path)  # atomic (G7)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _load_state(self) -> None:
        path = self.state_path
        if path is None:
            return
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        now = time.monotonic()
        wall_drift = now - time.time()
        for rec in data.get("allocations", []):
            try:
                self._allocations[rec["vni"]] = Allocation(
                    rec["vni"], bytes.fromhex(rec["a"]),
                    bytes.fromhex(rec["b"]), rec.get("generation", 1))
            except (KeyError, ValueError, HeaderError):
                continue
        for rec in data.get("bindings", []):
            try:
                exp = float(rec["expires"]) + wall_drift
                if exp <= now or rec.get("tuple") is None:
                    continue  # lifetime survives restart in TIME, not runs
                binding = Binding(rec["vni"], bytes.fromhex(rec["pub"]),
                                  bytes.fromhex(rec["peer"]))
                binding.state = "active"
                tup = rec["tuple"]
                binding.tuple = (tup[0], int(tup[1]))
                binding.expires = exp
                self._bindings[(binding.vni, binding.pub)] = binding
            except (KeyError, ValueError, TypeError):
                continue
        self._counters["state_loaded"] += 1


def _const_eq(a: bytes, b: bytes) -> bool:
    """Constant-time compare for challenge echoes."""
    import hmac
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# ShimB — node-side loopback shim (ADR §4: injection port per peer)
# ---------------------------------------------------------------------------

class ShimB:
    """Per-node shim: WG peers point at loopback injection ports.

    Topology (ADR §4, matches the s5-0 ``shim_b`` prototype):

    * the node's WG interface listens on ONE loopback port ``W``
      (``local_wg_port``);
    * ``[Peer].Endpoint`` for each relayed peer is set to that peer's
      INJECTION port ``P_peer`` — one shim-owned socket per peer — so
      destination identity on the client side comes from WHICH socket the
      kernel wrote to, never from parsing WG;
    * relay -> node: the payload is injected FROM that peer's socket
      (source port ``P_peer`` == the kernel's recorded endpoint for the
      peer, so WG accepts the datagram) TO port ``W``;
    * one underlay UDP socket toward the relay is the only socket whose
      tuple the relay ever sees.

    Injection sockets bind **127.0.0.1 only** — the shim is never
    reachable from the network.

    ``challenge_fetcher(vni, my_pub, peer_pub) -> challenge`` is the
    control-plane possession channel (production: the node's authenticated
    control connection; tests: the server's ``challenge_for``).
    """

    def __init__(self, relay_addr: Tuple, own_pub: bytes,
                 challenge_fetcher: Callable[[int, bytes, bytes],
                                             Optional[bytes]],
                 local_wg_port: int,
                 bind_host: str = "127.0.0.1"):
        _check_pub("own_pub", own_pub)
        self.relay_addr = relay_addr
        self.own_pub = own_pub
        self.challenge_fetcher = challenge_fetcher
        self.local_wg_port = int(local_wg_port)
        self.bind_host = bind_host
        self._peers: Dict[bytes, _PeerState] = {}
        self._by_port: Dict[int, bytes] = {}
        self._lock = threading.RLock()
        self._counters: collections.Counter[str] = collections.Counter()
        self._underlay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._underlay.bind((bind_host, 0))
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="shimb",
                                        daemon=True)
        self._thread.start()

    # -- surface --------------------------------------------------------------

    def add_peer(self, peer_pub: bytes, vni: int) -> int:
        """Register a peer; returns the LOOPBACK port to use as its WG
        ``Endpoint``. The socket binds 127.0.0.1 only — the shim is never
        reachable from the network."""
        _check_pub("peer_pub", peer_pub)
        _check_vni(vni)
        inj = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        inj.bind(("127.0.0.1", 0))  # loopback-only, hard-coded
        port = inj.getsockname()[1]
        with self._lock:
            self._peers[peer_pub] = _PeerState(vni, inj, port)
            self._by_port[port] = peer_pub
        return port

    def peer_inject_port(self, peer_pub: bytes) -> int:
        return self._peers[peer_pub].port

    def set_quiesce(self, peer_pub: bytes, on: bool) -> None:
        """Pause/resume relay->WG injection for ONE peer (R11 DEFECT-1).

        While quiesced, data frames arriving from the relay for that peer
        are counted and dropped instead of injected: an injected packet
        roams the kernel peer endpoint to 127.0.0.1:<this socket>, which
        would veto the aimed direct leg's evidence for the whole upward
        probe window. Datagrams the kernel writes INTO the peer's inject
        socket are likewise dropped (the endpoint should not be here any
        more; forwarding them would keep the relayed session warm and
        invite the peer's keepalives back into our injection path).
        BIND/CHALLENGE/ANSWER/ACK control and periodic bind refresh keep
        working, so the relay binding does NOT expire during the window.
        Unknown peers and repeat calls are no-ops (idempotent refresh).
        """
        with self._lock:
            st = self._peers.get(peer_pub)
            if st is None:
                return
            st.quiesced = bool(on)
        self._counters["quiesce_on" if on else "quiesce_off"] += 1

    def bind_peer(self, peer_pub: bytes, timeout: float = 5.0,
                  max_rearms: int = BIND_MAX_REARMS,
                  deadline: Optional[float] = None) -> bool:
        """BIND -> CHALLENGE -> (fetch) -> ANSWER -> ACK handshake.

        Re-arm behaviour (t_c93ed488): the server re-arms its challenge on
        every BIND (fresh 16 bytes) and re-posts the CHALLENGE if our
        ANSWER/ACK got lost, so a stale challenge is always recoverable.
        On a wait timeout or a retryable ERR (BAD_ANSWER) we re-issue the
        flow with a FRESHLY fetched challenge — never re-ANSWER the copy
        we saw on the wire. The loop is bounded by ``max_rearms`` AND by
        an absolute wall-clock deadline (``deadline`` seconds, default
        ``timeout * DEADLINE_FACTOR``): every wait is capped to the time
        left, so a peer that can never answer (UDP blackholed) fails in
        ~the deadline instead of (1 + max_rearms) x timeout — the bound a
        pre-re-arm caller had and the netns L2-B harness's report window
        assumes (fix t_c21d5611).
        """
        with self._lock:
            st = self._peers[peer_pub]
            vni = st.vni
        budget = timeout * DEADLINE_FACTOR if deadline is None \
            else float(deadline)
        end = time.monotonic() + max(budget, timeout)
        rearms = 0
        while True:
            ok = self._handshake_once(st, peer_pub, vni, timeout,
                                      rebind=True, max_rearms=max_rearms,
                                      end=end)
            if ok is True:
                with self._lock:
                    st.state = "bound"
                return True
            if ok is False:                     # terminal ERR / no channel
                with self._lock:
                    if st.err is not None:
                        st.state = "refused"
                return False
            # ok is None: timeout or retryable ERR -> re-arm via a fresh
            # BIND (server hands out a fresh challenge) while budget lasts.
            if rearms >= max_rearms or time.monotonic() >= end:
                self._counters["bind_rearm_exhausted"] += 1
                with self._lock:
                    if st.err is not None:
                        st.state = "refused"
                return False
            rearms += 1
            self._counters["bind_rearms"] += 1

    def _handshake_once(self, st: _PeerState, peer: bytes, vni: int,
                        timeout: float, rebind: bool,
                        max_rearms: int = BIND_MAX_REARMS,
                        end: Optional[float] = None) -> Optional[bool]:
        """One handshake pass. True = ACKed; False = terminal refusal;
        None = lost/rejected challenge (re-arming the caller's next pass
        can fix it). When ``end`` (monotonic deadline) is given, every
        wait is capped to the time left and the pass returns None the
        moment the budget is gone (t_c21d5611)."""
        vni_b = vni.to_bytes(3, "big")
        ev = st.event

        def _left() -> float:
            # Time left for the next wait: unbounded when no deadline.
            return timeout if end is None else min(timeout, end - time.monotonic())

        # ORDER MATTERS (t_b046cd71, same invariant as _PeerState.refresh):
        # verdict flags are cleared BEFORE the event. A CHALLENGE/ERR
        # datagram landing between the two statements then leaves the flags
        # SET behind a cleared event — the next wake re-reads them and
        # re-arms (safe direction). The old order left the event SET with
        # flags wiped, so the wait returned instantly with no verdict and
        # the handshake reported ACK without one.
        st.err = None
        st.repost = False
        ev.clear()
        if rebind:
            left = _left()
            if left <= 0:
                st.wait_phase = None
                return None
            st.wait_phase = "challenge"
            self._send_ctrl(BIND, _B_BIND.pack(vni_b, self.own_pub, peer))
            if not ev.wait(left):
                st.wait_phase = None
                return None
            if st.err is not None:
                st.wait_phase = None
                return None if st.err in _ERR_RETRYABLE else False
        # CHALLENGE in hand: the possession proof is FETCHING the challenge
        # over the node's (authenticated) control channel — NOT echoing the
        # wire copy we just observed. A re-post/re-arm means re-FETCHING.
        in_phase = 0
        while True:
            if not self._fetch_and_answer(st, peer, vni, vni_b):
                st.wait_phase = None
                return False
            left = _left()
            if left <= 0:
                st.wait_phase = None
                return None
            st.wait_phase = "ack"
            # Flags-then-event, same as the entry reset above: a re-posted
            # CHALLENGE or ERR racing this reset can only be over-
            # conservative (wake consumed, flags kept -> re-arm), never a
            # false-positive ACK (t_b046cd71).
            st.err = None
            st.repost = False
            ev.clear()
            if ev.wait(left):
                if st.repost:
                    # The event was woken by a RE-POSTED CHALLENGE, not an
                    # ACK: the bind is NOT confirmed. Re-arm (fresh fetch +
                    # re-ANSWER), bounded, instead of the old false-positive
                    # that read any wake of the shared event as success.
                    in_phase += 1
                    if in_phase > max_rearms:
                        st.wait_phase = None
                        return None
                    st.refresh()
                    continue
                if st.err is None:
                    st.wait_phase = None
                    return True
                if st.err not in _ERR_RETRYABLE:
                    st.wait_phase = None
                    return False
                # retryable ERR (BAD_ANSWER): the server no longer holds
                # the challenge we echoed. Re-arm in-phase (fresh fetch,
                # re-ANSWER) a bounded number of times so a server stuck
                # rejecting our answers cannot livelock this loop.
                in_phase += 1
                if in_phase > max_rearms:
                    st.wait_phase = None
                    return None
                st.refresh()
                continue
            if st.repost:
                # Server re-posted the CHALLENGE while we waited for the
                # ACK (our ANSWER got lost server-side). Re-arm: fresh
                # fetch, re-ANSWER — do NOT sit out until the bridge
                # refresh cadence. Bounded by the same in-phase cap: each
                # round costs a full wait, and exhaustion falls back to
                # the caller's fresh-BIND re-arm, then to failure.
                in_phase += 1
                if in_phase > max_rearms:
                    st.wait_phase = None
                    return None
                st.refresh()
                continue
            st.wait_phase = None
            return None

    def _fetch_and_answer(self, st: _PeerState, peer: bytes, vni: int,
                          vni_b: bytes) -> bool:
        """Fetch the possession-proof challenge over the control channel
        and ANSWER with it. Returns False (terminal) when the control
        channel yields nothing — refuse rather than silently downgrade."""
        answer = self.challenge_fetcher(vni, self.own_pub, peer)
        if answer is None:
            self._counters["bind_no_control_channel"] += 1
            return False
        self._send_ctrl(ANSWER, _B_ANSWER.pack(vni_b, self.own_pub, answer))
        return True

    def peer_state(self, peer_pub: bytes) -> str:
        return self._peers[peer_pub].state

    def stats(self) -> Dict[str, int]:
        return dict(self._counters)

    def rebind_underlay(self) -> None:
        """Roam: switch the underlay socket (new source tuple)."""
        old = self._underlay
        new = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        new.bind((self.bind_host, 0))
        self._underlay = new
        old.close()
        self._counters["roams"] += 1

    def close(self) -> None:
        self._running = False
        try:
            self._underlay.close()
        except OSError:
            pass
        with self._lock:
            for st in self._peers.values():
                try:
                    st.inject.close()
                except OSError:
                    pass
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)

    # -- loop ---------------------------------------------------------------

    def _send_ctrl(self, ctype: int, body: bytes) -> None:
        try:
            self._underlay.sendto(_pack_ctrl(ctype, body), self.relay_addr)
        except OSError:
            pass

    def _loop(self) -> None:
        while self._running:
            try:
                socks = [self._underlay] + [
                    st.inject for st in list(self._peers.values())]
                r, _, _ = select.select(socks, [], [], 0.2)
            except (OSError, ValueError):
                break
            for s in r:
                try:
                    buf, addr = s.recvfrom(HEADER_LEN + MAX_PAYLOAD)
                except OSError:
                    continue
                try:
                    if s is self._underlay:
                        self._on_underlay(buf, addr)
                    else:
                        self._on_inject(s, buf)
                except OSError:
                    continue  # socket closed by close() mid-handling

    def _on_inject(self, sock: socket.socket, buf: bytes) -> None:
        # Kernel WG wrote a datagram for the peer that owns this socket:
        # destination identity is the SOCKET, per the ADR. Frame and send.
        with self._lock:
            port = sock.getsockname()[1]
            peer = self._by_port.get(port)
            if peer is None:
                return
            st = self._peers[peer]
            if st.quiesced:
                # R11: upward-probe window — do not feed the relay path.
                self._counters["quiesced_egress_dropped"] += 1
                return
            vni = st.vni
        try:
            frame = encode_data_frame(vni, self.own_pub, peer, buf)
        except HeaderError:
            self._counters["oversize"] += 1
            return
        try:
            self._underlay.sendto(frame, self.relay_addr)
            self._counters["sent"] += 1
        except OSError:
            self._counters["send_errors"] += 1

    def _on_underlay(self, buf: bytes, addr: Tuple) -> None:
        if len(buf) >= 2 and int.from_bytes(buf[:2], "big") == CTRL_MAGIC:
            self._on_ctrl(buf)
            return
        try:
            vni, src, dst, payload = parse_data_frame(buf)
        except HeaderError:
            self._counters["spoofed_dropped"] += 1
            return
        if dst != self.own_pub:
            self._counters["spoofed_dropped"] += 1
            return
        with self._lock:
            st = self._peers.get(src)
        if st is None:
            # Frame from a node we never registered under any allocation.
            self._counters["spoofed_dropped"] += 1
            return
        if st.vni != vni:
            # src is known but under a vni we never shared with it.
            self._counters["spoofed_vni_dropped"] += 1
            return
        if st.quiesced:
            # R11 DEFECT-1 window: the ladder is probing a direct rung
            # above RELAY_UDP; injecting would roam the kernel endpoint
            # back onto this socket and veto the aimed-leg evidence.
            self._counters["quiesced_dropped"] += 1
            return
        try:
            # FROM the peer's socket (source port == the endpoint the
            # kernel holds for that peer) TO the node's WG listen port:
            # exactly the tuple kernel WG accepts as coming from that
            # peer (its [Peer].Endpoint is this injection port).
            st.inject.sendto(payload, ("127.0.0.1", self.local_wg_port))
            self._counters["injected"] += 1
        except OSError:
            self._counters["inject_errors"] += 1

    def _on_ctrl(self, buf: bytes) -> None:
        try:
            ctype, body = parse_control_frame(buf)
        except HeaderError:
            return
        try:
            if ctype == CHALLENGE:
                vni_b, my, chal, _life = _B_CHALLENGE.unpack(body)
                if my != self.own_pub:
                    return
                st = self._peer_by_vni(int.from_bytes(vni_b, "big"))
                self._counters["challenges"] += 1
                if st is not None:
                    st.challenge = chal
                    if st.wait_phase == "ack":
                        # Re-posted CHALLENGE while we wait for the ACK:
                        # the server re-armed us (our ANSWER or its ACK
                        # got lost). Flag it so bind_peer re-arms with a
                        # FRESH fetch instead of timing out on the stale
                        # challenge (t_c93ed488).
                        st.repost = True
                        self._counters["challenge_reposts"] += 1
                    st.event.set()
            elif ctype == ACK:
                vni_b, my, _life = _B_ACK.unpack(body)
                if my != self.own_pub:
                    return
                st = self._peer_by_vni(int.from_bytes(vni_b, "big"))
                if st is not None:
                    st.event.set()
            elif ctype == ERR:
                vni_b, my, code = _B_ERR.unpack(body)
                if my != self.own_pub:
                    return
                st = self._peer_by_vni(int.from_bytes(vni_b, "big"))
                if st is not None:
                    st.err = int(code)
                    st.event.set()
        except struct.error:
            self._counters["bad_control"] += 1

    def _peer_by_vni(self, vni: int) -> Optional[_PeerState]:
        with self._lock:
            for st in self._peers.values():
                if st.vni == vni:
                    return st
        return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="shomescale_relayb",
        description="option-B clear-header UDP relay (ADR docs/"
                    "adr-relay-dataplane.md; R6.2a)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=42042)
    ap.add_argument("--state", default=None,
                    help="JSON state file (grants/bindings survive restart)")
    ap.add_argument("--stats-interval", type=float, default=0.0,
                    help="if >0, print a stats line every N seconds")
    args = ap.parse_args(argv)
    srv = RelayBServer(host=args.host, port=args.port,
                       state_path=args.state)
    srv.start()
    print("relayb listening on %s:%d" % (srv.host, srv.port), flush=True)
    try:
        while True:
            time.sleep(args.stats_interval or 3600)
            if args.stats_interval > 0:
                print(json.dumps(srv.stats()), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
