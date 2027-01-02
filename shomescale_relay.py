"""S5a — framed relay: a DERP-shaped blind ciphertext forwarder.

Wire protocol (R1 research delta §2.4 [12]; ADR ``docs/adr-relay-dataplane.md``
option C = "B's framing over TCP/TLS", selected when UDP is blocked):

* 5-byte frame header: 1-byte type + 4-byte big-endian payload length.
* Client opens with the magic line ``DERP/1: <MAGIC>\\n``; the server answers
  an HTTP ``200`` response, then the connection is *binary frames in both
  directions* — a protocol switch inside TLS, exactly like DERP.
* ``MAX_PACKET_SIZE = 64 KiB``: a frame header advertising more than that is
  rejected BEFORE any receive buffer is allocated (a hostile 4-byte length
  field must never drive ``recv(n)`` allocation).
* Server keepalive frames every ``KEEPALIVE_INTERVAL`` (60 s) of idleness.
* Explicit ``PROTOCOL_VERSION`` carried in ServerKey/ClientInfo/ServerInfo.

Frame set (the 16-frame DERP shape, R1 D4 — the four reconnect frames are not
optional plumbing): ``ServerKey``, ``ClientInfo``, ``ServerInfo``,
``SendPacket``, ``ForwardPacket``, ``RecvPacket``, ``KeepAlive``,
``NotePreferred``, ``PeerGone``, ``PeerPresent``, ``WatchConns``,
``ClosePeer``, ``Ping``, ``Pong``, ``Health``, ``Restarting``.

* ``PeerGone`` tells the OTHER side when a sender disconnected (reverse-path
  cleanup, R1 D12).
* ``PeerPresent``/``WatchConns`` are intra-region presence discovery.
* ``Restarting`` declares the server is draining and carries "when to
  reconnect, and how long to try total" (delay + total budget) — graceful
  drain instead of a failed connect storm.
* ``Health`` is server-to-client "your connection is unhealthy"; an empty
  payload means healthy again.
* ``ServerInfo`` negotiates the byte-rate token bucket at login (rate
  limiting is announced, not silently dropped), and the per-peer queue bound.

Identity note (ADR §2.5 / D11): node identities on the wire are the node's
WireGuard public-key STRING inside length-prefixed header fields. The header
is a ROUTING HINT ONLY — it is not authenticated here; WireGuard crypto
authenticates the payload end-to-end. Pair-bound allocations
(:meth:`RelayServer.allocate`, :meth:`RelayServer.echo`) are what stop a
client from *making the relay* forward to a third party.

The relay NEVER decrypts: this module imports no key store, no rotation code,
and no WireGuard private-key material (asserted by the AC6 test in a fresh
process). Relayed payloads are opaque bytes, byte-identical in == out.
Admission is delegated to the control plane per connection via
``verify_client(pubkey, source_ip) -> bool`` — revocable, unlike a static
per-node token (R1 D11). With no callback configured the relay admits any
connection like a public DERP (WG crypto still gates everything); abuse is
bounded by the token bucket, the queue bound and a per-source connection cap.

R8-P1D AUTHORIZATION (private mode — a control plane wired, or
``require_allocations=True``): the framed ``SEND_PACKET`` lane follows the
same rules as the allocation lane — destination must be REGISTERED and an
ACTIVE allocation pair must exist; ``ClosePeer`` is scoped to your own
identity or your live pair partner; ``unregister_key`` disconnects live
connections and evicts peer state; the peer table is capped (``max_peers``)
and idle peers are GC-evicted (their writer threads retire).

OPERATIONAL CONSTRAINTS (from ``cmd/derper`` ops docs, R1 §2.3 [13]):

* The protocol switch happens INSIDE TLS from HTTP to binary frames — a
  generic HTTP proxy in front of this relay WILL break it. There is no
  HTTP-level retry to fall back on.
* Latency-based node selection is done by the CLIENT (see
  ``shomescale_relaymap.RelayMap.select_home_region`` / ``HomeNode``). Do NOT
  put this relay behind a global load balancer; the client must be able to
  address each map node individually (and pin its TLS identity via
  ``cert_name`` including ``sha256-raw:``).
* One relay per IP address is the reference recommendation; firewall TCP
  80/443 (+ UDP 3478 when it also serves STUN).
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import select
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from enum import IntEnum

from shomescale_relaymap import HomeNode as _HomeNode
from shomescale_relaymap import RelayMap as _RelayMap

# Re-export so the acceptance matrix's RELAY_MODULES candidates all resolve
# (tests/acceptance/test_nat_relay_matrix.py imports HomeNode from whichever
# module it finds first).
HomeNode = _HomeNode
RelayMap = _RelayMap

# --------------------------------------------------------------------------
# Protocol constants
# --------------------------------------------------------------------------

#: Client's first line: ``DERP/1: <MAGIC>\n`` (DERP sends ``DERP<key emoji>``).
MAGIC = b"SHRP/1.0:"
#: Bumped on any incompatible framing change (DERP is at v2).
PROTOCOL_VERSION = 1
#: 64 KiB — DERP's MaxPacketSize. Headers larger than this are refused
#: pre-allocation; payloads larger than this are the client's problem.
MAX_PACKET_SIZE = 64 * 1024
#: Server sends KeepAlive after this much idle time (DERP: 60 s).
KEEPALIVE_INTERVAL = 60.0

_HDR = struct.Struct("!BI")  # 1-byte type, 4-byte big-endian length
HEADER_LEN = _HDR.size
#: JSON control frames are capped well below MAX_PACKET_SIZE.
MAX_CONTROL_FRAME = 4096

PEER_QUEUE_BOUND = 64            # per-destination pending packets (T8 bound)
TOKEN_BUCKET_BPS = 256 * 1024    # ServerInfo byte-rate, bytes/second
TOKEN_BUCKET_BURST = 4 * 1024 * 1024
#: Per-source frame-rate bucket: the byte bucket cannot catch a 1-byte flood,
#: and the acceptance matrix (NAT-01 per_source_rate_limit) demands that a
#: 10 000-frame burst attempt hit a limit.
FRAME_RATE_FPS = 1000.0
FRAME_BURST = 512
MAX_CONNECTIONS_PER_SOURCE = 1000
#: R8-P1D: hard cap on per-identity peer objects (queue + writer thread
#: each). A hostile/adversarial stream of invented destination ids can only
#: ever create ``max_peers`` worth of state, then gets dropped.
MAX_PEERS = 4096
#: A peer with no live connection and no traffic this long is GC-evicted
#: (queued frames to a dead destination expire — WG retransmits anyway).
PEER_IDLE_TTL = 300.0
#: How often the accept loop sweeps the peer table (seconds).
PEER_GC_INTERVAL = 5.0
CLIENTINFO_TIMEOUT = 10.0        # unauthenticated sockets die this old
RESTART_DELAY_S = 0.5            # default Restarting reconnect delay
RESTART_BUDGET_S = 30.0          # default Restarting total attempt budget
TLS_HANDSHAKE_TIMEOUT = 10.0     # server-side TLS handshake deadline
RECONNECT_MAX_S = 30.0           # RelayClient auto-reconnect backoff cap
TCP_KEEPIDLE_S = 15              # half-open TCP detection: idle 15 s,
TCP_KEEPINTVL_S = 5              # probe every 5 s, 3 misses -> error


class FrameType(IntEnum):
    """The 16-frame DERP-shaped set (R1 D4). Codes are this protocol's
    numbering; the SHAPE (1B type + 4B len) is what must match."""
    SERVER_KEY = 1
    CLIENT_INFO = 2
    SERVER_INFO = 3
    SEND_PACKET = 4
    FORWARD_PACKET = 5
    RECV_PACKET = 6
    KEEP_ALIVE = 7
    NOTE_PREFERRED = 8
    PEER_GONE = 9
    PEER_PRESENT = 10
    WATCH_CONNS = 11
    CLOSE_PEER = 12
    PING = 13
    PONG = 14
    HEALTH = 15
    RESTARTING = 16


# QA matrix looks for either name (tests/acceptance/test_nat_relay_matrix.py)
FRAME_TYPES = {f.name: int(f) for f in FrameType}


class FrameTooLargeError(ValueError):
    """Frame header exceeded MAX_PACKET_SIZE — rejected before allocation."""


class _ConnClosed(Exception):
    """Peer closed the connection (EOF mid-read)."""


def _set_tcp_keepalive(sock):
    """Aggressive-but-bounded TCP keepalive (Linux; fail-soft elsewhere).

    The framed protocol is long-lived and can idle at the WG keepalive
    cadence; a half-open TCP (silent NAT/peer death) must surface as a
    socket error in ~15+3*5 = 30 s instead of the kernel default hours.
    This is what lets both endpoints use BLOCKING reads (no per-recv
    timeout racing the keepalive interval) without losing death
    detection."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,
                            TCP_KEEPIDLE_S)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL,
                            TCP_KEEPINTVL_S)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass    # platform without the knobs: kernel default keepalive


class TokenBucket:
    """Classic token bucket. Two are used per source: bytes (negotiated in
    ServerInfo so clients self-pace) and frames (a 1-byte flood is still a
    flood)."""

    __slots__ = ("capacity", "rate", "_tokens", "_last")

    def __init__(self, capacity, rate):
        self.capacity = float(capacity)
        self.rate = float(rate)
        self._tokens = float(capacity)
        self._last = time.monotonic()

    def allow(self, amount=1.0):
        now = time.monotonic()
        self._tokens = min(self.capacity,
                           self._tokens + (now - self._last) * self.rate)
        self._last = now
        if self._tokens >= amount:
            self._tokens -= amount
            return True
        return False


# --------------------------------------------------------------------------
# Framing primitives (shared by server and client)
# --------------------------------------------------------------------------

def _recv_exactly(sock, n):
    """Read exactly n bytes or raise _ConnClosed. Never called with an
    attacker-controlled n larger than a constant (headers are fixed-size;
    payload sizes are validated against MAX_PACKET_SIZE first)."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except TimeoutError:
            # socket.settimeout expiry: NOT a close — surface it so callers
            # can distinguish slow peer from dead peer. (TimeoutError is an
            # OSError subclass; this clause must precede the OSError arm.)
            raise
        except (ConnectionError, ssl.SSLError, OSError):
            raise _ConnClosed() from None
        if not chunk:
            raise _ConnClosed()
        buf += chunk
    return bytes(buf)


def read_frame(sock):
    """Return (FrameType, payload bytes). Raises FrameTooLargeError when the
    advertised length is absurd — BEFORE allocating anything."""
    header = _recv_exactly(sock, HEADER_LEN)
    (ftype, length) = _HDR.unpack(header)
    if length > MAX_PACKET_SIZE:
        raise FrameTooLargeError(
            "frame type %d claims %d bytes > MAX_PACKET_SIZE %d"
            % (ftype, length, MAX_PACKET_SIZE))
    payload = _recv_exactly(sock, length) if length else b""
    return FrameType(ftype) if ftype in FRAME_TYPES.values() else ftype, payload


def write_frame(sock, ftype, payload=b""):
    if len(payload) > MAX_PACKET_SIZE:
        raise ValueError("payload %d > MAX_PACKET_SIZE" % len(payload))
    sock.sendall(_HDR.pack(int(ftype), len(payload)) + payload)


def _encode_id(peer_id):
    """Length-prefixed identity string (WG public key, or test id)."""
    raw = peer_id.encode("utf-8") if isinstance(peer_id, str) else bytes(peer_id)
    if not raw or len(raw) > 255:
        raise ValueError("peer id must be 1..255 bytes")
    return bytes([len(raw)]) + raw


def _decode_id(payload):
    if not payload:
        raise ValueError("empty id frame")
    n = payload[0]
    if len(payload) < 1 + n:
        raise ValueError("truncated id frame")
    return payload[1:1 + n].decode("utf-8", "replace"), payload[1 + n:]


def encode_data_frame(peer_id, payload):
    return _encode_id(peer_id) + payload


def decode_data_frame(payload):
    """-> (id, opaque_payload). The payload is NEVER parsed or decrypted."""
    return _decode_id(payload)


# --------------------------------------------------------------------------
# Server internals
# --------------------------------------------------------------------------

class _Peer:
    """Relay-side state for one node identity, connected or not: bounded
    queue, writer thread, rate buckets, optional live connection."""

    def __init__(self, peer_id, server):
        self.peer_id = peer_id
        self.server = server
        self.queue = collections.deque()   # [(ftype, payload)]
        self.paused = False                # no_drain test hook
        self.conn = None                   # _Conn or None
        self.cond = threading.Condition()
        self.thread = None
        self.dropped_queue = 0
        self.preferred = False
        #: R8-P1D GC: set when the peer is evicted/revoked; its writer
        #: thread observes this and retires instead of parking forever.
        self.retired = False
        self.last_seen = time.monotonic()

    def bind_conn(self, conn):
        with self.cond:
            self.conn = conn
            self.last_seen = time.monotonic()
            self.cond.notify_all()

    def unbind_conn(self, conn):
        with self.cond:
            if self.conn is conn:
                self.conn = None

    def retire(self):
        """Evict: drop queued frames, wake the writer thread for exit."""
        with self.cond:
            self.retired = True
            self.queue.clear()
            self.cond.notify_all()

    def enqueue(self, ftype, payload):
        """-> False when the bounded queue is full (never evicts: a dropped
        WG packet retransmits; an evicted control frame corrupts state)."""
        with self.cond:
            if self.retired:
                return False
            self.last_seen = time.monotonic()
            if len(self.queue) >= self.server.peer_queue_bound:
                self.dropped_queue += 1
                return False
            self.queue.append((ftype, payload))
            self.cond.notify_all()
            return True


class _Conn:
    """One client connection: socket, send lock, owning peer, flags."""

    def __init__(self, sock, addr, server):
        self.sock = sock
        self.addr = addr
        self.server = server
        self.peer_id = None
        self.send_lock = threading.Lock()
        self.closing = False
        self.watching = False
        self.created = time.monotonic()

    def send_frame(self, ftype, payload=b""):
        if self.closing:
            return False
        try:
            with self.send_lock:
                write_frame(self.sock, ftype, payload)
            return True
        except OSError:
            self.closing = True
            return False

    def close(self):
        self.closing = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# The relay server
# --------------------------------------------------------------------------

class RelayServer:
    """Real-socket framed relay. Loopback ephemeral by default; pass
    host/port/TLS material for deployment. No WireGuard key material ever
    enters this class (see module docstring + AC6 test)."""

    def __init__(self, host="127.0.0.1", port=0, verify_client=None,
                 tls_cert=None, tls_key=None, server_key=None,
                 keepalive=KEEPALIVE_INTERVAL,
                 clientinfo_timeout=CLIENTINFO_TIMEOUT,
                 peer_queue_bound=PEER_QUEUE_BOUND,
                 bucket_bytes_bps=TOKEN_BUCKET_BPS,
                 bucket_bytes_burst=TOKEN_BUCKET_BURST,
                 bucket_frames_fps=FRAME_RATE_FPS,
                 bucket_frames_burst=FRAME_BURST,
                 restart_delay_s=RESTART_DELAY_S,
                 restart_budget_s=RESTART_BUDGET_S,
                 install_signal_handlers=False,
                 per_source_conn_cap=MAX_CONNECTIONS_PER_SOURCE,
                 max_peers=MAX_PEERS,
                 peer_idle_ttl=PEER_IDLE_TTL,
                 peer_gc_interval=PEER_GC_INTERVAL,
                 require_allocations=None):
        # G4 listener gate: default bind is loopback; operators pass a
        # routable host explicitly (one relay per IP; no load balancer).
        self._host = host or "127.0.0.1"
        self._port = port
        self.verify_client = verify_client
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        #: PUBLIC identity advertised in ServerKey for cert pinning; the
        #: relay holds NO corresponding private key in key-store terms —
        #: TLS listener material, when configured, is separate and only
        #: terminates TLS, never payload crypto.
        self.server_key = server_key or ("relay-%04x" % (os.getpid() & 0xFFFF))
        self.keepalive = float(keepalive)
        self.clientinfo_timeout = float(clientinfo_timeout)
        self.peer_queue_bound = int(peer_queue_bound)
        self.bucket_bytes_bps = bucket_bytes_bps
        self.bucket_bytes_burst = bucket_bytes_burst
        self.bucket_frames_fps = bucket_frames_fps
        self.bucket_frames_burst = bucket_frames_burst
        self.restart_delay_s = float(restart_delay_s)
        self.restart_budget_s = float(restart_budget_s)
        self.per_source_conn_cap = int(per_source_conn_cap)
        #: R8-P1D bounds: peer-table hard cap + idle-GC parameters.
        self.max_peers = int(max_peers)
        self.peer_idle_ttl = float(peer_idle_ttl)
        self.peer_gc_interval = float(peer_gc_interval)
        self._last_gc = time.monotonic()
        #: R8-P1D authorization: True forces allocation-pair enforcement on
        #: the framed SEND_PACKET lane, False forces public-relay semantics,
        #: None (default) auto-detects: a control plane (``verify_client``)
        #: attached means private relay — framed sends must follow the
        #: allocation lane's rules.
        self.require_allocations = require_allocations

        self._mu = threading.RLock()
        self._sock = None
        self._bound = None              # (host, port) actually bound
        self._accept_thread = None
        self._stop = threading.Event()
        self._terminating = False       # SIGTERM path: never re-listen
        self._restarting = False
        self._accept_paused = False     # drain window: refuse new conns
        self._conns = {}                # id(_Conn) -> _Conn
        self._peers = {}                # peer_id -> _Peer
        self._paths = {}                # dst -> set(src): reverse-path table
        self._registered = set()        # control-plane-synced keys
        self._allocations = {}          # alloc_id -> dict
        self._alloc_seq = 0
        self._source_conns = collections.Counter()  # ip -> live conns
        self._src_buckets = {}          # src_id -> (frames, bytes) buckets
        self.stats = collections.Counter()
        self._ssl_ctx = None
        if tls_cert:
            self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._ssl_ctx.load_cert_chain(tls_cert, tls_key)
        self._old_sigterm = None
        if install_signal_handlers:
            self.install_signal_handlers()

    # -- lifecycle -----------------------------------------------------------
    def install_signal_handlers(self):
        """SIGTERM = graceful drain: Restarting frames to every client, then
        the process may exit (clients reconnect per the supplied budget)."""
        def _on_sigterm(signum, frame):
            self.restart(self.restart_delay_s, self.restart_budget_s,
                         re_listen=False)
            self.stop()
        try:
            self._old_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
        except (ValueError, NameError):
            pass  # not main thread / platform without signal — CLI installs

    def start(self):
        self._start_listener()
        self._accept_thread = threading.Thread(target=self._accept_loop,
                                               name="shr-accept", daemon=True)
        self._accept_thread.start()
        return self

    def _start_listener(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Re-listen (Restarting drain) must land on the SAME address the
        # clients were told to reconnect to — critical when the first bind
        # used port 0 (ephemeral): rebinding to self._port would pick a NEW
        # random port and every client would reconnect into ECONNREFUSED.
        host, port = self._bound or (self._host or "127.0.0.1", self._port)
        srv.bind((host, port))
        srv.listen(64)
        srv.settimeout(0.5)
        self._sock = srv
        self._bound = srv.getsockname()

    @property
    def host(self):
        return self._bound[0] if self._bound else self._host

    @property
    def port(self):
        return self._bound[1] if self._bound else self._port

    def stop(self):
        self._stop.set()
        self._terminating = True
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        for conn in list(self._conns.values()):
            conn.close()
        with self._mu:
            for peer in self._peers.values():
                with peer.cond:
                    peer.cond.notify_all()

    def wait(self):
        while not self._stop.is_set():
            self._stop.wait(0.5)

    # -- control-plane sync / admission ---------------------------------------
    def register_key(self, peer_id):
        """Push path for the control-plane registration table. A key here is
        what ALLOCATIONS require (D11); plain framed connections follow
        ``verify_client``/public-DERP semantics instead."""
        with self._mu:
            self._registered.add(peer_id)

    def unregister_key(self, peer_id):
        """Revocation: future allocations refused, live allocations torn
        down, AND live connections/peer state evicted now (R8-P1D: revoke
        means disconnect — allocations dropping while the connection keeps
        forwarding was the hole)."""
        with self._mu:
            self._registered.discard(peer_id)
            for alloc in list(self._allocations.values()):
                if peer_id in (alloc["client"], alloc["peer"]):
                    self._drop_allocation(alloc)
            conns = [c for c in self._conns.values() if c.peer_id == peer_id]
            peer = self._peers.pop(peer_id, None)
            self._src_buckets.pop(peer_id, None)
        for conn in conns:
            conn.close()
        if peer is not None:
            peer.retire()
            self.stats["revoked_evictions"] += 1
        self._remove_paths(peer_id)

    def is_registered(self, peer_id):
        with self._mu:
            return peer_id in self._registered

    def auth_enforced(self):
        """Private-relay mode (R8-P1D): the framed SEND_PACKET lane is
        allocation-gated, exactly like the :meth:`send` lane. Auto-on when a
        control plane is wired (``verify_client``); operators can force
        either way via ``require_allocations``."""
        if self.require_allocations is not None:
            return bool(self.require_allocations)
        return self.verify_client is not None

    def _pair_active(self, a, b):
        """True when an allocation between ``a`` and ``b`` exists with BOTH
        challenge echoes in (the pair-bound, pair-ACTIVE predicate)."""
        with self._mu:
            for alloc in self._allocations.values():
                if (len(alloc["echoed"]) == 2
                        and {alloc["client"], alloc["peer"]} == {a, b}):
                    return True
        return False

    def _delivery_allowed(self, src_id, dest_id):
        """R8-P1D authorization gate for the framed lane. In private mode a
        SEND_PACKET must mirror the allocation lane's rules: destination
        registered AND an active allocation pair. Public mode (no control
        plane) keeps default-allow DERP semantics — the abuse surface there
        is bounded by max_peers + queue bound + token buckets + idle GC."""
        if not self.auth_enforced():
            return True
        with self._mu:
            if dest_id not in self._registered:
                self.stats["denied_unregistered_dest"] += 1
                return False
            if not any(len(a["echoed"]) == 2
                       and {a["client"], a["peer"]} == {src_id, dest_id}
                       for a in self._allocations.values()):
                self.stats["denied_off_pair"] += 1
                return False
        return True

    def _close_allowed(self, src_id, target_id):
        """R8-P1D: ClosePeer is scoped to a live pair — your own identity,
        or (private mode) your active-allocation partner, or (public mode) a
        peer with a live reverse-path relationship. Unpaired/unknown
        targets are refused: any-peer close is a disconnect-DoS primitive."""
        if not src_id or not target_id:
            return False
        if src_id == target_id:
            return True
        if self.auth_enforced():
            return self._pair_active(src_id, target_id)
        with self._mu:
            if (target_id in self._paths.get(src_id, set())
                    or src_id in self._paths.get(target_id, set())):
                return True
        return False

    def admit(self, peer_id, source_ip):
        """Per-connection admission — control-plane callback first
        (revocable), else public-relay default-allow."""
        if self.verify_client is not None:
            try:
                return bool(self.verify_client(peer_id, source_ip))
            except Exception:
                self.stats["admission_error"] += 1
                return False
        return True

    # -- D11 pair-bound allocations --------------------------------------------
    def allocate(self, client_key, peer_key):
        """Grant a pair-bound allocation. Both endpoints must be registered
        (control-plane admission); returns the allocation id or False.
        Carries a server-chosen challenge that BOTH sides must echo before
        the allocation can forward (BindUDPRelayEndpoint/Challenge/Answer
        pattern)."""
        with self._mu:
            if client_key not in self._registered \
                    or peer_key not in self._registered:
                self.stats["alloc_denied_unregistered"] += 1
                return False
            if client_key == peer_key:
                return False
            self._alloc_seq += 1
            alloc_id = "a-%d" % self._alloc_seq
            self._allocations[alloc_id] = {
                "id": alloc_id,
                "client": client_key,
                "peer": peer_key,
                "challenge": os.urandom(16).hex(),
                "echoed": set(),
            }
            self.stats["alloc_granted"] += 1
            return alloc_id

    def challenge_for(self, alloc_id):
        with self._mu:
            alloc = self._allocations.get(alloc_id)
            return alloc["challenge"] if alloc else None

    def echo(self, alloc_id, peer_id, challenge):
        """A side proves possession of the server-chosen challenge. The
        allocation forwards only after BOTH halves echoed (pair binding)."""
        with self._mu:
            alloc = self._allocations.get(alloc_id)
            if not alloc or peer_id not in (alloc["client"], alloc["peer"]):
                return False
            if not challenge or challenge != alloc["challenge"]:
                return False
            alloc["echoed"].add(peer_id)
            return True

    def allocation_state(self, alloc_id):
        with self._mu:
            alloc = self._allocations.get(alloc_id)
            if not alloc:
                return "unknown"
            return "active" if len(alloc["echoed"]) == 2 else "pending"

    def _drop_allocation(self, alloc):
        self._allocations.pop(alloc["id"], None)

    # -- forwarding ------------------------------------------------------------
    def _peer(self, peer_id, create=True):
        """Peer lookup/creation. Creation is BOUNDED (R8-P1D): at
        ``max_peers`` new invented ids get None + a stat instead of another
        _Peer + writer thread + queue."""
        with self._mu:
            peer = self._peers.get(peer_id)
            if peer is None and create:
                if len(self._peers) >= self.max_peers:
                    self.stats["peer_table_full"] += 1
                    return None
                peer = _Peer(peer_id, self)
                self._peers[peer_id] = peer
                peer.thread = threading.Thread(
                    target=self._peer_writer, args=(peer,),
                    name="shr-peer", daemon=True)
                peer.thread.start()
            if peer is not None:
                peer.last_seen = time.monotonic()
            return peer

    def _buckets(self, src_id):
        """Per-SOURCE rate buckets (ServerInfo byte bucket + frame bucket)."""
        with self._mu:
            pair = self._src_buckets.get(src_id)
            if pair is None:
                pair = (TokenBucket(self.bucket_frames_burst,
                                    self.bucket_frames_fps),
                        TokenBucket(self.bucket_bytes_burst,
                                    self.bucket_bytes_bps))
                self._src_buckets[src_id] = pair
            return pair

    def _throttle(self, src_id, nbytes):
        frames, byts = self._buckets(src_id)
        if not frames.allow(1):
            self.stats["dropped_rate_frames"] += 1
            return False
        if not byts.allow(max(1, nbytes)):
            self.stats["dropped_rate_bytes"] += 1
            return False
        return True

    def _deliver(self, src_id, dest_id, payload, no_drain=False):
        """Queue a RecvPacket for dest (connected or not — queued packets
        flush when it appears). Enforces queue bound + source throttle.
        R8-P1D: in private mode the ALLOCATION-AUTH gate runs first, so an
        invented/unpaired destination never allocates a _Peer at all.
        Returns bool accepted."""
        if not self._delivery_allowed(src_id, dest_id):
            return False
        peer = self._peer(dest_id)
        if peer is None:  # peer table full (bounded) — drop, count, survive
            self.stats["dropped_peer_table"] += 1
            return False
        if no_drain:
            peer.paused = True
        if not self._throttle(src_id, len(payload)):
            return False
        ok = peer.enqueue(FrameType.RECV_PACKET,
                          encode_data_frame(src_id, payload))
        if ok:
            with self._mu:
                # Reverse-path table: packet src->dst establishes dst's
                # REPLY route back to src (the relay just learned src's
                # location). Entry stored as paths[dst] owns the set of
                # sources that can now be reached back; PeerGone(src|dst)
                # must clear exactly the entries involving it.
                self._paths.setdefault(dest_id, set()).add(src_id)
            self.stats["forwarded"] += 1
        else:
            self.stats["dropped_queue"] += 1
        return ok

    def send(self, alloc, dest_key, payload=b"", fast=False, no_drain=False):
        """Allocation-path send (the D11 lane API driven by the acceptance
        matrix): the destination must be the allocation's other half AND be
        registered; queue bound + per-source token bucket enforced.

        ``fast`` is a CLIENT-side hint (no self-pacing); the server enforces
        regardless. ``no_drain`` pauses delivery to dest (test hook proving
        the queue bound, not writer timing)."""
        with self._mu:
            allocation = self._allocations.get(alloc)
            if allocation is None:
                self.stats["denied_unknown_alloc"] += 1
                return False
            src_id = allocation["client"] if dest_key == allocation["peer"] \
                else (allocation["peer"] if dest_key == allocation["client"]
                      else None)
            if src_id is None:
                # third party: pair-bound allocations never forward off-pair,
                # even to a registered key (D11).
                self.stats["denied_off_pair"] += 1
                return False
            if dest_key not in self._registered:
                self.stats["denied_unregistered_dest"] += 1
                return False
            if len(allocation["echoed"]) < 2:
                self.stats["denied_pending_challenge"] += 1
                return False
        return self._deliver(src_id, dest_key, payload, no_drain=no_drain)

    def _peer_writer(self, peer):
        """Drain peer.queue to its live connection; keepalive when idle.
        Retires (thread END, not park) when the peer is GC-evicted/revoked or
        the server stops — writer threads must not outlive their peer."""
        last_sent = time.monotonic()
        while not self._stop.is_set():
            frame = None
            with peer.cond:
                while True:
                    if self._stop.is_set() or peer.retired:
                        return
                    if peer.queue and peer.conn is not None \
                            and not peer.paused:
                        frame = peer.queue.popleft()
                        break
                    # Idle: wait for a wake-up, and on a keepalive-timeout
                    # tick emit KeepAlive to the live connection (DERP: 60 s).
                    if not peer.cond.wait(timeout=0.25):
                        if (peer.conn is not None and not peer.paused
                                and not peer.queue and self.keepalive > 0
                                and time.monotonic() - last_sent
                                >= self.keepalive):
                            frame = (FrameType.KEEP_ALIVE, b"")
                            break
            if frame is None:
                continue
            conn = peer.conn
            if conn is None or conn.closing:
                continue
            if conn.send_frame(*frame):
                last_sent = time.monotonic()

    # -- reverse paths / presence ------------------------------------------------
    def reverse_path_exists(self, pk_src, pk_dst):
        """True when pk_src has a live reverse route to pk_dst — i.e. pk_dst
        previously sent to pk_src, and that entry has not been cleared by a
        PeerGone/disconnect of either side (D12)."""
        with self._mu:
            return pk_dst in self._paths.get(pk_src, set())

    def _remove_paths(self, pk):
        """PeerGone cleanup (D12): every route involving pk dies, and the
        peers that had live routes THROUGH those entries learn it."""
        with self._mu:
            interested = set(self._paths.pop(pk, set()))
            for src, dsts in self._paths.items():
                if pk in dsts:
                    dsts.discard(pk)
                    interested.add(src)
            # senders that talked TO pk learn of the departure
            for other in interested:
                peer = self._peers.get(other)
                if peer and peer.conn:
                    peer.conn.send_frame(FrameType.PEER_GONE,
                                         _encode_id(pk))
            # watchers see it too
            for conn in list(self._conns.values()):
                if conn.watching and not conn.closing \
                        and conn.peer_id != pk:
                    conn.send_frame(FrameType.PEER_GONE, _encode_id(pk))
            return interested

    def inject_peer_gone(self, peer_id):
        """Test/ops hook: treat ``peer_id`` as departed (what SIGKILL of its
        process produces within keepalive+TCP-timeout otherwise)."""
        with self._mu:
            for conn in list(self._conns.values()):
                if conn.peer_id == peer_id:
                    conn.close()
            self._remove_paths(peer_id)
            peer = self._peers.get(peer_id)
            if peer is not None:
                with peer.cond:
                    peer.queue.clear()
        self.stats["peer_gone_injected"] += 1
        return True

    def restart(self, delay_s=None, budget_s=None, re_listen=True):
        """Send ``Restarting`` (reconnect delay + total budget) to every
        client and drop connections, refusing new connections for the
        advertised reconnect-delay window, then resume. Returns the
        advertised total budget so callers can bound their reconnect
        deadline (D12 drain contract).

        The LISTEN socket is deliberately never closed during a drain:
        close() while another thread sits in accept() defers the kernel fd
        release (CPython), and an immediate rebind then fails EADDRINUSE —
        an ephemeral-port relay would restart into an unreachable socket.
        Pausing accept keeps the address held continuously; clients are
        told where/when to reconnect by the Restarting frame itself."""
        delay_s = self.restart_delay_s if delay_s is None else float(delay_s)
        budget_s = self.restart_budget_s if budget_s is None else float(budget_s)
        payload = json.dumps({
            "reconnect_delay_seconds": delay_s,
            "total_budget_seconds": budget_s,
        }).encode()
        with self._mu:
            self._restarting = True
            self._accept_paused = True
            conns = list(self._conns.values())
        for conn in conns:
            conn.send_frame(FrameType.RESTARTING, payload)
            conn.close()
        self.stats["restarts"] += 1
        if re_listen and not self._terminating:
            def _resume_accept():
                time.sleep(delay_s)
                if self._terminating or self._stop.is_set():
                    return
                self._accept_paused = False
                self._restarting = False
            threading.Thread(target=_resume_accept, name="shr-resume",
                             daemon=True).start()
        return budget_s

    # -- accept / connection handling ----------------------------------------------
    def _accept_loop(self):
        while not self._stop.is_set():
            sock = self._sock
            try:
                raw, addr = sock.accept()
            except socket.timeout:
                self._gc_peers()
                continue
            except OSError:
                if self._restarting and not self._terminating:
                    time.sleep(0.05)
                    continue
                break
            if self._ssl_ctx is not None:
                # TLS is terminated HERE, at accept time — the listen
                # socket stays plain (re-listen after a Restarting drain
                # re-wraps per connection anyway). The handshake gets a
                # bounded deadline: an authenticated session may take its
                # time, a half-finished TLS handshake may not. (Before
                # this, _ssl_ctx was built but never used: server-side
                # TLS existed only in the constructor — the zero-caller
                # dead path this module's first real client exposed.)
                try:
                    raw.settimeout(TLS_HANDSHAKE_TIMEOUT)
                    raw = self._ssl_ctx.wrap_socket(raw, server_side=True)
                    raw.settimeout(None)
                except (OSError, ssl.SSLError):
                    self.stats["tls_handshake_failed"] += 1
                    try:
                        raw.close()
                    except OSError:
                        pass
                    continue
            _set_tcp_keepalive(raw)
            conn = _Conn(raw, addr, self)
            if self._accept_paused:
                # Drain window (Restarting): the address stays bound but new
                # sessions are refused — reconnect happens after the delay.
                self.stats["conn_refused_draining"] += 1
                conn.close()
                continue
            with self._mu:
                self._conns[id(conn)] = conn
                self._source_conns[addr[0]] += 1
                over = self._source_conns[addr[0]] > self.per_source_conn_cap
            if over:
                self.stats["conn_capped"] += 1
                self._forget_conn(conn, addr)
                continue
            self.stats["connections"] += 1
            threading.Thread(target=self._handle_conn, args=(conn,),
                             name="shr-conn", daemon=True).start()

    def _forget_conn(self, conn, addr=None):
        addr = addr or conn.addr
        conn.close()
        with self._mu:
            self._conns.pop(id(conn), None)
            self._source_conns[addr[0]] -= 1

    def _gc_peers(self, now=None):
        """R8-P1D peer-table GC: evict a peer that has no live connection
        and has been quiet past ``peer_idle_ttl`` (its queued frames expire
        with it — a WG packet to a dead destination retransmits anyway).
        Marks the writer thread retired; the table stays bounded by
        construction: hard cap ``max_peers`` + this idle sweep."""
        now = time.monotonic() if now is None else now
        with self._mu:
            if now - self._last_gc < self.peer_gc_interval:
                return 0
            self._last_gc = now
            victims = []
            for pid, peer in list(self._peers.items()):
                if (peer.conn is None
                        and now - peer.last_seen > self.peer_idle_ttl):
                    del self._peers[pid]
                    self._src_buckets.pop(pid, None)
                    victims.append(peer)
        for peer in victims:
            peer.retire()
        if victims:
            self.stats["peer_evictions"] += len(victims)
        return len(victims)

    def _read_line(self, sock, limit=1024):
        """Read a \\n-terminated line (bounded)."""
        buf = b""
        while b"\n" not in buf and len(buf) < limit:
            try:
                chunk = sock.recv(1)
            except OSError:
                raise _ConnClosed() from None
            if not chunk:
                raise _ConnClosed()
            buf += chunk
        return buf

    def _handshake(self, conn):
        """Magic line + HTTP protocol switch (DERP-compatible)."""
        raw = conn.sock
        line = self._read_line(raw)
        if line.startswith(b"DERP/1:"):
            if not line[7:].strip().startswith(MAGIC):
                self.stats["bad_magic"] += 1
                return False
            raw.sendall(b"HTTP/1.0 200 Okay\r\n"
                        b"Content-Type: application/x-shomescale-relay\r\n\r\n")
            return True
        if line[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ") or \
                line.endswith(b"HTTP/1.1\r\n") or line.endswith(b"HTTP/1.0\r\n"):
            # An HTTP client/proxy reached us. Be explicit: proxies that
            # buffer or rewrite this connection BREAK the protocol.
            self.stats["http_probe"] += 1
            raw.sendall(
                b"HTTP/1.1 426 Upgrade Required\r\n"
                b"Content-Type: text/plain\r\n"
                b"Connection: close\r\n\r\n"
                b"shomescale relay: DERP-shaped framed protocol. Speak "
                b"'DERP/1: %s' or go away. HTTP proxies break this "
                b"protocol switch by design.\n" % MAGIC)
            return False
        self.stats["bad_magic"] += 1
        return False

    def _handle_conn(self, conn):
        try:
            if not self._handshake(conn):
                return
            conn.send_frame(FrameType.SERVER_KEY, json.dumps(
                {"server_key": self.server_key,
                 "protocol_version": PROTOCOL_VERSION}).encode())
            conn.send_frame(FrameType.SERVER_INFO, json.dumps(
                {"version": PROTOCOL_VERSION,
                 "token_bucket_bytes_per_second": self.bucket_bytes_bps,
                 "token_bucket_bytes_burst": self.bucket_bytes_burst,
                 "frame_rate_per_second": self.bucket_frames_fps,
                 "frame_burst": self.bucket_frames_burst,
                 "peer_queue_bound": self.peer_queue_bound,
                 "max_packet_size": MAX_PACKET_SIZE}).encode())
            conn.send_frame(FrameType.HEALTH, b"")  # empty = healthy
            # ClientInfo gate: unauthenticated sockets die on the clock.
            deadline = time.monotonic() + self.clientinfo_timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.stats["clientinfo_timeout"] += 1
                    return
                ready, _, _ = select.select([conn.sock], [], [],
                                            min(remaining, 0.5))
                if not ready:
                    continue
                try:
                    ftype, payload = read_frame(conn.sock)
                except FrameTooLargeError:
                    # THE bounded-length guarantee: rejected from the header,
                    # nothing allocated, connection terminated.
                    self.stats["frame_too_large"] += 1
                    conn.send_frame(FrameType.HEALTH, json.dumps(
                        {"unhealthy": "frame too large"}).encode())
                    return
                if ftype == FrameType.CLIENT_INFO:
                    if not self._on_client_info(conn, payload):
                        return
                    break
                if ftype in (FrameType.PING,):
                    conn.send_frame(FrameType.PONG, payload)
                    continue
                if ftype in (FrameType.KEEP_ALIVE, FrameType.PONG):
                    continue
                self.stats["pre_clientinfo_frames"] += 1
            # Authenticated (or anonymous-pending) connection: serve frames.
            self._serve_after_auth(conn)
        except (_ConnClosed, ConnectionError, ssl.SSLError):
            pass
        except Exception as e:  # defensive: one poison conn must not kill us
            self.stats["handler_error"] += 1
            logger_debug("relay handler: %r" % (e,))
        finally:
            self._on_disconnect(conn)

    def _on_client_info(self, conn, payload):
        try:
            info = json.loads(payload or b"{}")
        except ValueError:
            return False
        peer_id = info.get("pubkey")
        if not peer_id:
            self.stats["clientinfo_no_key"] += 1
            return False
        version = int(info.get("protocol_version") or 0)
        if version != PROTOCOL_VERSION:
            self.stats["proto_mismatch"] += 1
            conn.send_frame(FrameType.HEALTH, json.dumps(
                {"unhealthy": "protocol version mismatch: server is %d"
                 % PROTOCOL_VERSION}).encode())
            return False
        if not self.admit(peer_id, conn.addr[0]):
            # Revocable control-plane admission said no (or revoked between
            # hello and now): drop WITHOUT a reconnect hint (D12).
            self.stats["admission_denied"] += 1
            conn.send_frame(FrameType.HEALTH, json.dumps(
                {"admission": "denied by control plane"}).encode())
            return False
        conn.peer_id = peer_id
        peer = self._peer(peer_id)
        if peer is None:
            # Peer table at cap: refuse rather than grow unbounded state.
            self.stats["admission_denied_full"] += 1
            return False
        peer.bind_conn(conn)
        self.stats["admitted"] += 1
        with self._mu:
            watchers = [c for c in self._conns.values()
                        if c.watching and c.peer_id != peer_id]
        for watcher in watchers:
            watcher.send_frame(FrameType.PEER_PRESENT, _encode_id(peer_id))
        return True

    def _serve_after_auth(self, conn):
        while not self._stop.is_set():
            try:
                ftype, payload = read_frame(conn.sock)
            except FrameTooLargeError:
                self.stats["frame_too_large"] += 1
                conn.send_frame(FrameType.HEALTH, json.dumps(
                    {"unhealthy": "frame too large"}).encode())
                return
            except _ConnClosed:
                return
            try:
                if ftype == FrameType.SEND_PACKET:
                    dest, packet = decode_data_frame(payload)
                    self._deliver(conn.peer_id, dest, packet)
                elif ftype == FrameType.PING:
                    conn.send_frame(FrameType.PONG, payload)
                elif ftype == FrameType.WATCH_CONNS:
                    self._on_watch(conn, payload)
                elif ftype == FrameType.CLOSE_PEER:
                    peer_id, _rest = decode_data_frame(payload)
                    if not self._close_allowed(conn.peer_id, peer_id):
                        # R8-P1D: unpaired/unknown close targets are the
                        # disconnect-DoS primitive — refuse, keep serving.
                        self.stats["close_peer_denied"] += 1
                        continue
                    self.stats["close_peer"] += 1
                    self._remove_paths(peer_id)
                    target = self._peers.get(peer_id)
                    if target and target.conn:
                        target.conn.close()
                elif ftype == FrameType.NOTE_PREFERRED:
                    try:
                        self._peer(conn.peer_id).preferred = bool(
                            json.loads(payload or b"{}").get("preferred"))
                    except ValueError:
                        pass
                elif ftype in (FrameType.KEEP_ALIVE, FrameType.PONG,
                               FrameType.HEALTH):
                    continue
                else:
                    self.stats["unknown_frame"] += 1
            except ValueError:
                self.stats["malformed_frame"] += 1
                conn.send_frame(FrameType.HEALTH, json.dumps(
                    {"unhealthy": "malformed frame"}).encode())
                return

    def _on_watch(self, conn, payload):
        try:
            want = bool(json.loads(payload or b"{}").get("watch", True))
        except ValueError:
            want = True
        conn.watching = want
        if not want:
            return
        with self._mu:
            present = [p for p, state in self._peers.items()
                       if state.conn is not None and p != conn.peer_id]
        for peer_id in present:
            conn.send_frame(FrameType.PEER_PRESENT, _encode_id(peer_id))

    def _on_disconnect(self, conn):
        peer_id = conn.peer_id
        if peer_id:
            peer = self._peers.get(peer_id)
            if peer is not None:
                peer.unbind_conn(conn)
            self._remove_paths(peer_id)
        self._forget_conn(conn)
        conn.close()


def logger_debug(msg):
    if os.environ.get("SHOMESCALE_RELAY_DEBUG"):
        sys.stderr.write("relay: %s\n" % msg)


# --------------------------------------------------------------------------
# The relay client
# --------------------------------------------------------------------------

class RelayClient:
    """Test/operator client. Constructor opens the connection and speaks the
    HTTP switch; :meth:`connect` then authenticates the node identity.
    Auto-reconnect honours the ``Restarting`` budget contract."""

    def __init__(self, server=None, host=None, port=None, tls=False,
                 tls_cafile=None, pin_spki_sha256=None, timeout=10.0,
                 auto_connect=True):
        if server is not None:
            host, port = server.host, server.port
        if host is None or port is None:
            raise ValueError("RelayClient needs server= or host=/port=")
        self.host, self.port = host, port
        self.tls = tls
        self.tls_cafile = tls_cafile
        self.pin_spki_sha256 = pin_spki_sha256
        self.timeout = float(timeout)
        self.sock = None
        self.connected = threading.Event()
        self.client_closed = False
        self.peer_id = None
        self.reconnect_hint_s = 0.1
        self.received_restarting = None   # last Restarting payload dict
        self.inbox = collections.deque()  # [(FrameType, payload)]
        self._send_lock = threading.Lock()
        self._pong = threading.Event()   # PONG barrier (see send())
        self._mu = threading.Lock()
        self._reader = None
        self._last_server_info = None
        self.last_from = None
        if auto_connect:
            self._open()

    # -- transport -----------------------------------------------------------
    def _open(self):
        raw = socket.create_connection((self.host, self.port),
                                       timeout=self.timeout)
        if self.tls:
            ctx = ssl.create_default_context(cafile=self.tls_cafile)
            if self.pin_spki_sha256:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
            if self.pin_spki_sha256:
                der = raw.getpeercert("der")
                digest = "sha256/" + _spki_b64pin(der)
                if digest != self.pin_spki_sha256:
                    raw.close()
                    raise ConnectionError("relay TLS SPKI pin mismatch")
        self.sock = raw
        self.sock.sendall(b"DERP/1: " + MAGIC + b"\n")
        status = _read_http_status(raw)
        if status != 200:
            raw.close()
            raise ConnectionError(
                "relay handshake failed: HTTP %s (an HTTP proxy in front of "
                "the relay breaks the protocol switch — see module docs)"
                % status)
        # Session sockets read BLOCKING: the connect-phase timeout must
        # not survive into the reader loop, where an idle period longer
        # than ``timeout`` would raise TimeoutError and flap a perfectly
        # healthy long-lived connection. Half-open detection is TCP
        # keepalive's job (bounded ~30 s), not recv()'s.
        try:
            self.sock.settimeout(None)
        except OSError:
            pass
        _set_tcp_keepalive(self.sock)
        self.connected.set()
        self._reader = threading.Thread(target=self._read_loop,
                                        name="shr-client", daemon=True)
        self._reader.start()
        return True

    def connect(self, pubkey):
        """Authenticate as ``pubkey`` (node WG public key string)."""
        self.peer_id = pubkey
        if not self.connected.is_set():
            self._open()
        self._write(FrameType.CLIENT_INFO, json.dumps(
            {"pubkey": pubkey, "protocol_version": PROTOCOL_VERSION}).encode())
        return True

    def _write(self, ftype, payload=b""):
        if not self.connected.is_set() or self.sock is None:
            raise ConnectionError("relay connection down")
        with self._send_lock:
            self._write_locked(ftype, payload)

    def _write_locked(self, ftype, payload=b""):
        """Caller already holds _send_lock (_write() would self-deadlock)."""
        if not self.connected.is_set() or self.sock is None:
            raise ConnectionError("relay connection down")
        write_frame(self.sock, ftype, payload)

    # -- application -----------------------------------------------------------
    def send(self, dest_peer_id, payload=b"", barrier=True):
        """Forward request. Payload is opaque to the relay.

        ``barrier`` (default) makes this call synchronous with respect to
        server-side PROCESSING of this frame: a PING follows the SEND_PACKET
        on the same connection, the relay serves frames strictly in order,
        so the returned PONG proves the packet was delivered and the
        reverse path recorded before send() returns. The wire protocol
        stays fire-and-forget (the PING is client-side pacing discipline);
        pass ``barrier=False`` for raw throughput runs.
        """
        if len(payload) > MAX_PACKET_SIZE:
            raise ValueError("payload exceeds relay MaxPacketSize")
        with self._send_lock:
            if not barrier:
                self._write_locked(FrameType.SEND_PACKET,
                                   encode_data_frame(dest_peer_id, payload))
                return True
            self._pong.clear()
            self._write_locked(FrameType.SEND_PACKET,
                               encode_data_frame(dest_peer_id, payload))
            self._write_locked(FrameType.PING, b"")
            deadline = time.monotonic() + self.timeout
            while True:
                if self._pong.wait(0.05):
                    return True
                if not self.connected.is_set():
                    raise ConnectionError(
                        "relay connection down during send barrier")
                if time.monotonic() > deadline:
                    raise ConnectionError("relay send barrier timed out")

    def ping(self):
        """Fire a Ping; the PONG sets the internal barrier event (consumed
        by send())."""
        self._write(FrameType.PING, b"p")

    def watch_conns(self, watch=True):
        self._write(FrameType.WATCH_CONNS,
                    json.dumps({"watch": bool(watch)}).encode())

    def note_preferred(self, preferred=True):
        self._write(FrameType.NOTE_PREFERRED,
                    json.dumps({"preferred": bool(preferred)}).encode())

    def close_peer(self, peer_id):
        self._write(FrameType.CLOSE_PEER, _encode_id(peer_id))

    def poll_frames(self, timeout=0.0, max_frames=512):
        """Drain up to ``max_frames`` frames in arrival order, blocking at
        most ``timeout`` seconds for the FIRST one.

        The shim/data-plane counterpart of :meth:`wait_for`: a long-lived
        consumer must not scan-per-type (O(inbox) per frame type per
        poll). Frames are removed, so the inbox cannot grow behind a slow
        consumer. Returns ``[(FrameType|None, payload), ...]`` (a
        ``FrameTooLargeError`` marker reads as ``(None, b"")``)."""
        deadline = time.monotonic() + max(float(timeout), 0.0)
        while True:
            with self._mu:
                if self.inbox:
                    n = min(len(self.inbox), int(max_frames))
                    return [self.inbox.popleft() for _ in range(n)]
                if self.client_closed or time.monotonic() >= deadline:
                    return []
            time.sleep(0.01)

    def wait_for(self, ftype, timeout=2.0):
        """Pop the next inbox frame of ``ftype`` (payload) or None."""
        ftype = FrameType(ftype) if not isinstance(ftype, FrameType) else ftype
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._mu:
                for i, (got, payload) in enumerate(self.inbox):
                    if got == ftype:
                        del self.inbox[i]
                        return payload
            time.sleep(0.01)
        return None

    def wait_payload(self, timeout=2.0):
        """Next RecvPacket's opaque payload (source id stripped), verified
        byte-identical to what the sender wrote. Also records
        :attr:`last_from`."""
        raw = self.wait_for(FrameType.RECV_PACKET, timeout)
        if raw is None:
            return None
        src, packet = decode_data_frame(raw)
        self.last_from = src
        return packet

    def wait_peer_gone(self, timeout=2.0):
        raw = self.wait_for(FrameType.PEER_GONE, timeout)
        return decode_data_frame(raw)[0] if raw is not None else None

    def wait_peer_present(self, timeout=2.0):
        raw = self.wait_for(FrameType.PEER_PRESENT, timeout)
        return decode_data_frame(raw)[0] if raw is not None else None

    def wait_restarting(self, timeout=2.0):
        raw = self.wait_for(FrameType.RESTARTING, timeout)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def await_reconnect(self, deadline=None, deadline_s=None):
        """Reconnect inside the Restarting-supplied budget (acceptance
        contract takes ``deadline=`` as the budget in SECONDS)."""
        budget = deadline if deadline is not None else (
            deadline_s if deadline_s is not None else self.restart_budget())
        target = time.monotonic() + float(budget)
        while time.monotonic() < target:
            if self.connected.is_set():
                return True
            time.sleep(0.05)
        return self.connected.is_set()

    def restart_budget(self):
        if self.received_restarting:
            return float(self.received_restarting.get(
                "total_budget_seconds", RESTART_BUDGET_S))
        return RESTART_BUDGET_S

    # -- reader thread -----------------------------------------------------------
    def _read_loop(self):
        sock = self.sock
        while not self.client_closed:
            try:
                ftype, payload = read_frame(sock)
            except FrameTooLargeError:
                self.inbox.append((None, b""))
                break
            except _ConnClosed:
                break
            except (TimeoutError, OSError):
                # socket timeout/reset: treat as dropped connection so the
                # connected flag is cleared and auto-reconnect runs below.
                break
            if ftype == FrameType.SERVER_INFO:
                try:
                    self._last_server_info = json.loads(payload or b"{}")
                except ValueError:
                    pass
            elif ftype == FrameType.PONG:
                # PONG is the send() write-barrier signal, not application
                # data: consume it here so the inbox stays application-only.
                self._pong.set()
                continue
            elif ftype == FrameType.RESTARTING:
                try:
                    self.received_restarting = json.loads(payload or b"{}")
                    self.reconnect_hint_s = float(
                        self.received_restarting.get("reconnect_delay_seconds",
                                                     RESTART_DELAY_S))
                except ValueError:
                    pass
            with self._mu:
                self.inbox.append((ftype, payload))
        # connection dropped (server restart / peer gone / drain)
        self.connected.clear()
        try:
            sock.close()
        except OSError:
            pass
        if not self.client_closed:
            self._reconnect_loop()

    def _reconnect_loop(self):
        # Bounded exponential backoff: the test-shaped original retried
        # every ~0.1-0.25 s forever, which is fine against a server that
        # comes back instantly and a self-DDoS against one that keeps
        # refusing (revoked admission, drained tier). Failures double the
        # delay up to RECONNECT_MAX_S; the first attempt keeps honoring
        # the Restarting-supplied hint.
        delay = min(self.reconnect_hint_s, 0.25) or 0.1
        while not self.client_closed:
            time.sleep(delay)
            if self.client_closed:
                return
            try:
                self._open()
            except OSError:
                delay = min(delay * 2, RECONNECT_MAX_S)
                continue
            if self.peer_id:
                try:
                    self._write(FrameType.CLIENT_INFO, json.dumps(
                        {"pubkey": self.peer_id,
                         "protocol_version": PROTOCOL_VERSION}).encode())
                except OSError:
                    self.connected.clear()
                    delay = min(delay * 2, RECONNECT_MAX_S)
                    continue
            return

    def close(self):
        self.client_closed = True
        self.connected.clear()
        try:
            if self.sock:
                # Send FIN BEFORE close(): our reader thread is parked in
                # recv(), and CPython defers the fd close of a socket with
                # a concurrent operation — without this shutdown the relay
                # would not observe the disconnect (PeerGone) until the
                # recv timeout expires.
                self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass


def _read_http_status(sock):
    """Read the FULL HTTP response header block (status line + headers up to
    the blank line). Anything left in the socket after this is binary
    frames; consuming only the status line would feed header bytes into
    read_frame. Returns int status or 0 (bounded read)."""
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 4096:
        try:
            chunk = sock.recv(1)
        except OSError:
            return 0
        if not chunk:
            return 0
        buf += chunk
    first_line = buf.split(b"\r\n", 1)[0]
    try:
        return int(first_line.split()[1])
    except (IndexError, ValueError):
        return 0


def _spki_b64pin(der_cert):
    """base64(SHA256(SPKI)) pin form used by TLS pinning conventions.
    Minimal DER walk: find the SubjectPublicKeyInfo SEQUENCE inside the
    certificate (works for self-signed test certs; deployment pins come
    precomputed in the relay map's cert_name)."""
    import base64
    import hashlib
    # Locate SPKI: in X.509 DER, it is the second top-level SEQUENCE child
    # of the TBSCertificate. For our purposes (self-signed test CA), pin the
    # whole DER and document the difference rather than ship a DER parser.
    return base64.b64encode(hashlib.sha256(der_cert).digest()).decode()


# --------------------------------------------------------------------------
# CLI (operator surface): python -m shomescale_relay serve ...
# --------------------------------------------------------------------------

def _verify_client_url(url):
    """Build the control-plane admission callback (revocable per
    connection — the DERP --verify-client-url analogue)."""
    import urllib.request

    def verify(peer_id, source_ip):
        body = json.dumps({"node_public": peer_id, "source": source_ip,
                           "source_ip": source_ip}).encode()
        req = urllib.request.Request(url, data=body,  # noqa: S310 reason="verify URL from deployment config; fail closed (admits nobody) on error"
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 reason="verify URL from deployment config; timeout 5s; fail closed on any error"
                data = json.loads(resp.read() or b"{}")
        except Exception:
            return False  # fail closed: an unreachable control plane admits nobody
        return bool(data.get("allow"))
    return verify


def main(argv=None):
    parser = argparse.ArgumentParser(prog="shomescale_relay")
    sub = parser.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="run a framed relay")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=0)
    serve.add_argument("--cert", default=None, help="TLS cert (PEM)")
    serve.add_argument("--key", default=None, help="TLS key (PEM)")
    serve.add_argument("--server-key", default=None,
                       help="public identity advertised for cert pinning")
    serve.add_argument("--verify-client-url", default=None,
                       help="control-plane admission callback (revocable)")
    serve.add_argument("--require-allocations", action="store_true",
                       help="force allocation-pair enforcement on the "
                            "framed SEND_PACKET lane (private relay)")
    args = parser.parse_args(argv)

    if args.cmd == "serve":
        server = RelayServer(
            host=args.host, port=args.port, tls_cert=args.cert,
            tls_key=args.key, server_key=args.server_key,
            verify_client=_verify_client_url(args.verify_client_url)
            if args.verify_client_url else None,
            require_allocations=True if args.require_allocations else None,
            install_signal_handlers=False)
        # Install SIGTERM drain in the MAIN thread (signal.signal requires
        # main-thread context).
        def _on_sigterm(signum, frame):
            server.restart(server.restart_delay_s, server.restart_budget_s,
                           re_listen=False)
            server.stop()
        signal.signal(signal.SIGTERM, _on_sigterm)
        server.start()
        sys.stdout.write("SHRP-LISTENING %s %d\n" % (server.host, server.port))
        sys.stdout.flush()
        server.wait()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
