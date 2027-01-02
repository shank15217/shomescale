"""TLS relay (dev shorthand 'Option C') — node-side shim + ladder bridge.

``shomescale_relay`` ships the framed TLS relay core: DERP-shaped binary
frames over TLS/TCP 443 with a ``DERP/1:`` protocol switch — the ADR
option-C dataplane for networks that drop every UDP except DNS
(Berkeley-WiFi class), where the UDP relay (RELAY_UDP) simply cannot
exist. The server side was complete since R8; this module is the client
dataplane the ladder was waiting for:

* ``RelayCBridge`` owns ONE ``shomescale_relay.RelayClient`` (TLS,
  optional certificate pin) plus a LOOPBACK INJECTION UDP socket per
  provisioned peer. The ladder's RELAY_TLS endpoint for a peer is that
  peer's injection port (``127.0.0.1:<port>``) — the exact R6.2c lesson
  from option B: ``client_wireguard.generate_conf`` applies an aim
  verbatim, and only the shim socket speaks the framing, so wg0 must be
  pointed at the shim, never at the relay's own address.
* Data plane: a datagram that arrives on a peer's injection socket is
  wrapped in a ``SendPacket(dest_pubkey_string, payload)`` frame on the
  shared TLS connection; a ``RecvPacket(src, payload)`` frame is written
  back out of that peer's injection socket toward the address the local
  WG kernel last used. Payloads are opaque WG ciphertext end-to-end;
  the relay sees framing + public-key routing hints only.
* A peer joins the rung when the control plane provisioned the pair
  (netmap field ``relay_tls_alloc`` — the option-C mirror of
  ``relay_b_vni``, minted only for two capable, mutually visible nodes)
  AND this node's relay connection is live. A revoked pair or a dropped
  relay connection makes the candidate vanish, and the ladder's
  ``sync``/``_retier`` demotes — the same "recheck IS the bridge report"
  demotion model as option B.

Auth note (the option-B bind-challenge mapped to TLS): option B proves
bind possession with a per-bind challenge/answer over UDP because a UDP
source address is spoofable. A TLS connection cannot be set up without
completing a handshake from a real address, and the node's identity is
authenticated at ``ClientInfo`` time against the revocable directory
table (``shomescale_relayc_cp.RelayCControlPlane.admit``). There is
therefore no client-side challenge fetch and no second RPC: admission +
pair allocation are the authority, revocation closes live connections
instantly.

Failure direction (fail-closed, same contract as option B): garbage in
the netmap field is refused without disturbing a live bridge; no
endpoint from any source (netmap > config > last-known-good cache)
means no bridge and no rung; TLS pin mismatch kills the connection
(no silent TOFU downgrade); the bridge never listens on a routable
address — injection sockets are loopback-only, the underlay is outbound
TCP only.
"""

import base64
import binascii
import collections
import json
import logging
import os
import selectors
import socket
import tempfile
import threading
import time
from typing import Callable, Dict, Optional, Tuple

import shomescale_relay as relay
from client_relayb import valid_relay_endpoint
from shomescale_relay import FrameType

logger = logging.getLogger("shomescale-relayc-bridge")

#: How often the pump proves the TLS connection is still alive (a dead
#: half-open TCP must be detected far inside the ladder's relay-rung
#: demote window, not at the kernel's TCP timeout).
KEEPALIVE_PING_S = 30.0

#: Minimum spacing between bridge build retries after a failure — the
#: daemon re-observes the netmap every peer tick; a downed relay must
#: not turn every tick into a TCP connect.
RETRY_BACKOFF_S = 15.0

#: Per-datagram read bound on injection sockets. WG frames are <= 1500 B;
#: the bound only bounds a hostile local sender on loopback.
MAX_DATAGRAM = 64 * 1024


def valid_pin(value) -> Optional[str]:
    """Canonical ``sha256/<base64>`` certificate pin or None. Deliberately
    lax about the base64 (the TLS layer fail-closes on a mismatch);
    strict about the shape that must never carry whitespace/controls —
    this string rides the netmap like the endpoint does."""
    if not isinstance(value, str):
        return None
    pin = value.strip()
    if not pin.startswith("sha256/") or len(pin) > 80:
        return None
    if any(c.isspace() or c < "\x20" for c in pin):
        return None
    return pin


# ---------------------------------------------------------------------------
# last-known-good cache (endpoint + pin travel together)
# ---------------------------------------------------------------------------

RELAYC_CACHE_FILE = "relayc_endpoint.json"


def load_cached_pair(cache_path: str) -> Optional[Tuple[str, Optional[str]]]:
    try:
        with open(cache_path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    ep = valid_relay_endpoint(data.get("endpoint"))
    if ep is None:
        if data != {}:
            logger.warning("relay_tls cache entry unusable, ignored: %r",
                           cache_path)
        return None
    return ep, valid_pin(data.get("pin"))


def save_cached_pair(cache_path: str, endpoint: str,
                     pin: Optional[str]) -> None:
    """Atomic (mkstemp + os.replace + chmod 0600, G7) last-known-good."""
    tmp = None
    try:
        d = os.path.dirname(cache_path) or "."
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".relayc_ep.",
                                   suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            json.dump({"version": 1, "endpoint": endpoint, "pin": pin}, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, cache_path)
        tmp = None
    except OSError as e:
        logger.warning("relay_tls cache write failed (%s): %s", cache_path, e)
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Bridge: RelayClient + per-peer loopback injection sockets
# ---------------------------------------------------------------------------

class RelayCBridge:
    """Owns the TLS relay connection for one node; reports provisioned
    peers' injection endpoints to the ladder.

    ``own_pub`` is the node's directory base64 WireGuard pubkey string —
    the relay wire identity (see shomescale_relayc_cp module docstring).
    The connection is opened (and authenticated) during construction;
    a failure raises, and the caller (RelayCService) retries behind a
    backoff — an unreachable relay simply means no RELAY_TLS rung.
    """

    def __init__(self, endpoint: str, own_pub: str,
                 pin: Optional[str] = None, cafile: Optional[str] = None,
                 timeout: float = 10.0, clock=time.monotonic,
                 client_factory: Optional[Callable] = None):
        ep = valid_relay_endpoint(endpoint)
        if ep is None or ":" not in ep:
            raise ValueError("relay_tls endpoint missing or not host:port")
        host, port = ep.rsplit(":", 1)
        self.relay_endpoint = ep
        self.pin = valid_pin(pin)
        self.own_pub = own_pub
        self.clock = clock
        pin_note = " (pinned %s)" % self.pin if self.pin else ""
        logger.info("TLS relay connect %s%s", ep, pin_note)
        if client_factory is not None:
            self._client = client_factory()
        else:
            self._client = relay.RelayClient(
                host=host, port=int(port), tls=True, tls_cafile=cafile,
                pin_spki_sha256=self.pin, timeout=timeout)
        self._client.connect(own_pub)
        self._lock = threading.RLock()
        self._peers: Dict[str, socket.socket] = {}   # provisioned pubkey -> inject sock
        self._last_addr: Dict[str, Tuple] = {}       # pubkey -> last local WG addr
        self._present: "set[str]" = set()             # peers connected on the relay
        self._stats: "collections.Counter[str]" = collections.Counter()
        self._sel = selectors.DefaultSelector()
        self._stop = threading.Event()
        self._was_connected = False
        self._last_ping = 0.0
        self._frame_thread = threading.Thread(target=self._frame_loop,
                                              name="relayc-frames",
                                              daemon=True)
        self._sock_thread = threading.Thread(target=self._inject_loop,
                                             name="relayc-inject",
                                             daemon=True)
        # Ask for presence replay once authenticated; re-ask after every
        # reconnect (the watch flag is per-connection on the relay).
        self._safe_write(self._client.watch_conns, True)
        self._frame_thread.start()
        self._sock_thread.start()

    @classmethod
    def from_config(cls, config: dict, endpoint: Optional[str] = None,
                    pin: Optional[str] = None) -> "RelayCBridge":
        """Build from client config: ``relay_tls = {"endpoint": ...,
        "pin": ..., "cafile": ...}`` (endpoint/pin args carry the
        precedence-resolved values from RelayCService)."""
        cfg = dict(config.get("relay_tls") or {})
        endpoint = endpoint or cfg.get("endpoint")
        if not endpoint or ":" not in str(endpoint):
            raise ValueError("relay_tls.endpoint missing or not host:port")
        pub = config.get("pubkey")
        try:
            raw = base64.b64decode(str(pub), validate=True)
        except (binascii.Error, ValueError, TypeError) as e:
            raise ValueError("cannot decode own pubkey for relay_tls: %s"
                             % e) from e
        if len(raw) != 32:
            raise ValueError("relay_tls needs a 32-byte node pubkey")
        return cls(str(endpoint), str(pub),
                   pin=pin or cfg.get("pin"), cafile=cfg.get("cafile"))

    # -- provisioning ---------------------------------------------------------
    def sync_peers(self, peers) -> None:
        """Reconcile the provisioned set with the netmap: a peer joins the
        candidate pool when the control plane allocated the TLS-relay
        pair for it (field ``relay_tls_alloc``, the option-C mirror of
        ``relay_b_vni``); a peer whose provision vanished (ACL deny,
        revoke, node gone) has its injection socket CLOSED — the
        candidate disappears from ``ladder_endpoints`` and the ladder
        demotes it off RELAY_TLS (recheck-on-sync demotion)."""
        want = {}
        for p in peers:
            if p.get("relay_tls_alloc") and p.get("pubkey"):
                want[str(p["pubkey"])] = str(p.get("name") or p["pubkey"])
        with self._lock:
            for pub in set(want) - set(self._peers):
                peer_name = want.get(pub, pub)
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.bind(("127.0.0.1", 0))
                    sock.setblocking(False)
                    self._sel.register(sock, selectors.EVENT_READ, data=pub)
                    self._peers[pub] = sock
                    logger.info("relay_tls provisioned peer %s inject %s:%d",
                                peer_name, *sock.getsockname())
                except OSError as e:
                    logger.error("relay_tls inject socket for %s failed: %s",
                                 peer_name, e)
            for pub in set(self._peers) - set(want):
                self._drop_peer(pub)

    def _drop_peer(self, pub: str) -> None:
        """Caller holds _lock."""
        sock = self._peers.pop(pub, None)
        self._last_addr.pop(pub, None)
        self._present.discard(pub)
        if sock is not None:
            try:
                self._sel.unregister(sock)
            except Exception:  # noqa: S110 reason="selector may already have dropped a closed fd"
                pass
            try:
                sock.close()
            except OSError:
                pass

    def ladder_endpoints(self) -> Dict[str, str]:
        """{directory pubkey: loopback injection endpoint} for every
        PROVISIONED peer while the relay connection is live — the
        ladder's RELAY_TLS candidate map. Value is the injection port,
        NOT the relay address (R6.2c rule: generate_conf applies the aim
        verbatim and only the shim speaks the framing)."""
        out: Dict[str, str] = {}
        if not self._client.connected.is_set():
            return out
        with self._lock:
            for pub, sock in self._peers.items():
                out[pub] = "127.0.0.1:%d" % sock.getsockname()[1]
        return out

    # -- data plane -------------------------------------------------------------
    def _safe_write(self, fn, *args) -> bool:
        """One control-plane write that never raises across a reconnect
        window (the reader thread's own auto-reconnect handles recovery)."""
        try:
            fn(*args)
            return True
        except (ConnectionError, OSError):
            self._stats["write_dropped_down"] += 1
            return False

    def _frame_loop(self) -> None:
        while not self._stop.is_set():
            frames = self._client.poll_frames(timeout=0.25)
            connected = self._client.connected.is_set()
            if connected != self._was_connected:
                self._was_connected = connected
                if connected:
                    # Fresh connection (initial or auto-reconnect): the
                    # relay's watch flag died with the old socket, and
                    # presence state must be re-learned from replay.
                    with self._lock:
                        self._present.clear()
                    self._safe_write(self._client.watch_conns, True)
                    logger.info("relay_tls relay connection up (%s)",
                                self.relay_endpoint)
                else:
                    logger.warning("relay_tls relay connection down; "
                                   "RELAY_TLS rungs vanish until reconnect")
                    with self._lock:
                        self._present.clear()
            if connected and self.clock() - self._last_ping >= \
                    KEEPALIVE_PING_S:
                self._last_ping = self.clock()
                self._safe_write(self._client.ping)
            for ftype, payload in frames:
                self._dispatch(ftype, payload)

    def _dispatch(self, ftype, payload) -> None:
        if ftype == FrameType.RECV_PACKET:
            try:
                src, packet = relay.decode_data_frame(payload)
            except ValueError:
                self._stats["malformed_frames"] += 1
                return
            with self._lock:
                sock = self._peers.get(src)
                addr = self._last_addr.get(src)
            if sock is None:
                # Unknown/unprovisioned source: fail closed. The relay is
                # the authority (pair-allocated delivery), so this is a
                # paranoia counter, not an expected path.
                self._stats["recv_dropped_unknown"] += 1
                return
            if addr is None:
                # No local WG source recorded yet: WG retransmits its
                # handshake, and the first outbound packet will record it.
                self._stats["recv_dropped_no_addr"] += 1
                return
            try:
                sock.sendto(packet, addr)
                self._stats["recv_ok"] += 1
            except OSError:
                self._stats["recv_sendto_failed"] += 1
        elif ftype == FrameType.PEER_PRESENT:
            try:
                with self._lock:
                    self._present.add(relay.decode_data_frame(payload)[0])
            except ValueError:
                pass
        elif ftype == FrameType.PEER_GONE:
            try:
                with self._lock:
                    self._present.discard(relay.decode_data_frame(payload)[0])
            except ValueError:
                pass
        elif ftype == FrameType.HEALTH and payload:
            self._stats["health_reports"] += 1
            logger.warning("relay_tls relay health report: %s",
                           payload[:200])
        elif ftype == FrameType.RESTARTING:
            logger.info("relay_tls relay draining (reconnect per "
                        "Restarting budget)")
        elif ftype is None:
            self._stats["frame_too_large"] += 1
        # KEEP_ALIVE / PONG / SERVER_* / others: reader already consumed
        # what matters (PONG barrier, ServerInfo); nothing to do here.

    def _inject_loop(self) -> None:
        while not self._stop.is_set():
            try:
                events = self._sel.select(timeout=0.25)
            except (OSError, ValueError):
                return          # selector closed during teardown
            for key, _mask in events:
                try:
                    sock = key.fileobj
                    if not isinstance(sock, socket.socket):
                        continue
                    data, addr = sock.recvfrom(MAX_DATAGRAM)
                except OSError:
                    continue
                pub = key.data
                with self._lock:
                    self._last_addr[pub] = addr
                if len(data) > relay.MAX_PACKET_SIZE:
                    self._stats["send_dropped_too_large"] += 1
                    continue
                try:
                    self._client.send(pub, data, barrier=False)
                    self._stats["sent_frames"] += 1
                except (ConnectionError, OSError):
                    # Reconnect window: WG retransmits; dropping is the
                    # designed behaviour, never blocking the loop.
                    self._stats["send_dropped_down"] += 1

    # -- lifecycle -----------------------------------------------------------
    def stats(self) -> Dict[str, int]:
        with self._lock:
            out = dict(self._stats)
        out["relayc_provisioned"] = len(self._peers)
        out["relayc_present_on_relay"] = len(self._present)
        out["relayc_connected"] = int(self._client.connected.is_set())
        return out

    def close(self) -> None:
        self._stop.set()
        try:
            self._client.close()
        except Exception:  # noqa: S110 reason="teardown close is best-effort"
            pass
        with self._lock:
            for pub in list(self._peers):
                self._drop_peer(pub)
        try:
            self._sel.close()
        except Exception:  # noqa: S110 reason="selector may already be closed"
            pass
        for t in (self._frame_thread, self._sock_thread):
            t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Netmap-driven lifecycle (mirrors client_relayb.RelayBService, D4 semantics)
# ---------------------------------------------------------------------------
# The TLS relay address is DIRECTORY data: the co-located server
# advertises ``relay_tls: {"endpoint": host:port, "pin": "sha256/..."}``
# in every get_peers response. Pin and endpoint resolve through the same
# precedence chain:
#
#   netmap  >  config.relay_tls (operator override; also supplies
#              cafile and an operator pin)  >  last-known-good cache
#              (directory outage must not kill an existing relay path).
#
# The pin rides the netmap INSIDE the authenticated control channel, so
# a client that pins never relies on the relay's word about its own
# certificate; a client with no pin available falls back to normal CA
# verification (public-CA relay certs). Garbage in either field is
# refused and logged, never dialed.

class RelayCService:
    """Daemon-facing owner of the TLS-relay shim lifecycle. Inert (never
    raises) when nothing is available yet — every node constructs it
    unconditionally."""

    def __init__(self, config: dict, cache_path: Optional[str],
                 bridge_factory: Optional[Callable] = None):
        self._config = config
        self._cache_path = cache_path
        self._factory = bridge_factory or RelayCBridge.from_config
        self._lock = threading.RLock()
        self.bridge: Optional[RelayCBridge] = None
        self._endpoint: Optional[str] = None
        self._pin: Optional[str] = None
        cfg = config.get("relay_tls")
        cfg = cfg if isinstance(cfg, dict) else {}
        self._config_ep = valid_relay_endpoint(cfg.get("endpoint"))
        if cfg.get("endpoint") and self._config_ep is None:
            logger.error("relay_tls config endpoint %r is not host:port; "
                         "operator override ignored", cfg.get("endpoint"))
        self._config_pin = valid_pin(cfg.get("pin"))
        if cfg.get("pin") and self._config_pin is None:
            logger.error("relay_tls config pin %r is not sha256/<b64>; "
                         "ignored", cfg.get("pin"))
        cached = load_cached_pair(cache_path) if cache_path else None
        self._cached_ep: Optional[str] = None
        self._cached_pin: Optional[str] = None
        if cached:
            self._cached_ep, self._cached_pin = cached
        self._netmap_ep: Optional[str] = None
        self._netmap_pin: Optional[str] = None
        self._last_fail = 0.0
        self._refresh()

    # -- endpoint/pin resolution ------------------------------------------------
    def _resolve(self) -> Tuple[Optional[str], Optional[str]]:
        if self._netmap_ep:
            return self._netmap_ep, self._netmap_pin or self._config_pin
        if self._config_ep:
            return self._config_ep, self._config_pin
        return self._cached_ep, self._cached_pin

    def _refresh(self) -> None:
        """Re-resolve and reconcile the bridge. Builds on first usable
        (endpoint[,pin]), rebuilds when either changes, retries failed
        builds at most every RETRY_BACKOFF_S."""
        with self._lock:
            want_ep, want_pin = self._resolve()
            if want_ep is None:
                return
            if want_ep == self._endpoint and want_pin == self._pin \
                    and self.bridge is not None:
                return
            if self.bridge is None \
                    and time.monotonic() - self._last_fail < RETRY_BACKOFF_S:
                return
            try:
                nb = self._factory(self._config, want_ep, want_pin)
            except ValueError as e:
                logger.error("relay_tls endpoint %s unusable: %s", want_ep, e)
                self._last_fail = time.monotonic()
                return
            except Exception as e:       # connect refused, TLS/ pin fail...
                logger.warning("relay_tls bridge toward %s failed: %s "
                               "(retry in <= %ds)", want_ep, e,
                               int(RETRY_BACKOFF_S))
                self._last_fail = time.monotonic()
                return
            old, self.bridge = self.bridge, nb
            self._endpoint, self._pin = want_ep, want_pin
            if old is not None:
                logger.warning("relay_tls endpoint/pin changed: shim rebuilt")
                try:
                    old.close()
                except Exception:  # noqa: S110 reason="old bridge close is best-effort"
                    pass
            else:
                logger.info("relay_tls shim active toward %s", want_ep)

    def observe_netmap(self, field) -> None:
        """Feed the get_peers response-level ``relay_tls`` field (dict
        with ``endpoint`` and optional ``pin``). Netmap wins; invalid
        garbage is refused WITHOUT disturbing a live bridge; a missing
        field falls back through the precedence chain (directory outage =
        keep running from last-known-good — DERP offline semantics)."""
        ep = pin = None
        if isinstance(field, dict):
            ep = valid_relay_endpoint(field.get("endpoint"))
            raw_pin = field.get("pin")
            if raw_pin is not None:
                pin = valid_pin(raw_pin)
                if pin is None:
                    # A garbage pin on an authenticated channel is a bug
                    # or an attack, and silently dropping it would SILENTLY
                    # downgrade the bridge to CA verification. Refuse the
                    # whole field; a live bridge keeps running.
                    logger.warning("relay_tls netmap pin %r refused; field "
                                   "ignored (live bridge untouched)", raw_pin)
                    return
            if field.get("endpoint") and ep is None:
                logger.warning("relay_tls netmap endpoint %r refused "
                               "(not host:port)", field.get("endpoint"))
                return
        elif field is not None:
            logger.warning("relay_tls netmap field %r ignored (not a dict)",
                           field)
            return
        with self._lock:
            changed = ep != self._netmap_ep or pin != self._netmap_pin
            self._netmap_ep, self._netmap_pin = ep, pin
        if changed:
            self._refresh()
        else:
            # Same netmap data: still opportunistically retry a failed
            # build (this is the daemon's periodic tick into the service).
            with self._lock:
                if self.bridge is None and self._resolve()[0] is not None:
                    self._refresh()
        if ep and self._cache_path:
            save_cached_pair(self._cache_path, ep, pin)

    # -- daemon surface (shape-compatible with the relay-B service) ------------
    @property
    def active(self) -> bool:
        with self._lock:
            return self.bridge is not None

    @property
    def endpoint(self) -> Optional[str]:
        with self._lock:
            return self._endpoint

    def sync_peers(self, peers) -> None:
        with self._lock:
            bridge = self.bridge
        if bridge is not None:
            bridge.sync_peers(peers)

    def ladder_endpoints(self) -> Dict[str, str]:
        with self._lock:
            bridge = self.bridge
        return bridge.ladder_endpoints() if bridge is not None else {}

    def stats(self) -> Dict[str, int]:
        with self._lock:
            bridge = self.bridge
        return bridge.stats() if bridge is not None else {}

    def close(self) -> None:
        with self._lock:
            bridge, self.bridge = self.bridge, None
            self._endpoint = self._pin = None
        if bridge is not None:
            try:
                bridge.close()
            except Exception:  # noqa: S110 reason="teardown close is best-effort"
                pass
