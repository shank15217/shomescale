"""shomescale relay side: passive observed-endpoint recorder (S4).

A UDP socket on :3478 that records the source tuple of every WireGuard
*handshake initiation* and **never replies** (design §4.4.2). Because the
datagram came out of a client's tunnel socket (emitted by kernel WireGuard
itself, aimed at the beacon peer), the observed tuple IS the public NAT
mapping of that tunnel — the property userspace cannot obtain from the
kernel WG socket any other way.

Decoding is read-only attribution: a handshake initiation
(RFC 6475 / wg-protocol §5.2) starts ``[type=1][4 reserved][sender static
static key: 32]``, so the source node is identified by the *sender static static key*
without holding any private material and without completing any handshake.
Keep-alive/data messages (types 2/3) do not attribute a sender; they are
counted but not recorded.

Guarantees this module owns:
- never sends a single byte back (verified by tests);
- bounded memory (per-pubkey one record, entry cap);
- malformed input ignored, not crashed on.

Relaying ciphertext itself is S5 — the ``relayed_bytes`` counter here is
structurally zero and asserted as such.
"""

import base64
import logging
import socket
import threading
import time

logger = logging.getLogger("shomescale-observer")

WG_MSG_HANDSHAKE_INITIATION = 1
WG_MSG_HANDSHAKE_REKEY = 2
WG_MSG_COOKIE_REPLIES = 3
WG_MSG_TRANSPORT = 4

INITIATION_MIN_LEN = 48  # type+rsvd(5) + sender static static key(32) + timestamp(8) + ...
MAX_TRACKED_PEERS = 4096


def parse_wg_initiation(data):
    """Return ``(msg_type, sender_pubkey_b64_or_None)``; (None, None) if junk."""
    if not data or len(data) < 1:
        return None, None
    msg_type = data[0]
    if msg_type in (WG_MSG_HANDSHAKE_INITIATION, WG_MSG_HANDSHAKE_REKEY):
        if len(data) < INITIATION_MIN_LEN:
            return msg_type, None
        try:
            return msg_type, base64.b64encode(data[5:37]).decode()
        except (ValueError, TypeError):
            return msg_type, None
    if msg_type in (WG_MSG_COOKIE_REPLIES, WG_MSG_TRANSPORT):
        return msg_type, None  # no sender identity in these
    return None, None


class ObservationLedger:
    """Thread-safe ``pubkey -> observed tuple`` ledger (bounded)."""

    def __init__(self, now=time.time, ttl=100.0, max_entries=MAX_TRACKED_PEERS):
        self._now = now
        self._ttl = ttl
        self._max = max_entries
        self._lock = threading.Lock()
        self._entries = {}   # pubkey -> {observed, first_seen, last_seen, hits}
        self.datagrams_seen = 0
        self.datagrams_unattributed = 0
        self.bytes_seen = 0
        self.relayed_bytes = 0  # structural: this listener never forwards

    def observe(self, data, addr):
        """Process one received datagram. Returns the attributed pubkey or None."""
        with self._lock:
            self.datagrams_seen += 1
            self.bytes_seen += len(data)
        msg_type, pubkey = parse_wg_initiation(data)
        if pubkey is None:
            with self._lock:
                self.datagrams_unattributed += 1
            return None
        observed = "%s:%d" % (addr[0], addr[1])
        now = self._now()
        with self._lock:
            entry = self._entries.get(pubkey)
            if entry is None:
                if len(self._entries) >= self._max:
                    logger.warning("observer ledger full; dropping observation "
                                   "for %s…", pubkey[:8])
                    return pubkey
                entry = {"observed": observed, "first_seen": now,
                         "last_seen": now, "hits": 0}
                self._entries[pubkey] = entry
            entry["observed"] = observed
            entry["last_seen"] = now
            entry["hits"] += 1
        return pubkey

    def fresh(self, now=None):
        """Dict of pubkey -> record whose last beacon arrived < ttl ago."""
        now = self._now() if now is None else now
        with self._lock:
            return {pk: dict(e) for pk, e in self._entries.items()
                    if now - e["last_seen"] <= self._ttl}

    def snapshot(self, now=None):
        now = self._now() if now is None else now
        with self._lock:
            return {
                "entries": {pk: dict(e) for pk, e in self._entries.items()},
                "fresh": [pk for pk, e in self._entries.items()
                          if now - e["last_seen"] <= self._ttl],
                "datagrams_seen": self.datagrams_seen,
                "datagrams_unattributed": self.datagrams_unattributed,
                "bytes_seen": self.bytes_seen,
                "relayed_bytes": self.relayed_bytes,
            }


class PassiveObserver:
    """UDP listener that records and never replies."""

    def __init__(self, ledger, host="0.0.0.0", port=3478,
                 on_observation=None):
        self.ledger = ledger
        self.host = host
        self.port = port
        self.on_observation = on_observation  # callable(pubkey, observed)
        self._sock = None
        self._stop = threading.Event()
        self._thread = None
        self._sent_bytes = 0  # must stay 0; a reply would complete handshakes

    def _make_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(1.0)
        return sock

    def start(self):
        self._sock = self._make_socket()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="nat-observer")
        self._thread.start()
        logger.info("passive NAT observer listening on %s:%d (never replies)",
                    self.host, self.port)

    def _loop(self):
        sock = self._sock
        if sock is None:  # R11-Q5: start() always sets it; total narrowing
            return
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            pubkey = self.ledger.observe(data, addr)
            if pubkey and self.on_observation:
                try:
                    self.on_observation(pubkey, "%s:%d" % (addr[0], addr[1]))
                except Exception:
                    logger.exception("on_observation callback failed")
        sock.close()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
