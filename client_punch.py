"""shomescale client: birthday-spray hole-punch sender (D8a).

The ladder aims WireGuard at exactly ONE endpoint per peer (wg's model
cannot multi-send), so when a peer's NAT mapping *varies* a single
hole-punch misses. The fix (card D8) is a sender-side spray: fire
bounded, rate-limited ``PUNCH_PING`` probes (shomescale_protocol) at the
candidate port set from ``client_path.candidate_ports`` toward the peer's
public host. Two effects make the WG handshake land:

* our probe traverses OUR NAT on the punch socket's port, creating our
  mapping in the direction of the peer's allocator; and
* every authenticated inbound PING is REFLECTED as a PONG from the
  listener's port — it is the *reply* that creates the victim-side NAT
  mapping the peer's WG init is then accepted through.

Peer-authenticated: packets carry an HMAC under the ECDH punch secret
(``shomescale_protocol.punch_secret``, WG-key based). Unknown senders,
unknown kinds and any tag mismatch are dropped and counted before any
state is touched — a punch socket never answers unauthenticated traffic.

D8a scope: the primitive (spray + reflect + hit accounting) and its unit
tests. Ladder wiring — when the machine decides to spray, D8b — and the
netns variance rows are a different card.
"""

import base64
import logging
import secrets
import socket
import threading
import time

import shomescale_protocol as protocol

logger = logging.getLogger("shomescale-punch")

#: Probe pacing cap (packets/second). A spray must look like a flaky
#: application, not a port scan: one probe per 100 ms, one socket.
SPRAY_RATE_PPS = 10.0

#: Default per-attempt packet budget (hard-capped again by ``budget``).
SPRAY_BUDGET = 128


class Puncher:
    """Spray PINGs at candidate ports; reflect authenticated PINGs as PONGs.

    One UDP socket for the whole spray: every probe leaves the SAME local
    port, which is exactly what creates the single NAT mapping the peer
    must reach. ``sock``, ``clock`` and ``sleep`` are injection points —
    a fake socket + fake clock makes the rate limiting and the budget
    deterministic to test (no real packets in unit tests).
    """

    def __init__(self, my_privkey_b64, my_pubkey_b64, peer_pubkey_b64,
                 peer_host, *, budget=SPRAY_BUDGET, rate=SPRAY_RATE_PPS,
                 sock=None, clock=time.monotonic, sleep=time.sleep,
                 nonce_fn=None):
        self.peer_host = peer_host
        self.peer_pub_b64 = peer_pubkey_b64
        self.my_pub_b64 = my_pubkey_b64
        self.secret = protocol.punch_secret(my_privkey_b64, peer_pubkey_b64)
        self.budget = max(1, int(budget))
        self.rate = float(rate)
        if self.rate <= 0:
            raise ValueError("spray rate must be > 0")
        self._clock = clock
        self._sleep = sleep
        self._nonce = nonce_fn or (lambda: secrets.token_bytes(16))
        self._own_sock = sock is None
        self._sock = sock if sock is not None else \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if self._own_sock:
            self._sock.bind(("", 0))
        self._next_allowed = clock()
        self.stats = {"sent": 0, "rx_ping": 0, "rx_pong": 0, "rejected": 0}
        self.hits = set()               # ("host", port) with valid PONGs
        self._stop = threading.Event()

    # ------------------------------------------------------------- spraying
    def spray(self, ports, *, budget=None):
        """Rate-limited PING sweep over ``ports``; returns packets actually sent.

        Bounded twice (AC2): by ``min(budget, self.budget)`` packets and by
        ``rate`` packets/second (token-free pacing: each send reserves the
        next slot at ``1/rate`` later, so even a large candidate list
        leaves at a steady clip and never in a burst).
        """
        cap = self.budget if budget is None else min(int(budget), self.budget)
        sent = 0
        for port in ports:
            if sent >= cap:
                break
            self._throttle()
            pkt = protocol.encode_punch(protocol.PUNCH_PING, self.my_pub_b64,
                                        self._nonce(), self.secret)
            self._sock.sendto(pkt, (self.peer_host, int(port)))
            sent += 1
            self.stats["sent"] += 1
        return sent

    def _throttle(self):
        now = self._clock()
        if now < self._next_allowed:
            self._sleep(self._next_allowed - now)
            now = self._clock()
        self._next_allowed = max(now, self._next_allowed) + 1.0 / self.rate

    # ------------------------------------------------------- reflect / hit
    def handle(self, data, addr):
        """Authenticate one inbound datagram. Valid PING => send PONG back
        (the reflection IS the victim-side mapping creator); valid PONG
        from the peer => record a hit on that source. Everything else is
        counted as rejected and produces NO outbound packet."""
        try:
            msg = protocol.parse_punch(data, self._lookup)
        except protocol.PunchAuthError:
            self.stats["rejected"] += 1
            return None
        if msg["kind"] == protocol.PUNCH_PING:
            self.stats["rx_ping"] += 1
            pong = protocol.encode_punch(protocol.PUNCH_PONG, self.my_pub_b64,
                                         msg["nonce"], self.secret)
            self._sock.sendto(pong, addr)
            return pong
        if msg["kind"] == protocol.PUNCH_PONG:
            if msg["sender"] != self.peer_pub_b64:
                self.stats["rejected"] += 1
                return None
            self.stats["rx_pong"] += 1
            self.hits.add((addr[0], addr[1]))
            return None
        return None

    def _lookup(self, sender_pub_raw):
        if base64.b64encode(sender_pub_raw).decode() == self.peer_pub_b64:
            return self.secret
        return None

    def listen_once(self, timeout=0.2):
        """One recvfrom + handle pass; None on timeout. Returns the PONG
        bytes sent (PING case) or a marker for a recorded hit."""
        self._sock.settimeout(timeout)
        try:
            data, addr = self._sock.recvfrom(2048)
        except (socket.timeout, TimeoutError):
            return None
        except OSError:
            return None
        return self.handle(data, addr)

    def serve(self, stop=None, timeout=0.2):
        """Reflection loop for a daemon thread: answer inbound PINGs until
        ``stop`` is set (or ``self._stop``)."""
        stop = stop or self._stop
        while not stop.is_set():
            self.listen_once(timeout)

    def close(self):
        self._stop.set()
        if self._own_sock:
            try:
                self._sock.close()
            except OSError:
                pass
