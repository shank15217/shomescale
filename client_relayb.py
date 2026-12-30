"""R6.2b — node-side bridge between the option-B shim and the ladder.

``shomescale_relayb`` (R6.2a) ships the option-B UDP relay core: framed
70-byte-header forwarding with control-plane grants, and a per-node
``ShimB`` whose ``challenge_fetcher`` callback is the *possession proof*
channel — in production the node fetches bind challenges over its
authenticated control connection to the coordination server.

This module is the seam that makes a live B allocation *visible to the
connection ladder*:

* ``RelayBBridge`` owns a ``ShimB`` plus the peer set that has a control
  plane provisioned ``relay_b_vni`` directory field; it binds peers,
  refreshes binds inside ``SteadyStateLifetime``, and reports ONLY
  currently-bound peers via :meth:`ladder_endpoints`.
* the daemon feeds that mapping into ``PathManager.peer_contexts`` as the
  RELAY_UDP candidate. A bind that expires, fails a refresh (the relay
  revoked the grant mid-session: ERR_REVOKED), or never succeeded simply
  vanishes from the mapping — the ladder's ``sync``/``_retier`` then
  demotes the peer one rung (onto RELAY_TLS). That is R6.2's "demotion on
  recheck": no new state machine, the recheck IS the bridge report and
  the demotion is the ladder's existing rung-fallback rule.

Failure direction (fail-closed, G13-compatible): without a challenge
fetch that succeeds, a peer is never bound, never advertised to the
ladder, and never relayed. UDP-blocked networks land in exactly the same
place by a different route: ``bind_peer`` times out, the peer stays
unbound, the pair settles on RELAY_TLS — the ADR's C-fallback semantics.

Production control channel: :func:`control_channel_challenge` speaks the
``relayb_challenge`` action over the SAME authenticated peer envelope as
every other node->server RPC. Until the server side of that RPC lands
(server card; the request is currently answered with an error), the
fetcher returns ``None``, binds are refused and the ladder never grows a
RELAY_UDP rung — the honest no-op, never a silent downgrade to echoing
the wire copy.
"""

import base64
import binascii
import logging
import threading
import time
from typing import Callable, Dict, Optional, Tuple

import shomescale_relayb as relayb

logger = logging.getLogger("shomescale-relayb-bridge")

#: Refresh a bind once this fraction of SteadyStateLifetime has elapsed
#: (relay-side expiry is at the full lifetime; 0.5 leaves a full missed
#: cycle of slack before a live allocation could be considered stale).
REFRESH_FRACTION = 0.5

#: Underlay bind address for the bridge's ShimB (R6.2-F2). MUST stay the
#: wildcard: on Linux a socket bound to 127.0.0.1 cannot ``sendto`` any
#: non-loopback destination (EINVAL) and ``ShimB._send_ctrl`` swallows
#: OSError, so a loopback-bound underlay makes every BIND/ANSWER silently
#: vanish against a real remote relay — RELAY_UDP could never
#: materialize in production. Injection sockets are unaffected: ShimB
#: hard-codes them to 127.0.0.1 (the shim stays unreachable from the
#: network); only the underlay *source* address broadens, and it is
#: ephemeral-port-only toward the configured relay endpoint.
UNDERLAY_BIND_DEFAULT = "0.0.0.0"


def _host_port(endpoint: str) -> Tuple[str, int]:
    host, port = str(endpoint).rsplit(":", 1)
    return host, int(port)


def control_channel_challenge(send_request, host, port, peer_auth,
                              vni: int, my_pub: bytes, peer_pub: bytes,
                              timeout: float = 5.0) -> Optional[bytes]:
    """Fetch a bind challenge over the node's authenticated channel.

    ``send_request`` is the daemon's TLS + peer-keyproof RPC helper; the
    request carries no key material (public keys only, hex-encoded) and
    the reply's ``challenge`` is hex. Any error/unset answer -> ``None``:
    the shim refuses the bind (see module docstring).
    """
    try:
        resp = send_request(host, port, {
            "action": "relayb_challenge",
            "vni": vni,
            "my_pub": my_pub.hex(),
            "peer_pub": peer_pub.hex(),
        }, timeout=timeout, peer_auth=peer_auth)
    except Exception as e:                      # network, TLS, revoked...
        logger.warning("relayb_challenge fetch failed: %s", e)
        return None
    if not isinstance(resp, dict) or resp.get("status") != "ok":
        return None
    try:
        chal = bytes.fromhex(resp.get("challenge") or "")
    except ValueError:
        return None
    return chal or None


#: Per-bind absolute wall-clock deadline for the bridge (fix t_c21d5611):
#: sync_peers calls bind_peer(timeout=5.0), whose pre-re-arm contract was
#: "one timeout, then False". The re-arm ladder without a cap costs up
#: to (1 + BIND_MAX_REARMS) x timeout = 15 s, which overruns the netns
#: L2-B harness's 15 s shim-report window on a blackholed relay (the
#: default shim-level cap would be 2 x timeout = 10 s). 12.5 s is the
#: bridge's explicit budget: a shade more ladder headroom for a slow
#: control-channel fetch, still inside the window, and the sync cadence
#: (STEADY_LIFETIME x REFRESH_FRACTION = 150 s) dwarfs it.
BIND_DEADLINE = 12.5


class RelayBBridge:
    """Owns the ShimB for one node; reports bound peers to the ladder."""

    def __init__(self, relay_endpoint: str, own_pub: bytes,
                 local_wg_port: int,
                 challenge_fetcher: Callable[[int, bytes, bytes],
                                             Optional[bytes]],
                 clock=time.monotonic,
                 bind_host: str = UNDERLAY_BIND_DEFAULT):
        host, port = _host_port(relay_endpoint)
        self.relay_endpoint = relay_endpoint
        self.challenge_fetcher = challenge_fetcher
        self.clock = clock
        self.bind_host = bind_host
        # bind_host is NOT optional-by-omission here (R6.2-F2): ShimB's
        # own default is 127.0.0.1, which cannot reach a non-loopback
        # relay at all — see UNDERLAY_BIND_DEFAULT.
        self.shim = relayb.ShimB((host, port), own_pub,
                                 self._fetch, local_wg_port=local_wg_port,
                                 bind_host=bind_host)
        self._vnis: Dict[str, int] = {}   # directory pubkey -> vni
        self._attempts: Dict[str, float] = {}
        self._lock = threading.RLock()

    @classmethod
    def from_config(cls, config: dict,
                    challenge_fetcher) -> "RelayBBridge":
        """Build from client config: ``relay_b = {"endpoint": "host:port"}``.

        Optional ``relay_b.bind_host`` overrides the underlay source bind
        address (default ``0.0.0.0`` — the only value that works against
        a non-loopback relay on Linux, see UNDERLAY_BIND_DEFAULT).

        Raises ValueError on a config that cannot carry a shim (missing
        endpoint/pubkey/listen-port, bad base64) — the daemon logs and
        runs without the rung (fail-open for the node, fail-closed for
        the tier).
        """
        cfg = dict(config.get("relay_b") or {})
        endpoint = cfg.get("endpoint")
        if not endpoint or ":" not in str(endpoint):
            raise ValueError("relay_b.endpoint missing or not host:port")
        try:
            own_pub = base64.b64decode(config["pubkey"], validate=True)
        except (KeyError, binascii.Error, ValueError) as e:
            raise ValueError(
                "cannot decode own pubkey for relay_b: %s" % e) from e
        if len(own_pub) != 32:
            raise ValueError("relay_b needs a 32-byte node pubkey")
        listen_port = int(config.get("listen_port") or 0)
        if not listen_port:
            raise ValueError("relay_b needs listen_port (the WG socket)")
        bind_host = str(cfg.get("bind_host") or UNDERLAY_BIND_DEFAULT)
        return cls(endpoint, own_pub, listen_port, challenge_fetcher,
                   bind_host=bind_host)

    # ------------------------------------------------------------------ shim
    def _fetch(self, vni: int, my: bytes, peer: bytes) -> Optional[bytes]:
        return self.challenge_fetcher(vni, my, peer)

    def sync_peers(self, peers) -> None:
        """Bind/refresh every peer the directory provisioned for B.

        Peers gain the candidate through the directory field
        ``relay_b_vni`` (control-plane allocation; absent = peer simply
        has no B rung). Keys are the DIRECTORY pubkey string (same key
        the ladder contexts use); the raw 32-byte form is only for the
        shim. One uniform attempt cadence: bind now if never attempted,
        or when the refresh window (``SteadyStateLifetime`` times
        ``REFRESH_FRACTION``) elapsed — live binds get refreshed before
        expiry, dead/refused ones get retried, no per-loop retry storm.
        """
        now = self.clock()
        for p in peers:
            vni = p.get("relay_b_vni")
            pub = p.get("pubkey")
            if vni is None or not pub:
                continue
            with self._lock:
                if pub not in self._vnis:
                    try:
                        raw = bytes.fromhex(p["pubkey_hex"]) \
                            if p.get("pubkey_hex") else \
                            base64.b64decode(pub, validate=True)
                        self.shim.add_peer(raw, int(vni))
                    except (relayb.HeaderError, binascii.Error, TypeError,
                            ValueError) as e:
                        logger.warning("relay_b add_peer %s refused: %s",
                                       p.get("name"), e)
                        continue
                    self._vnis[pub] = int(vni)
                    self._attempts.pop(pub, None)
                last = self._attempts.get(pub)
                if last is not None and \
                        now - last < relayb.STEADY_LIFETIME * \
                        REFRESH_FRACTION:
                    continue
                self._attempts[pub] = now
            if self.shim.bind_peer(self._raw(pub), timeout=5.0,
                                   deadline=BIND_DEADLINE):
                logger.debug("relay_b bound peer %s (vni=%s)",
                             p.get("name"), vni)
            else:
                logger.info("relay_b bind pending/failed for peer %s "
                            "(vni=%s); peer stays off the RELAY_UDP rung",
                            p.get("name"), vni)

    @staticmethod
    def _raw(pub: str) -> bytes:
        return base64.b64decode(pub, validate=True)

    def ladder_endpoints(self) -> Dict[str, str]:
        """{directory pubkey: WG endpoint} — ONLY for bound peers.

        This mapping IS the ladder's RELAY_UDP candidate set; peers that
        were ungranted, timed out or were never bound are absent, which
        is exactly the ladder's "candidate vanished -> demote" signal.

        The VALUE is the endpoint the daemon must put on the WG peer
        (R6.2c): the peer's LOOPBACK INJECTION port, not the relay
        address. ``client_wireguard.generate_conf`` treats an aim as
        literally the endpoint, and the kernel WG handshake must land on
        the shim socket that owns the framing — pointing wg0 at the
        relay's own host:port would send raw WG into a relay that only
        parses 70-byte framed datagrams, and the rung would never carry
        traffic. The shim->relay underlay is owned by ShimB alone.
        """
        out = {}
        with self._lock:
            for pub in self._vnis:
                try:
                    raw = self._raw(pub)
                    if self.shim.peer_state(raw) == "bound":
                        out[pub] = "127.0.0.1:%d" % \
                            self.shim.peer_inject_port(raw)
                except (KeyError, binascii.Error, ValueError):
                    continue
        return out

    def stats(self) -> Dict[str, int]:
        return self.shim.stats()

    def close(self) -> None:
        self.shim.close()
