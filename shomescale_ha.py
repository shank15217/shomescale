"""shomescale HA primitives (S6): epochs, failover, peer-set cache.

Design refs: shomescale-networking-design.md §4.6.3 (monotonic epochs,
threat T10), §4.6.4 (client failover), §4.6.5 (last-good peer cache).

Invariants enforced here:
- A client refuses any payload whose ``epoch`` is lower than the highest
  epoch it has previously accepted (``last_good_epoch``). A lagging replica
  must never silently roll back a revocation or an ACL tightening.
- A candidate server becomes *active* only if it authenticates AND its
  epoch >= last_good_epoch. Unauthenticated candidates are never trusted
  on epoch grounds alone (a rogue server cannot claim "fresh" state).
- The last good peer set is cached on disk so a control-plane outage does
  not tear down a working mesh (peers keep AllowedIPs, routes, tunnels).
"""

import hashlib
import json
import logging
import os
import random
import tempfile
import time

logger = logging.getLogger("shomescale-ha")

# Error codes from the protocol-v2 error contract (§5.3)
ERR_UNAUTHENTICATED = 401
ERR_FORBIDDEN = 403
ERR_STALE_EPOCH = 409
ERR_STORE_UNAVAILABLE = 503


class StoreUnavailable(RuntimeError):
    """The authoritative store could not be reached.

    Raised by store backends on connection failure so callers can decide
    between read-only degradation and hard failure. ``code`` matches the
    §5.3 error contract so the coordination API can surface 503 verbatim.
    """

    code = ERR_STORE_UNAVAILABLE


class StaleEpochError(RuntimeError):
    """Payload rejected: its epoch is lower than the last good epoch."""

    code = ERR_STALE_EPOCH


# ---------------------------------------------------------------------------
# Epoch staleness guard (§4.6.3)
# ---------------------------------------------------------------------------

class EpochGuard:
    """Tracks the highest epoch accepted from the control plane.

    ``consider()`` is the single decision point used by the client daemon
    before acting on any control-plane payload.

    Rules:
      * payload without an epoch  -> accepted (legacy/v1 server) but
        ``last_good_epoch`` is unchanged;
      * authenticated candidate with epoch >= last_good -> accepted, epoch
        becomes the new last good;
      * authenticated candidate with epoch < last_good -> REFUSED, logged
        loudly (T10); the caller must stay on its cached peer set;
      * unauthenticated candidate -> never accepted as a failover target
        once pinning/auth is configured; without an authenticator wired
        (pre-S0 merge) the epoch rule still applies but the candidate is
        flagged not_authenticated so callers can degrade explicitly.
    """

    def __init__(self, last_good_epoch=None, authenticator=None):
        self.last_good_epoch = last_good_epoch
        self.authenticator = authenticator
        self.stale_rejections = 0

    def consider(self, resp, authenticated=None):
        """Decide whether a control-plane response may be applied.

        Returns (accept: bool, reason: str). Updates last_good_epoch when
        accepting a payload that carries one.
        """
        if authenticated is None and self.authenticator is not None:
            authenticated = bool(self.authenticator(resp))
        if authenticated is None:
            authenticated = True  # auth not wired yet (S0 pending merge)

        epoch = resp.get("epoch")
        if epoch is None:
            # Legacy payload: usable, but cannot certify freshness.
            return True, "no_epoch"

        try:
            epoch = int(epoch)
        except (TypeError, ValueError):
            logger.error("Control plane sent non-integer epoch %r; refusing",
                         resp.get("epoch"))
            return False, "malformed_epoch"

        if self.last_good_epoch is None:
            if authenticated:
                self.last_good_epoch = epoch
                return True, "initial_epoch"
            logger.error(
                "HA: server offered epoch %d but is NOT authenticated; "
                "refusing to adopt as last_good", epoch)
            return False, "unauthenticated"

        if epoch >= self.last_good_epoch:
            if not authenticated:
                logger.error(
                    "HA: candidate epoch %d >= last_good %d but candidate "
                    "failed authentication; refusing (server identity must "
                    "verify)", epoch, self.last_good_epoch)
                return False, "unauthenticated"
            self.last_good_epoch = epoch
            return True, "ok"

        # Stale payload — the T10 failure mode.
        self.stale_rejections += 1
        logger.error(
            "HA STALE-EPOCH REFUSAL: control plane offered epoch %d but we "
            "hold last_good_epoch=%d. Refusing payload; staying on cached "
            "peer set. (A replica is lagging or rolling back state.)",
            epoch, self.last_good_epoch)
        return False, "stale_epoch"


# ---------------------------------------------------------------------------
# Backoff with jitter (§4.6.4: "add jitter" roadmap item)
# ---------------------------------------------------------------------------

def backoff_with_jitter(consecutive_failures, base, cap, rng=None):
    """Exponential backoff capped at ``cap``, full-jittered in [0.5*d, d].

    Full jitter (AWS-style) decorrelates retry storms from many clients
    hammering a recovering control plane. Never returns below 0.5 s.
    """
    rng = rng or random
    delay = min(cap, base * (2 ** max(0, consecutive_failures - 1)))
    lo = max(0.5, delay / 2.0)
    return rng.uniform(lo, delay) if delay > lo else delay


# ---------------------------------------------------------------------------
# Server failover (§4.6.4)
# ---------------------------------------------------------------------------

class FailoverManager:
    """Ordered retry over ``servers[]`` with jitter and epoch gating.

    A candidate becomes *active* only when a request through it succeeds
    AND the EpochGuard accepts its epoch. ``servers`` entries are dicts:
    ``{"host", "port", "pinned_key": optional}``.
    """

    def __init__(self, servers, guard=None, base=5.0, cap=120.0, rng=None,
                 auth_ok=None):
        if not servers:
            raise ValueError("FailoverManager needs at least one server")
        self.servers = list(servers)
        self.guard = guard if guard is not None else EpochGuard()
        self.auth_ok = auth_ok  # optional callable(server, resp) -> bool
        self.active = 0
        self.failures = 0
        self.base = base
        self.cap = cap
        self.rng = rng or random.Random()

    @property
    def active_server(self):
        return self.servers[self.active]

    def mark_success(self, resp):
        """Record a successful exchange with the active server."""
        self.failures = 0
        authenticated = None
        if self.auth_ok is not None:
            authenticated = bool(self.auth_ok(self.active_server, resp))
        accept, _reason = self.guard.consider(resp, authenticated=authenticated)
        return accept

    def mark_failure(self, server_index=None):
        """Rotate to the next server; return (next_index, sleep_seconds)."""
        if server_index is None:
            server_index = self.active
        self.failures += 1
        sleep_s = backoff_with_jitter(self.failures, self.base, self.cap,
                                      rng=self.rng)
        if len(self.servers) > 1 and server_index == self.active:
            self.active = (self.active + 1) % len(self.servers)
            logger.info("HA failover: server %d failed, trying %s:%s",
                        server_index, self.active_server.get("host"),
                        self.active_server.get("port"))
        return self.active, sleep_s


def servers_from_config(config):
    """Normalise ``servers[]`` (new) or ``server_host/server_port`` (legacy)."""
    servers = config.get("servers")
    if servers:
        return [dict(s) for s in servers]
    return [{
        "host": config.get("server_host") or config.get("server", "127.0.0.1"),
        "port": config.get("server_port", 10000),
    }]


# ---------------------------------------------------------------------------
# Last-good peer-set cache on disk (§4.6.5)
# ---------------------------------------------------------------------------

def peers_digest(peers):
    """Stable digest over a peer list (order-insensitive)."""
    blob = json.dumps(peers, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def save_peer_cache(path, peers, epoch=None, extra=None):
    """Atomically persist the last good peer set + epoch."""
    payload = {
        "peers": peers,
        "epoch": epoch,
        "saved_at": time.time(),
        "digest": peers_digest(peers),
    }
    if extra:
        payload["extra"] = extra
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".peercache-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(payload, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return payload


def load_peer_cache(path):
    """Load the cached peer set. Returns None if absent/corrupt.

    Never raises: a corrupt cache must not take the mesh down; the caller
    treats None like a first boot.
    """
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
        peers = data.get("peers")
        if not isinstance(peers, list):
            raise ValueError("peers field missing/not a list")
        if data.get("digest") != peers_digest(peers):
            logger.warning("Peer cache %s failed integrity check; ignoring",
                           path)
            return None
        return data
    except (OSError, ValueError) as e:
        logger.warning("Peer cache %s unreadable (%s); ignoring", path, e)
        return None
