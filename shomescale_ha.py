"""shomescale HA primitives (S6 + S6b): epochs, writer lease, failover,
peer-set cache.

Design refs: shomescale-networking-design.md §4.6.3 (monotonic epochs,
threat T10), §4.6.4 (client failover), §4.6.5 (last-good peer cache);
S6b research delta D8/D9 (single writer per tailnet, resumable netmap
stream, cache bound to key expiry).

Invariants enforced here:
- A client refuses any payload whose ``epoch`` (policy epoch) is lower
  than the highest epoch it has previously accepted
  (``last_good_epoch``). A lagging replica must never silently roll back
  a revocation or an ACL tightening.
- S6b (D8): one writer per tailnet. A payload explicitly marked
  ``lease_confirmed: False`` is REFUSED even at an equal epoch — an
  unleased replica that lost the revocation write passes a pure
  epoch-compare, so the write lease, not the epoch, is the authority to
  serve the netmap.
- A candidate server becomes *active* only if it authenticates AND its
  epoch >= last_good_epoch. Unauthenticated candidates are never trusted
  on epoch grounds alone (a rogue server cannot claim "fresh" state).
- The last good peer set is cached on disk so a control-plane outage does
  not tear down a working mesh (peers keep AllowedIPs, routes, tunnels).
  S6b bounds the cache: it is usable only while the node's own key has
  not expired (TTL = min(config TTL, key expiry)), only while its
  integrity tag verifies (HMAC under the node key, so local write access
  cannot silently re-grant revoked access), and never across a
  revocation that landed after the cache was written.
"""

import hashlib
import hmac
import json
import logging
import os
import random
import socket
import tempfile
import threading
import time
import uuid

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
      * payload explicitly marked ``lease_confirmed: False`` -> REFUSED
        (S6b single-writer rule): only a lease-confirmed writer may
        certify a netmap, at ANY epoch. This closes the equal-epoch
        failover window that a pure epoch-compare cannot see (R1 §6.4);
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
        self.lease_rejections = 0

    def consider(self, resp, authenticated=None):
        """Decide whether a control-plane response may be applied.

        Returns (accept: bool, reason: str). Updates last_good_epoch when
        accepting a payload that carries one.
        """
        if authenticated is None and self.authenticator is not None:
            authenticated = bool(self.authenticator(resp))
        if authenticated is None:
            authenticated = True  # auth not wired yet (S0 pending merge)

        # S6b lease gate: an explicit "I do not hold the write lease"
        # flag disqualifies the payload before any epoch comparison. Only
        # the flag being explicitly False refuses — payloads from before
        # this contract (flag absent) keep their legacy handling.
        if resp.get("lease_confirmed") is False:
            self.lease_rejections += 1
            logger.error(
                "HA LEASE-GATE REFUSAL: control-plane payload comes from a "
                "writer that has NOT confirmed the tailnet write lease "
                "(epoch %r). Refusing: a standby / lease-unconfirmed replica "
                "must never serve the netmap, even at an equal epoch — that "
                "is the failover window where revoked access would return "
                "(S6b single-writer rule).", resp.get("epoch"))
            return False, "unconfirmed_lease"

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
# Single writer per tailnet: the write lease (S6b, research delta D8)
# ---------------------------------------------------------------------------

# Documented takeover window (docs/HA-OPERATIONS.md). A standby may take
# over once EITHER the holder's PID is verifiably dead (same-host crash:
# effectively immediate, the next acquire attempt wins) OR the lease has
# not been renewed for LEASE_TTL_SECONDS (holder unreachable / different
# host: bounded by the TTL). Renewal happens on every successful
# mutation, so a healthy writer never loses the lease.
LEASE_TTL_SECONDS = 15.0


class WriterLease:
    """File-backed single-writer lease for one tailnet store.

    Exactly one PeersStore/process may mutate the netmap stream at a
    time; the reference model (one coordination server per tailnet, live
    migration instead of distributed writes) keeps the message bus
    ordered without paying for distributed consensus. Standbys hold a
    warm cache, answer 503, and take over by holder-death or TTL expiry
    (see LEASE_TTL_SECONDS for the documented window).

    The lease file is a small JSON record, replaced atomically. Renewal
    is best-effort re-write; staleness is decided from ``renewed_at`` +
    ``ttl`` and the holder's pid/host — a dead pid on THIS host is
    provable instantly; anything else falls back to the TTL window.
    """

    def __init__(self, lease_path, ttl=LEASE_TTL_SECONDS, instance_id=None,
                 name="tailnet"):
        self.lease_path = lease_path
        self.ttl = float(ttl)
        self.instance_id = instance_id or uuid.uuid4().hex
        self.name = name
        self.held = False
        self._lock = threading.Lock()

    # -- inspection ---------------------------------------------------------

    def record(self):
        try:
            with open(self.lease_path, "r") as f:
                rec = json.load(f)
            return rec if isinstance(rec, dict) else None
        except (OSError, ValueError):
            return None

    def holder_state(self, now=None):
        """('free'|'mine'|'live'|'stale', record|None).

        Ordering matters: a LIVE same-host pid is authoritative even when
        renewed_at has lapsed — an idle tailnet produces no mutations, and
        a healthy writer must not lose its lease to a standby just
        because nothing changed for a while. (The writer also renews on
        served reads — see PeersStore._maybe_renew_lease — and a fenced
        writer demotes itself on its next mutation.) Only when the pid
        cannot be probed (different host, or pid gone) does the TTL
        decide: unprovable holder + TTL elapsed = stale (takeover window).
        """
        now = time.time() if now is None else now
        rec = self.record()
        if not rec:
            return "free", None
        if rec.get("id") == self.instance_id:
            return "mine", rec
        # Same-host pid death is provable WITHOUT waiting for the TTL;
        # same-host pid aliveness disproves staleness just as cheaply.
        if rec.get("host") == socket.gethostname():
            try:
                os.kill(int(rec.get("pid", -1)), 0)
                return "live", rec  # pid alive on this host: holder is real
            except (OSError, ValueError):
                return "stale", rec  # pid gone => holder crashed
        expired = now - float(rec.get("renewed_at", 0)) > self.ttl
        return ("stale", rec) if expired else ("live", rec)

    # -- lifecycle ----------------------------------------------------------

    def acquire(self, force=False):
        """Try to hold the lease. Returns (acquired: bool, reason: str).

        ``force=True`` takes over even from a LIVE other holder and logs
        at ERROR: it is an operator/fencing override (live migration,
        documented takeover drills), not something a healthy standby
        does automatically. Split-brain is the caller's problem when
        forcing.
        """
        with self._lock:
            state, rec = self.holder_state()
            if state == "mine":
                self.held = True
                return True, "already-held"
            if state == "live" and not force:
                return False, ("writer lease held by %r (pid %s on %s); "
                               "this instance stays STANDBY until takeover "
                               "window (holder death or %.0fs TTL expiry)"
                               % (rec.get("id"), rec.get("pid"),
                                  rec.get("host"), self.ttl))
            if state == "live" and force:
                logger.error(
                    "HA FENCING: force-taking the write lease for %s from a "
                    "LIVE holder %r (pid %s on %s). The previous writer must "
                    "be confirmed stopped or it will keep an out-of-date view "
                    "of the netmap.", self.name, rec.get("id"), rec.get("pid"),
                    rec.get("host"))
            now = time.time()
            payload = {
                "id": self.instance_id, "name": self.name,
                "pid": os.getpid(), "host": socket.gethostname(),
                "acquired_at": now, "renewed_at": now, "ttl": self.ttl,
                "forced": bool(force and state == "live"),
            }
            d = os.path.dirname(os.path.abspath(self.lease_path)) or "."
            os.makedirs(d, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".lease-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w") as f:
                    json.dump(payload, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.lease_path)
                os.chmod(self.lease_path, 0o600)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            self.held = True
            prev = rec.get("id") if rec else None
            reason = ("took over from stale holder %r" % prev if state == "stale"
                      else "acquired")
            logger.error(
                "HA: writer lease ACQUIRED for %s (holder %s, %s). "
                "Takeover from standby takes effect now: mutations and "
                "netmap reads are served by THIS instance.",
                self.name, self.instance_id[:8], reason)
            return True, reason

    def renew(self):
        """Refresh renewed_at if we hold it (best effort, silent)."""
        if not self.held:
            return False
        with self._lock:
            rec = self.record()
            if not rec or rec.get("id") != self.instance_id:
                # Someone fenced us — stop writing!
                if rec is not None and rec.get("id") != self.instance_id:
                    self.held = False
                    logger.error(
                        "HA FENCING LOST: write lease for %s is now held by "
                        "%r; demoting this instance to STANDBY.",
                        self.name, rec.get("id"))
                return False
            rec["renewed_at"] = time.time()
            try:
                fd, tmp = tempfile.mkstemp(
                    dir=os.path.dirname(os.path.abspath(self.lease_path)),
                    prefix=".lease-", suffix=".tmp")
                with os.fdopen(fd, "w") as f:
                    json.dump(rec, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.lease_path)
            except OSError as e:
                logger.warning("lease renew failed: %s", e)
            return True

    def release(self):
        """Hand the lease back (graceful shutdown / live migration)."""
        with self._lock:
            rec = self.record()
            if rec is None or rec.get("id") == self.instance_id:
                try:
                    os.unlink(self.lease_path)
                except FileNotFoundError:
                    pass
            self.held = False
            logger.info("HA: writer lease released for %s (holder %s)",
                        self.name, self.instance_id[:8])


# ---------------------------------------------------------------------------
# Last-good peer-set cache on disk (§4.6.5, S6b-bounded)
# ---------------------------------------------------------------------------

# Default config TTL for the durable peer cache. S6b: the EFFECTIVE
# lifetime is min(this, node key expiry) — see save_peer_cache.
PEER_CACHE_TTL_SECONDS = 7 * 86400.0


def peers_digest(peers):
    """Stable digest over a peer list (order-insensitive)."""
    blob = json.dumps(peers, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def _cache_integrity(payload, node_key):
    """HMAC over the canonical cache body, keyed by the node key.

    Local write access to the cache file without the node key cannot
    re-add revoked peers without breaking the tag (threat-model delta 3:
    the durable cache must not become a revocation bypass).
    """
    body = {k: v for k, v in payload.items() if k != "integrity"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"))
    key = node_key.encode() if isinstance(node_key, str) else bytes(node_key)
    return hmac.new(key, blob.encode(), hashlib.sha256).hexdigest()


def save_peer_cache(path, peers, epoch=None, extra=None, node_key=None,
                    key_expires_at=None, config_ttl=None, seq=None,
                    now=None):
    """Atomically persist the last good peer set + certification fields.

    S6b certification written alongside the peers:
      * ``key_expires_at``  — the node key's own expiry, when known;
      * ``expires_at``      — min(key expiry, now + config_ttl): the
        moment past which the cache is no longer certifiable;
      * ``integrity``       — HMAC tag under ``node_key`` when a key is
        available, so a tampered cache fails closed on load.
    """
    now = time.time() if now is None else now
    ttl = PEER_CACHE_TTL_SECONDS if config_ttl is None else float(config_ttl)
    certifies_until = now + ttl
    if key_expires_at is not None:
        certifies_until = min(certifies_until, float(key_expires_at))
    payload = {
        "peers": peers,
        "epoch": epoch,
        "seq": seq,
        "saved_at": now,
        "expires_at": certifies_until,
        "key_expires_at": key_expires_at,
        "digest": peers_digest(peers),
    }
    if extra:
        payload["extra"] = extra
    if node_key:
        payload["integrity"] = _cache_integrity(payload, node_key)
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


def load_peer_cache(path, node_key=None, node_key_valid=None,
                    revocation_epoch=None, now=None):
    """Load the cached peer set, enforcing the S6b certification bounds.

    Returns the payload dict, or None when the cache must NOT be used.
    Never raises: a bad cache must not take the mesh down; the caller
    treats None like a first boot — but every S6b refusal logs a LOUD,
    named warning (same discipline as the STALE-EPOCH refusal), because
    "cache refused" and "nothing cached" must be distinguishable in the
    log.

    Refusal rules (all fail closed):
      * body digest mismatch                    -> tampered, ignore (T10);
      * integrity tag present but node_key absent/mismatch -> refuse:
        the cache cannot be certified without the key that sealed it;
      * integrity tag ABSENT while a node_key is in use -> refuse: the
        tag was stripped, which is exactly a tamper signature;
      * ``node_key_valid is False``             -> our own key is
        revoked/expired: a durable cache cannot outlive it (KEY-05);
      * past ``expires_at`` (min of config TTL and key expiry) -> the
        cache is loaded past its certification: refuse loudly;
      * ``revocation_epoch`` given and the cache's epoch is below it ->
        the cache predates a revocation; applying it would re-grant
        revoked access.
    """
    if not os.path.exists(path):
        return None
    now = time.time() if now is None else now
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

        # -- S6b: HMAC integrity under the node key --------------------------
        tag = data.get("integrity")
        if tag is not None:
            if not node_key or not hmac.compare_digest(
                    tag, _cache_integrity(data, node_key)):
                logger.error(
                    "PEER-CACHE REFUSED (integrity): %s carries an integrity "
                    "tag that does NOT verify under this node key — the file "
                    "was tampered with or written under a different key. "
                    "Ignoring the cache; local write access alone must never "
                    "re-grant revoked access.", path)
                return None
        elif node_key:
            logger.error(
                "PEER-CACHE REFUSED (integrity): %s has NO integrity tag but "
                "this node uses a cache key — the tag was stripped (tamper "
                "signature) or the cache predates S6b. Ignoring.", path)
            return None

        # -- S6b: bound to the node key's own validity -----------------------
        if node_key_valid is False:
            logger.error(
                "PEER-CACHE REFUSED (key-invalid): our node key is revoked/"
                "expired, so the durable mesh in %s cannot be trusted "
                "anymore — a cached netmap must never outlive the key that "
                "certified it. Refusing to advertise the cached peers; the "
                "mesh must re-enroll / re-key instead.", path)
            return None
        exp = data.get("expires_at")
        if exp is not None and now > float(exp):
            logger.error(
                "PEER-CACHE REFUSED (expired certification): %s was saved at "
                "%s and certifies only until %s (min of config TTL and node "
                "key expiry). Loading it NOW (past that bound) would advertise "
                "peers whose reachability/authorization the cache can no "
                "longer certify. Ignoring until the control plane is reachable "
                "again for a fresh map.", path,
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(
                    data.get("saved_at", 0))),
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(exp))))
            return None

        # -- S6b: a cache older than a known revocation is dead --------------
        if revocation_epoch is not None:
            cached_epoch = data.get("epoch")
            try:
                rev = int(revocation_epoch)
            except (TypeError, ValueError):
                rev = None
            if rev is not None:
                if cached_epoch is None or int(cached_epoch) < rev:
                    logger.error(
                        "PEER-CACHE REFUSED (predates-revocation): %s was "
                        "certified at epoch %r, before the revocation that "
                        "landed at epoch %d. Applying it would silently "
                        "re-grant revoked access. Ignoring.",
                        path, cached_epoch, rev)
                    return None

        return data
    except (OSError, ValueError) as e:
        logger.warning("Peer cache %s unreadable (%s); ignoring", path, e)
        return None
