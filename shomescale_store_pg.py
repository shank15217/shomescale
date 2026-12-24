"""shomescale HA store: Postgres-backed linearizable peer/lease store (S6).

Design ref: shomescale-networking-design.md §4.6.1–4.6.3, §4.6.6.

Why this exists: the JSON PeersStore allocates ``internal_ip`` from an
in-process counter and rewrites one whole JSON file per mutation, so two
replicas hand out duplicate IPs. Here:

* ``ip_leases.internal_ip`` is the PRIMARY KEY -> duplicate allocation is
  impossible at the database level, not merely unlikely (T10).
* allocation is a single INSERT..SELECT with FOR UPDATE SKIP LOCKED, so
  concurrent registrations pick different free addresses (or block), and
  an exhausted pool raises a typed PoolExhaustedError, never a wrap.
* every mutation advances a global monotonic ``config_epoch`` (row lock
  on meta); reads report the epoch they observed.
* a replica that loses the store raises StoreUnavailable on every access;
  the coordination API degrades to read-only from its snapshot and, on
  reconnect, adopts the STORE's epoch — never its own.

Driver: psycopg (v3) preferred, psycopg2 fallback. Import of this module
never requires a driver; connecting does.
"""

import json
import logging
import threading
import time
import uuid as uuidlib

from shomescale_ha import StoreUnavailable
from shomescale_store_acls import AclEngine
from shomescale_rotation import generate_keypair
import shared

logger = logging.getLogger("shomescale-store-pg")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    id          INT PRIMARY KEY,
    config_epoch BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS peers (
    peer_uuid   UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    pubkey      TEXT NOT NULL,
    endpoint    TEXT,
    local_endpoint TEXT,
    online      BOOLEAN NOT NULL DEFAULT TRUE,
    last_hello  DOUBLE PRECISION NOT NULL DEFAULT 0,
    registered_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    meta        JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE IF NOT EXISTS ip_leases (
    internal_ip   TEXT PRIMARY KEY,     -- host address of the mesh pool
    peer_uuid     UUID UNIQUE,          -- NULL when free
    leased_at     DOUBLE PRECISION NOT NULL,
    lease_expires DOUBLE PRECISION      -- retention window (open question)
);
CREATE TABLE IF NOT EXISTS keys (
    peer_uuid      UUID PRIMARY KEY REFERENCES peers(peer_uuid) ON DELETE CASCADE,
    privkey        TEXT NOT NULL,
    pubkey         TEXT NOT NULL,
    key_generation BIGINT NOT NULL,
    last_rotated_at DOUBLE PRECISION NOT NULL,
    revoked        BOOLEAN NOT NULL DEFAULT FALSE
);
INSERT INTO meta (id, config_epoch) VALUES (1, 0)
    ON CONFLICT (id) DO NOTHING;
"""

# Single-statement allocation (§4.6.2). SKIP LOCKED makes concurrent
# pickers choose distinct free rows instead of deadlocking; the PK on
# internal_ip is the hard backstop.
ALLOC_SQL = """
INSERT INTO ip_leases (internal_ip, peer_uuid, leased_at)
SELECT pick.ip, %s, %s
FROM (
    SELECT %s || g AS ip
    FROM generate_series(1, %s) AS g
    WHERE NOT EXISTS (
        SELECT 1 FROM ip_leases l
        WHERE l.internal_ip = %s || g
          AND (l.peer_uuid IS NOT NULL OR l.lease_expires > %s)
    )
    ORDER BY g
    LIMIT 1
    FOR UPDATE SKIP LOCKED
) pick
RETURNING internal_ip
"""

# Bounded retries when two fronts race for the same free IP (PK backstop).
# Each retry re-picks under READ COMMITTED and sees the winner's row.
_ALLOC_RETRIES = 8

APPROVALS_SQL = """
CREATE TABLE IF NOT EXISTS approvals (
    id           SERIAL PRIMARY KEY,
    peer_uuid    UUID NOT NULL REFERENCES peers(peer_uuid) ON DELETE CASCADE,
    kind         TEXT NOT NULL,          -- 'route' | 'exit' | ...
    detail       JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL DEFAULT 'pending',  -- pending|approved|denied
    requested_at DOUBLE PRECISION NOT NULL,
    decided_at   DOUBLE PRECISION,
    UNIQUE (peer_uuid, kind, detail)
);
"""


class PoolExhaustedError(RuntimeError):
    """No free internal_ip in the mesh pool. Explicit, typed (T10)."""

    code = 409


class PgStore:
    """Linearizable authoritative store. Thread-safe via one conn + lock."""

    def __init__(self, dsn, acls_file=None, prefix=None, netmask=None,
        connect_timeout=3):
        self.dsn = dsn
        self.prefix = (prefix or shared.INTERNAL_NETWORK).rsplit(".", 1)[0] + "."
        host_bits = 32 - (netmask or shared.INTERNAL_NETMASK)
        self.pool_size = (1 << host_bits) - 2  # .1 .. .254 for a /24
        self.connect_timeout = connect_timeout
        self.acls = AclEngine(acls_file)
        self.lock = threading.RLock()
        self._conn = None
        self._drv = self.driver()  # fail fast if no driver installed
        self._ensure_schema()

    # -- driver / connection plumbing -------------------------------------

    @staticmethod
    def driver():
        try:
            import psycopg as drv
            return drv
        except ImportError:
            pass
        try:
            import psycopg2 as drv
            return drv
        except ImportError as e:  # pragma: no cover - env without drivers
            raise StoreUnavailable(
                "no Postgres driver installed (pip install 'psycopg[binary]' "
                "or psycopg2)") from e

    def _ensure_drv(self):
        if self._drv is None:
            self._drv = self.driver()
        return self._drv

    def _connect(self):
        if self._conn is not None:
            return self._conn
        try:
            drv = self.driver()
            self._drv = drv
            self._conn = drv.connect(
                self.dsn, connect_timeout=self.connect_timeout)
            # Autocommit + explicit BEGIN/COMMIT (_Txn) for the atomic
            # paths. Without this, every plain read leaves an implicit
            # transaction open and a leaked connection can block TRUNCATE,
            # DDL, or another writer's row locks indefinitely.
            self._conn.autocommit = True
            logger.info("HA store: connected to Postgres")
        except StoreUnavailable:
            raise
        except Exception as e:
            self._conn = None
            raise StoreUnavailable(f"store unreachable: {e}") from e
        return self._conn

    def _reset_conn(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
        self._conn = None

    class _Txn:
        def __init__(self, store):
            self.s = store

        def __enter__(self):
            s = self.s
            cur = s._conn.cursor()
            cur.execute("BEGIN")
            return cur

        def __exit__(self, exc_type, exc, tb):
            cur = self.s._conn.cursor()
            if exc_type is None:
                cur.execute("COMMIT")
            else:
                try:
                    cur.execute("ROLLBACK")
                except Exception:
                    self.s._reset_conn()
            cur.close()
            return False

    def _begin(self):
        return self._Txn(self)

    def _exec_retry(self, cur, sql, args=None):
        """execute with one reconnect-and-replay on connection loss."""
        try:
            cur.execute(sql, args or ())
        except self._drv.errors.OperationalError:
            self._reset_conn()
            self._conn = self._connect()
            cur = self._conn.cursor()
            cur.execute(sql, args or ())
        return cur

    # -- schema / epoch ----------------------------------------------------

    def _ensure_schema(self):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                for stmt in (SCHEMA + APPROVALS_SQL).split(";"):
                    if stmt.strip():
                        cur.execute(stmt)
                conn.commit()
            except Exception as e:
                conn.rollback()
                raise StoreUnavailable(f"schema init failed: {e}") from e
            finally:
                cur.close()

    def next_epoch(self, cur=None):
        """Bump and return the global config_epoch (call inside a txn)."""
        own = cur is None
        if own:
            cur = self._conn.cursor()
        cur.execute(
            "UPDATE meta SET config_epoch = config_epoch + 1 "
            "WHERE id = 1 RETURNING config_epoch")
        row = cur.fetchone()
        if own:
            cur.close()
        return int(row[0])

    # -- security-train / dispatch compatibility --------------------------

    @property
    def epoch(self):
        """Alias for current_epoch() (the server dispatch reads
        ``store.epoch`` on every certified response)."""
        return self.current_epoch()

    @property
    def keys(self):
        """PgStore implements the keystore surface itself
        (get_keypair / get_pubkey / get_prev_pubkey / rotate / revoke)."""
        return self

    def get_prev_pubkey(self, peer_uuid):
        """Rotation-grace lookups FAIL CLOSED on the HA backend: the
        previous pubkey is not retained, so an old-key proof after a
        rotation is rejected instead of silently accepted."""
        return None, 0.0

    def current_epoch(self):
        """Epoch observed by a read (monotonic snapshot anchor)."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT config_epoch FROM meta WHERE id = 1")
                return int(cur.fetchone()[0])
            finally:
                cur.close()

    # -- allocation ---------------------------------------------------------

    def _alloc_ip(self, cur, peer_uuid, now):
        cur.execute(ALLOC_SQL, (str(peer_uuid), now, self.prefix,
                                self.pool_size, self.prefix, now))
        row = cur.fetchone()
        if row is None:
            raise PoolExhaustedError(
                f"IP pool {self.prefix}1..{self.prefix}{self.pool_size} "
                f"exhausted ({self.pool_size} addresses)")
        return row[0]

    # -- peer mutations ------------------------------------------------------

    def is_key_expired(self, uid):
        """R2.5 node-key expiry is enforced by the local PeersStore only;
        the Postgres HA backend predates it and tracks no expiry, so keys
        never read as expired (explicit contract, not a missing attribute).
        """
        return False

    def register(self, name, pubkey, endpoint, local_endpoint=None,
                 key_expiry_days=None):
        """Register a peer. Returns (ok, response) like PeersStore.

        pubkey: the peer's WireGuard public key. A server-managed keypair
        is also created for S0-era get_keys compatibility; client-side
        key ownership arrives with S0's announce_key flow.

        key_expiry_days: R2.4/R2.5 wire field. The HA/Postgres backend
        predates node-key expiry and enforces none, so a request that
        actually asks for a bounded lifetime is refused (fail closed)
        rather than silently ignored.
        """
        if key_expiry_days is not None:
            return False, {"status": "error", "code": "not_supported",
                           "msg": "key expiry is not enforced by the "
                                  "Postgres HA backend; use the local "
                                  "store or omit key_expiry_days"}
        node_uuid = str(uuidlib.uuid4())
        now = time.time()
        privkey, gen_pubkey = generate_keypair()
        last_exc = None
        # The PK on ip_leases.internal_ip is the hard backstop: two fronts
        # can pick the same free address concurrently (FOR UPDATE SKIP
        # LOCKED cannot lock a row that does not exist yet). We never let
        # the duplicate reach the wire — the loser retries and picks the
        # next free address.
        for _attempt in range(_ALLOC_RETRIES):
            with self.lock:
                self._connect()
                try:
                    with self._begin() as cur:
                        cur.execute("SELECT 1 FROM peers WHERE name = %s",
                                    (name,))
                        if cur.fetchone():
                            return False, {"status": "error",
                                           "msg": "Name already taken"}
                        internal_ip = self._alloc_ip(cur, node_uuid, now)
                        meta = json.dumps({"bytes_rx": 0, "bytes_tx": 0})
                        cur.execute(
                            "INSERT INTO peers (peer_uuid, name, pubkey, endpoint,"
                            " local_endpoint, online, last_hello, registered_at,"
                            " meta) VALUES (%s,%s,%s,%s,%s,TRUE,%s,%s,%s::jsonb)",
                            (node_uuid, name, pubkey, endpoint, local_endpoint,
                             now, now, meta))
                        cur.execute(
                            "INSERT INTO keys (peer_uuid, privkey, pubkey,"
                            " key_generation, last_rotated_at) "
                            "VALUES (%s,%s,%s,1,%s)",
                            (node_uuid, privkey, gen_pubkey, now))
                        epoch = self.next_epoch(cur)
                    return True, {"status": "ok", "internal_ip": internal_ip,
                                  "uuid": node_uuid, "name": name,
                                  "epoch": epoch}
                except self._drv.errors.UniqueViolation as e:
                    # Transaction already aborted by _begin().__exit__.
                    text = str(e)
                    if "peers_name_key" in text:
                        return False, {"status": "error",
                                       "msg": "Name already taken"}
                    if "ip_leases_peer_uuid_key" in text:
                        return False, {"status": "error",
                                       "msg": "Peer already has a lease"}
                    if "ip_leases_pkey" in text:
                        last_exc = e
                        continue  # lost the race for that IP; retry pick
                    raise
                except PoolExhaustedError:
                    raise
                except self._drv.errors.OperationalError as e:
                    self._reset_conn()
                    raise StoreUnavailable(f"store unreachable: {e}") from e
        raise StoreUnavailable(
            f"IP allocation lost the race {_ALLOC_RETRIES} times under "
            "contention; retry later"
        ) from last_exc

    def hello(self, name_or_uuid, endpoint, local_endpoint=None,
              nat_type=None, observed_udp_endpoint=None):
        """Heartbeat. Does NOT bump config_epoch: liveness churn is not a
        config/policy mutation, and bumping per-heartbeat would make every
        peer refetch the world each tick. Epoch covers membership, keys,
        ACL/approval and revocation changes.

        S4 fields (``nat_type`` / ``observed_udp_endpoint``) are accepted
        for wire compatibility but NOT persisted: NAT observation tables
        are JSON-backend surface only (see HA-OPERATIONS.md)."""
        now = time.time()
        with self.lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT peer_uuid FROM peers "
                    "WHERE peer_uuid::text = %s OR name = %s",
                    (name_or_uuid, name_or_uuid))
                row = cur.fetchone()
                if not row:
                    return False, {"status": "error",
                                   "msg": "Unknown name or uuid"}
                uid = str(row[0])
                cur.execute(
                    "UPDATE peers SET endpoint=%s, online=TRUE,"
                    " last_hello=%s,"
                    " local_endpoint=COALESCE(%s, local_endpoint) "
                    "WHERE peer_uuid=%s",
                    (endpoint, now, local_endpoint, uid))
                cur.close()
                conn.commit()
                return True, {"status": "ok"}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def rotate_keys(self):
        """Rotate for every online peer (S0 will make this per-peer and
        staggered; kept for API compatibility). Returns rotated entries."""
        rotated = []
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "SELECT p.peer_uuid, p.name FROM peers p "
                        "WHERE p.online = TRUE")
                    online = cur.fetchall()
                    for uid, name in online:
                        privkey, pubkey = generate_keypair()
                        cur.execute(
                            "UPDATE keys SET privkey=%s, pubkey=%s, "
                            "key_generation = key_generation + 1, "
                            "last_rotated_at=%s, revoked=FALSE "
                            "WHERE peer_uuid=%s "
                            "RETURNING key_generation",
                            (privkey, pubkey, time.time(), str(uid)))
                        row = cur.fetchone()
                        if row:
                            gen = int(row[0])
                            cur.execute(
                                "UPDATE peers SET pubkey=%s "
                                "WHERE peer_uuid=%s", (pubkey, str(uid)))
                            rotated.append({"uuid": str(uid), "name": name,
                                            "pubkey": pubkey,
                                            "key_generation": gen,
                                            "privkey": privkey})
                    if online:
                        self.next_epoch(cur)
                return rotated
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def timeout_check(self, timeout=None):
        """Mark stale peers offline. Liveness transition, not a config
        mutation: no epoch bump (same rationale as hello())."""
        now = time.time()
        limit = now - (timeout or shared.HEARTBEAT_TIMEOUT)
        with self.lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE peers SET online = FALSE "
                    "WHERE online = TRUE AND last_hello < %s", (limit,))
                conn.commit()
                cur.close()
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    # -- key management ------------------------------------------------------

    def create_keypair(self, peer_uuid):
        privkey, pubkey = generate_keypair()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "INSERT INTO keys (peer_uuid, privkey, pubkey, "
                        "key_generation, last_rotated_at, revoked) "
                        "VALUES (%s,%s,%s,1,%s,FALSE) "
                        "ON CONFLICT (peer_uuid) DO UPDATE SET "
                        "privkey=EXCLUDED.privkey, pubkey=EXCLUDED.pubkey, "
                        "key_generation=1, last_rotated_at=%s, revoked=FALSE",
                        (str(peer_uuid), privkey, pubkey, time.time(),
                         time.time()))
                    self.next_epoch(cur)
                return privkey, pubkey
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def set_keypair(self, peer_uuid, privkey, pubkey, generation,
                    last_rotated_at=None, revoked=False):
        """Direct keyset (migration path)."""
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "INSERT INTO keys (peer_uuid, privkey, pubkey, "
                        "key_generation, last_rotated_at, revoked) "
                        "VALUES (%s,%s,%s,%s,%s,%s) "
                        "ON CONFLICT (peer_uuid) DO UPDATE SET "
                        "privkey=EXCLUDED.privkey, pubkey=EXCLUDED.pubkey, "
                        "key_generation=EXCLUDED.key_generation, "
                        "last_rotated_at=EXCLUDED.last_rotated_at, "
                        "revoked=EXCLUDED.revoked",
                        (str(peer_uuid), privkey, pubkey,
                         int(generation),
                         last_rotated_at or time.time(), bool(revoked)))
                    self.next_epoch(cur)
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def rekey_peer(self, peer_uuid):
        """Explicit fresh keypair for one peer (migration re-key).

        Returns (privkey, pubkey, new_generation). Bumps generation.
        """
        privkey, pubkey = generate_keypair()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "UPDATE keys SET privkey=%s, pubkey=%s, "
                        "key_generation = key_generation + 1, "
                        "last_rotated_at=%s, revoked=FALSE "
                        "WHERE peer_uuid=%s RETURNING key_generation",
                        (privkey, pubkey, time.time(), str(peer_uuid)))
                    row = cur.fetchone()
                    if not row:
                        raise KeyError(f"no key entry for {peer_uuid}")
                    gen = int(row[0])
                    cur.execute("UPDATE peers SET pubkey=%s WHERE peer_uuid=%s",
                                (pubkey, str(peer_uuid)))
                    self.next_epoch(cur)
                return privkey, pubkey, gen
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def get_keypair(self, peer_uuid):
        return self._key_row(peer_uuid, want_priv=True)

    def get_pubkey(self, peer_uuid):
        return self._key_row(peer_uuid, want_priv=False)

    def _key_row(self, peer_uuid, want_priv):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute(
                    "SELECT pubkey, key_generation"
                    + (", privkey" if want_priv else "")
                    + " FROM keys WHERE peer_uuid = %s", (str(peer_uuid),))
                row = cur.fetchone()
                if not row:
                    return (None, None, 0) if want_priv else (None, 0)
                if want_priv:
                    return row[2], row[0], int(row[1])
                return row[0], int(row[1])
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def get_peer_keys(self, peer_uuid):
        privkey, pubkey, gen = self.get_keypair(peer_uuid)
        if privkey is None:
            return None
        return {"privkey": privkey, "pubkey": pubkey, "key_generation": gen}

    def rotate(self, peer_uuid):
        """KeyEngine-compatible single-peer rotate."""
        try:
            return self.rekey_peer(peer_uuid)
        except KeyError:
            return None, None, 0

    def revoke(self, peer_uuid):
        self._set_revoked(peer_uuid, True)

    def clear_revocation(self, peer_uuid):
        self._set_revoked(peer_uuid, False)

    def _set_revoked(self, peer_uuid, value):
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute("UPDATE keys SET revoked=%s "
                                "WHERE peer_uuid=%s",
                                (bool(value), str(peer_uuid)))
                    self.next_epoch(cur)
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def is_revoked(self, peer_uuid):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT revoked FROM keys WHERE peer_uuid=%s",
                            (str(peer_uuid),))
                row = cur.fetchone()
                return True if row is None else bool(row[0])
            finally:
                cur.close()

    # -- admin revocation management (F-2) ---------------------------------
    #
    # Same effects contract as PeersStore.revoke_peer/unrevoke_peer:
    # credentials denied (get_peer_keys + the auth gate via keys.revoked),
    # the peer disappears from every other peer's peer list AND from DNS
    # (revoked filter in the peer views + online=FALSE), and heartbeats /
    # re-registration are rejected by the auth gate. The auth gate checks
    # is_revoked BEFORE dispatch, so online stays FALSE until the peer's
    # next successful hello, which a revoked peer cannot send.

    def _resolve_peer(self, cur, name_or_uuid):
        """Resolve a name or uuid to (peer_uuid, name) inside a txn."""
        if not name_or_uuid:
            return None
        cur.execute(
            "SELECT peer_uuid, name FROM peers "
            "WHERE peer_uuid::text = %s OR name = %s",
            (name_or_uuid, name_or_uuid))
        row = cur.fetchone()
        return (str(row[0]), row[1]) if row else None

    def _resolve_viewer(self, cur, source_name, source_uuid):
        """Resolve a VIEWER identity to (uuid, canonical name, revoked).

        Mirrors PeersStore._get_peers_impl resolution order exactly:
        source_uuid first, then source_name (which may itself be a uuid
        or a name); the first identifier that resolves wins. AclEngine
        matches peer NAMES, so every ACL path must evaluate against the
        canonical name, never the raw identifier — production dispatch
        (server._dispatch_peer) passes ONLY the authenticated uuid.

        Returns (None, None, False) for an unresolvable identity.
        """
        for ident in (source_uuid, source_name):
            if not ident:
                continue
            cur.execute(
                "SELECT p.peer_uuid::text, p.name, "
                " COALESCE(k.revoked, FALSE) "
                "FROM peers p "
                "LEFT JOIN keys k ON k.peer_uuid = p.peer_uuid "
                "WHERE p.peer_uuid::text = %s OR p.name = %s",
                (ident, ident))
            row = cur.fetchone()
            if row:
                return str(row[0]), row[1], bool(row[2])
        return None, None, False

    def revoke_peer(self, name_or_uuid):
        """Revoke a peer by name or uuid. One transaction: flags the
        keyset revoked, marks the peer offline, bumps config_epoch."""
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    resolved = self._resolve_peer(cur, name_or_uuid)
                    if resolved is None:
                        return False, {"status": "error",
                                       "msg": "Unknown name or uuid"}
                    uid, name = resolved
                    cur.execute("UPDATE keys SET revoked = TRUE "
                                "WHERE peer_uuid = %s", (uid,))
                    cur.execute("UPDATE peers SET online = FALSE "
                                "WHERE peer_uuid = %s", (uid,))
                    self.next_epoch(cur)
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
        logger.info("Peer revoked: %s (%s)", name, uid)
        return True, {
            "status": "ok",
            "uuid": uid,
            "name": name,
            "revoked": True,
        }

    def unrevoke_peer(self, name_or_uuid):
        """Lift a revocation. Server-side only: there is NO automatic
        client recovery (same contract as PeersStore.unrevoke_peer — the
        revoked daemon wiped its keypair and never re-registers on its
        own; see README 'Recovering a revoked node').

        online deliberately stays FALSE: the entry returns to other
        peers' views only when the peer itself checks in again, mirroring
        the JSON backend."""
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    resolved = self._resolve_peer(cur, name_or_uuid)
                    if resolved is None:
                        return False, {"status": "error",
                                       "msg": "Unknown name or uuid"}
                    uid, name = resolved
                    cur.execute("UPDATE keys SET revoked = FALSE "
                                "WHERE peer_uuid = %s", (uid,))
                    self.next_epoch(cur)
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
        logger.info("Revocation lifted: %s (%s)", name, uid)
        return True, {
            "status": "ok",
            "uuid": uid,
            "name": name,
            "revoked": False,
            # Contract (see docstring): the client is NOT recovered by
            # this call; the operator must restore credentials or
            # re-enroll the node manually.
            "recovery": "manual",
        }

    # -- reads ---------------------------------------------------------------

    def _peer_rows(self, online_only=False):
        conn = self._connect()
        cur = conn.cursor()
        try:
            # k.revoked (13th column): peer VIEWS must exclude revoked
            # entries (JSON backend drops them from all lists immediately);
            # get_status keeps showing them, flagged, for the dashboard.
            cur.execute(
                "SELECT p.peer_uuid, p.name, p.pubkey, p.endpoint, "
                " p.local_endpoint, p.online, p.last_hello, p.registered_at, "
                " p.meta, l.internal_ip, k.pubkey, k.key_generation, "
                " COALESCE(k.revoked, FALSE) "
                "FROM peers p "
                "LEFT JOIN ip_leases l ON l.peer_uuid = p.peer_uuid "
                "LEFT JOIN keys k ON k.peer_uuid = p.peer_uuid"
                + (" WHERE p.online = TRUE" if online_only else "")
                + " ORDER BY p.name")
            return cur.fetchall()
        finally:
            cur.close()

    def get_peers(self, source_name=None, source_uuid=None,
                  include_self=False):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                viewer_uuid, viewer_name, viewer_revoked = \
                    self._resolve_viewer(cur, source_name, source_uuid)
            finally:
                cur.close()
            if viewer_revoked:
                # Fail-closed defense-in-depth, JSON parity: a revoked
                # identity never receives a peer list (unified contract:
                # server turns None into the revoked AuthError).
                logger.warning("get_peers from revoked peer %s; denied",
                               viewer_name)
                return None
            if viewer_name is None:
                logger.warning(
                    "get_peers from unresolvable identity %r; "
                    "returning no peers", source_uuid or source_name)
                return []
            rows = self._peer_rows(online_only=True)
            candidates = []
            for (uid, name, pubkey, endpoint, local_endpoint, _online,
                 _lh, _ra, _meta, ip, kpub, kgen, revoked) in rows:
                if revoked:
                    # Revoked peers are dropped from every peer list the
                    # instant the flag lands (same as the JSON backend).
                    continue
                uid = str(uid)
                if not include_self and uid == viewer_uuid:
                    continue
                candidates.append({
                    "name": name,
                    "uuid": uid,
                    "pubkey": kpub or pubkey,
                    "endpoint": endpoint,
                    "local_endpoint": local_endpoint,
                    "internal_ip": ip,
                    "allowed_ips": (ip + "/32") if ip else None,
                    "key_generation": int(kgen) if kgen else 0,
                })
            # ACL rules match peer NAMES: filter against the resolved
            # canonical name, never the raw identifier (F-1).
            return self.acls.filter_peers(viewer_name, candidates)

    def get_peers_with_epoch(self, source_name=None, source_uuid=None,
                             include_self=False):
        """get_peers + the epoch the read observed (§4.6.3 wire contract).

        Single transaction with REPEATABLE READ so peers and epoch cannot
        interleave (an epoch must certify the payload it ships with).
        """
        with self.lock:
            conn = self._connect()
            try:
                # A prior read may have left an implicit transaction open
                # (psycopg autocommit=False); BEGIN ISOLATION would then
                # fail with ActiveSqlTransaction. The store lock guarantees
                # no in-flight multi-statement txn here.
                conn.rollback()
                cur = conn.cursor()
                cur.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
                try:
                    cur.execute("SELECT config_epoch FROM meta WHERE id=1")
                    epoch = int(cur.fetchone()[0])
                finally:
                    cur.close()
                peers = self._peer_rows_filtered(conn, source_name,
                                                 source_uuid, include_self)
                cur = conn.cursor()
                cur.execute("COMMIT")
                cur.close()
                return epoch, peers
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
            except Exception:
                try:
                    conn.cursor().execute("ROLLBACK")
                except Exception:
                    self._reset_conn()
                raise

    def _peer_rows_filtered(self, conn, source_name, source_uuid,
                            include_self):
        cur = conn.cursor()
        try:
            viewer_uuid, viewer_name, viewer_revoked = \
                self._resolve_viewer(cur, source_name, source_uuid)
        finally:
            cur.close()
        if viewer_revoked:
            # Unified revoked contract (JSON parity): None, not [].
            logger.warning("get_peers from revoked peer %s; denied",
                           viewer_name)
            return None
        if viewer_name is None:
            logger.warning(
                "get_peers from unresolvable identity %r; returning no peers",
                source_uuid or source_name)
            return []
        cur = conn.cursor()
        cur.execute(
            "SELECT p.peer_uuid, p.name, p.pubkey, p.endpoint, "
            " p.local_endpoint, l.internal_ip, k.pubkey, k.key_generation "
            "FROM peers p "
            "LEFT JOIN ip_leases l ON l.peer_uuid = p.peer_uuid "
            "LEFT JOIN keys k ON k.peer_uuid = p.peer_uuid "
            "WHERE p.online = TRUE AND k.revoked IS NOT TRUE "
            "ORDER BY p.name")
        rows = cur.fetchall()
        cur.close()
        candidates = []
        for (uid, name, pubkey, endpoint, local_endpoint, ip,
             kpub, kgen) in rows:
            uid = str(uid)
            if not include_self and uid == viewer_uuid:
                continue
            candidates.append({
                "name": name, "uuid": uid, "pubkey": kpub or pubkey,
                "endpoint": endpoint, "local_endpoint": local_endpoint,
                "internal_ip": ip,
                "allowed_ips": (ip + "/32") if ip else None,
                "key_generation": int(kgen) if kgen else 0,
            })
        # ACL rules match peer NAMES: filter against the resolved
        # canonical name, never the raw identifier (F-1).
        return self.acls.filter_peers(viewer_name, candidates)

    def get_status(self):
        with self.lock:
            self._connect()
            rows = self._peer_rows()
            epoch = self.current_epoch()
        peers = []
        now = time.time()
        for (uid, name, pubkey, endpoint, _le, online, last_hello,
             registered_at, meta, ip, _kp, _kg, revoked) in rows:
            peers.append({
                "name": name, "uuid": str(uid), "internal_ip": ip,
                "pubkey": pubkey, "endpoint": endpoint,
                "online": bool(online),
                # Dashboard surface (F-2): revoked peers stay VISIBLE in
                # status, flagged; only the peer VIEWS drop them.
                "revoked": bool(revoked),
                "last_hello": last_hello or 0,
                "time_since_hello": round(now - (last_hello or 0), 1),
                "registered_at": registered_at or 0,
                "bytes_rx": (meta or {}).get("bytes_rx", 0),
                "bytes_tx": (meta or {}).get("bytes_tx", 0),
            })
        peers.sort(key=lambda p: (not p["online"], p["name"]))
        online_count = sum(1 for p in peers if p["online"])
        return {
            "uptime": None,  # stateless API: process uptime is meaningless
            "epoch": epoch,
            "total_peers": len(peers),
            "online": online_count,
            "offline": len(peers) - online_count,
            "peers": peers,
        }

    def get_dns_records(self):
        with self.lock:
            self._connect()
            rows = self._peer_rows(online_only=True)
        records = {}
        for row in rows:
            # _peer_rows column order: peer_uuid, name, pubkey, endpoint,
            # local_endpoint, online, last_hello, registered_at, meta,
            # internal_ip, k.pubkey, k.key_generation, revoked -> 9/12.
            # (The old `*_rest` read of index 5 grabbed registered_at —
            # DNS records mapped names to timestamps. t_f7bba1a6.)
            if row[12]:  # revoked column (F-2): DNS stops resolving
                continue  # revoked peers (JSON parity)
            uid, name, ip = row[0], row[1], row[9]
            if ip:
                records[name.lower()] = ip
                records[str(uid)[:8]] = ip
        return records

    def list_leases(self):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT internal_ip, peer_uuid FROM ip_leases "
                            "WHERE peer_uuid IS NOT NULL ORDER BY internal_ip")
                return [(r[0], str(r[1]) if r[1] else None)
                        for r in cur.fetchall()]
            finally:
                cur.close()

    def ensure_epoch(self, floor):
        """Raise config_epoch to at least ``floor`` (migration import)."""
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "UPDATE meta SET config_epoch = "
                        "GREATEST(config_epoch, %s) WHERE id = 1",
                        (int(floor),))
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def import_peer_with_lease(self, peer_uuid, name, pubkey, internal_ip,
                               endpoint=None, local_endpoint=None,
                               online=False, last_hello=0, registered_at=0,
                               meta=None):
        """Migration insert: peers row + BOUND ip_lease row atomically.

        The PK on ip_leases.internal_ip makes a duplicate IP across a
        migration + live traffic impossible — the whole transaction fails
        loudly instead of double-assigning.
        """
        now = time.time()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "INSERT INTO peers (peer_uuid, name, pubkey, "
                        "endpoint, local_endpoint, online, last_hello, "
                        "registered_at, meta) VALUES (%s,%s,%s,%s,%s,%s,%s,"
                        "%s,%s::jsonb) ON CONFLICT (peer_uuid) DO NOTHING",
                        (str(peer_uuid), name, pubkey, endpoint,
                         local_endpoint, bool(online), float(last_hello or 0),
                         float(registered_at or 0),
                         json.dumps(meta or {})))
                    cur.execute(
                        "INSERT INTO ip_leases (internal_ip, peer_uuid, "
                        "leased_at) VALUES (%s,%s,%s) "
                        "ON CONFLICT (internal_ip) DO UPDATE SET "
                        "peer_uuid = EXCLUDED.peer_uuid "
                        "WHERE ip_leases.peer_uuid IS NULL",
                        (internal_ip, str(peer_uuid), now))
                    cur.execute("SELECT peer_uuid FROM ip_leases "
                                "WHERE internal_ip = %s", (internal_ip,))
                    owner = cur.fetchone()[0]
                    if str(owner) != str(peer_uuid):
                        raise RuntimeError(
                            f"IP {internal_ip} already leased to {owner}; "
                            f"refusing migration for {name} "
                            f"(duplicate-lease guard)")
                    self.next_epoch(cur)
            except self._drv.errors.UniqueViolation as e:
                if "peers_name_key" in str(e):
                    raise RuntimeError(
                        f"name {name!r} already taken in store") from e
                raise
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    # -- approvals (linearizable + epoch, per §4.6.1 policy row) ------------

    def request_approval(self, peer_uuid, kind, detail=None):
        now = time.time()
        detail = json.dumps(detail or {})
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "INSERT INTO approvals (peer_uuid, kind, detail, "
                        "status, requested_at) VALUES (%s,%s,%s::jsonb,"
                        "'pending',%s) ON CONFLICT (peer_uuid, kind, detail) "
                        "DO UPDATE SET status='pending', requested_at=%s, "
                        "decided_at=NULL RETURNING id",
                        (str(peer_uuid), kind, detail, now, now))
                    aid = cur.fetchone()[0]
                    epoch = self.next_epoch(cur)
                return {"status": "ok", "approval_id": aid, "epoch": epoch}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def decide_approval(self, approval_id, approve):
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "UPDATE approvals SET status=%s, decided_at=%s "
                        "WHERE id=%s RETURNING peer_uuid, kind, detail",
                        ("approved" if approve else "denied", time.time(),
                         int(approval_id)))
                    row = cur.fetchone()
                    if not row:
                        return {"status": "error", "msg": "Unknown approval"}
                    epoch = self.next_epoch(cur)
                return {"status": "ok", "epoch": epoch}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def list_approvals(self, peer_uuid=None):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                if peer_uuid:
                    cur.execute(
                        "SELECT id, peer_uuid, kind, detail, status "
                        "FROM approvals WHERE peer_uuid=%s ORDER BY id",
                        (str(peer_uuid),))
                else:
                    cur.execute("SELECT id, peer_uuid, kind, detail, status "
                                "FROM approvals ORDER BY id")
                return [{"id": r[0], "peer_uuid": str(r[1]), "kind": r[2],
                         "detail": r[3], "status": r[4]}
                        for r in cur.fetchall()]
            finally:
                cur.close()

    # -- misc API compatibility ----------------------------------------------

    def reload_acls(self):
        self.acls.reload()

    def try_reload_acls(self):
        """Audit-friendly reload (R2.7); see AclEngine.reload_and_diff."""
        return self.acls.reload_and_diff()

    def get_topology(self):
        with self.lock:
            self._connect()
            rows = self._peer_rows()
        nodes, names = [], []
        for row in rows:
            # Same _peer_rows column order as get_dns_records:
            # internal_ip is index 9, NOT 5 (registered_at). t_f7bba1a6.
            uid, name, ip = row[0], row[1], row[9]
            nodes.append({"name": name, "uuid": str(uid),
                          "internal_ip": ip, "online": bool(row[5]),
                          "_k": str(uid)})
            names.append(name)
        edges = []
        for src in nodes:
            for dst in nodes:
                if src["uuid"] == dst["uuid"]:
                    continue
                edges.append({"from": src["uuid"], "to": dst["uuid"],
                              "allowed": self.acls.is_allowed(src["name"],
                                                              dst["name"])})
        return {"nodes": nodes, "edges": edges,
                "rules": self.acls.get_rules_data(names)}
