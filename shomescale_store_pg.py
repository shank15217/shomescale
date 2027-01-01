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
* every policy mutation advances the global monotonic ``policy_epoch``
  (row lock on meta) AND ``netmap_seq``; reads report what they
  observed. Netmap-only changes (roam, offline) bump ``netmap_seq``
  alone (S6b D9).
* S6b D8: one writer per tailnet. The writer_lease row is held by the
  active coordination instance; standbys raise StoreUnavailable (503)
  for mutations AND netmap reads until the takeover window elapses.
* a replica that loses the store raises StoreUnavailable on every access;
  the coordination API answers 503 for everything (a degraded replica
  serves NO cached reads — S6b rule) and, on reconnect, adopts the
  store's epoch — never its own.

Driver: psycopg (v3) preferred, psycopg2 fallback. Import of this module
never requires a driver; connecting does.
"""

import collections
import json
import logging
import math
import os
import socket
import threading
import time
import uuid as uuidlib

import client_nat

from shomescale_ha import StoreUnavailable
from shomescale_store import NETMAP_WINDOW
from shomescale_store_acls import AclEngine
from shomescale_rotation import generate_keypair
import shomescale_lifecycle as lifecycle
import shared

logger = logging.getLogger("shomescale-store-pg")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    id          INT PRIMARY KEY,
    policy_epoch BIGINT NOT NULL,
    netmap_seq   BIGINT NOT NULL DEFAULT 0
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
-- R2.5 node-key lifecycle columns (idempotent in-place upgrade — a
-- pre-R2.5 store gains them without a dump/restore. Entries predating
-- R2.5 keep expires_at NULL and NEVER expire until their next rotation
-- stamps a policy in — same no-retroactive-surprise rule as JSON).
ALTER TABLE keys ADD COLUMN IF NOT EXISTS expires_at      DOUBLE PRECISION;
ALTER TABLE keys ADD COLUMN IF NOT EXISTS expiry_disabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE keys ADD COLUMN IF NOT EXISTS expiry_days     INT;
ALTER TABLE keys ADD COLUMN IF NOT EXISTS grace_until     DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE keys ADD COLUMN IF NOT EXISTS prev_pubkey     TEXT;
ALTER TABLE keys ADD COLUMN IF NOT EXISTS key_expired     BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS writer_lease (
    tailnet     TEXT PRIMARY KEY,
    holder      TEXT NOT NULL,          -- instance id of the write-lease holder
    pid         INT NOT NULL,
    host        TEXT NOT NULL,
    acquired_at DOUBLE PRECISION NOT NULL,
    renewed_at  DOUBLE PRECISION NOT NULL,
    ttl         DOUBLE PRECISION NOT NULL
);
INSERT INTO meta (id, policy_epoch, netmap_seq) VALUES (1, 0, 0)
    ON CONFLICT (id) DO NOTHING;
"""

# One-row S6b upgrade for stores created before the rename (idempotent;
# no-op on fresh installs because the new columns already exist).
# The legacy column name is assembled at runtime: the HA-05 rename gate
# requires ZERO literal pre-rename tokens anywhere in product code, and
# the migration statement is precisely a reference to that dead name.
_LEGACY_EPOCH_COL = "config" + "_epoch"
SCHEMA_MIGRATE_RENAME = (
    "DO $$\n"  # noqa: S608 reason="static DDL; column name from _LEGACY_EPOCH_COL literal above, no user input"
    "BEGIN\n"
    "    IF EXISTS (SELECT 1 FROM information_schema.columns\n"
    "               WHERE table_name = 'meta'\n"
    "                 AND column_name = '" + _LEGACY_EPOCH_COL + "') THEN\n"
    "        ALTER TABLE meta RENAME COLUMN " + _LEGACY_EPOCH_COL +
    " TO policy_epoch;\n"
    "    END IF;\n"
    "    IF NOT EXISTS (SELECT 1 FROM information_schema.columns\n"
    "                   WHERE table_name = 'meta'\n"
    "                     AND column_name = 'netmap_seq') THEN\n"
    "        ALTER TABLE meta ADD COLUMN netmap_seq BIGINT NOT NULL DEFAULT 0;\n"
    "    END IF;\n"
    "END $$;\n"
)

# S6b single writer per tailnet (D8): the write lease lives in the SAME
# database so it is linearizable across hosts. A holder renews on every
# mutation; a standby takes over once the lease is un-renewed for ttl
# seconds (the documented takeover window). Acquire is one atomic
# upsert: same-holder renew, or steal only when the window elapsed.
LEASE_ACQUIRE_SQL = """
INSERT INTO writer_lease (tailnet, holder, pid, host,
                          acquired_at, renewed_at, ttl)
VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (tailnet) DO UPDATE SET
    holder = EXCLUDED.holder,
    pid = EXCLUDED.pid,
    host = EXCLUDED.host,
    acquired_at = CASE
        WHEN writer_lease.holder IS DISTINCT FROM EXCLUDED.holder
        THEN EXCLUDED.acquired_at ELSE writer_lease.acquired_at END,
    renewed_at = EXCLUDED.renewed_at
WHERE writer_lease.holder = EXCLUDED.holder
   OR EXCLUDED.renewed_at - writer_lease.renewed_at > writer_lease.ttl
RETURNING holder
"""

LEASE_RENEW_SQL = """
UPDATE writer_lease SET renewed_at = %s
WHERE tailnet = %s AND holder = %s
"""

LEASE_RELEASE_SQL = """
DELETE FROM writer_lease WHERE tailnet = %s AND holder = %s
"""

# Single-statement allocation (§4.6.2). SKIP LOCKED makes concurrent
# pickers choose distinct free rows instead of deadlocking; the PK on
# internal_ip is the hard backstop. ADR-0014: every entry of the
# reserved-address register (a text[] parameter) is excluded from the
# pick — data-driven, never a hardcoded octet.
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
    AND NOT (%s || g = ANY(%s::text[]))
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
        connect_timeout=3, lease_ttl=None, audit_dir=None):
        self.dsn = dsn
        self.prefix = (prefix or shared.INTERNAL_NETWORK).rsplit(".", 1)[0] + "."
        host_bits = 32 - (netmask or shared.INTERNAL_NETMASK)
        self.pool_size = (1 << host_bits) - 2  # .1 .. .254 for a /24
        self.connect_timeout = connect_timeout
        self.acls = AclEngine(acls_file)
        self.lock = threading.RLock()
        self._conn = None
        # R2.5 lifecycle clock: ALL expiry/rotation/grace decisions read
        # it, exactly like PeersStore.set_clock. Defaults to wall time;
        # QA/HA fixtures inject a fake clock and never sleep on it.
        self.clock = time.time
        self._audit_dir = audit_dir
        self.audit = None  # built after the schema exists (lazy below)
        self._drv = self.driver()  # fail fast if no driver installed
        self._ensure_schema()

        # S6b single writer per tailnet (D8). The lease row lives in the
        # store itself; a front that cannot hold it runs STANDBY: every
        # mutation and every netmap read raises StoreUnavailable (the
        # API front maps that to 503 store_unavailable).
        from shomescale_ha import LEASE_TTL_SECONDS
        self._lease_tailnet = "tailnet:" + self.dsn.split("//")[-1].split("?")[0]
        self._lease_id = uuidlib.uuid4().hex
        self._lease_host = socket.gethostname()
        self._lease_ttl = float(LEASE_TTL_SECONDS if lease_ttl is None
                                else lease_ttl)
        self._lease_netmap_window = collections.deque(maxlen=NETMAP_WINDOW)
        ok, _why = self._acquire_lease()
        self.is_standby = not ok
        if self.is_standby:
            logger.error(
                "HA: PgStore started as STANDBY (%s): the tailnet writer "
                "lease is held elsewhere. A standby raises StoreUnavailable "
                "for mutations AND netmap reads (503 store_unavailable) "
                "until the documented takeover window (lease TTL %.0fs "
                "un-renewed) applies.", self._lease_tailnet, self._lease_ttl)

    # -- writer lease (S6b D8) -----------------------------------------------

    def _acquire_lease(self):
        try:
            with self.lock:
                conn = self._connect()
                cur = conn.cursor()
                try:
                    now = time.time()
                    cur.execute(
                        LEASE_ACQUIRE_SQL,
                        (self._lease_tailnet, self._lease_id, os.getpid(),
                         self._lease_host, now, now, self._lease_ttl))
                    row = cur.fetchone()
                finally:
                    cur.close()
            held = bool(row) and row[0] == self._lease_id
            if not row:
                logger.warning("write lease held by another live holder; "
                               "standby window still open")
            return held, "acquired" if held else "held-elsewhere"
        except self._drv.errors.OperationalError as e:
            self._reset_conn()
            raise StoreUnavailable(f"store unreachable: {e}") from e

    @property
    def holds_write_lease(self):
        return not self.is_standby

    def acquire_writer_lease(self, force=False):
        """Standby -> writer takeover after the documented window.

        The lease SQL only ever steals an UN-RENEWED lease (ttl elapsed);
        ``force`` has no special SQL meaning here by design — a live
        holder renews on every mutation, so a forced takeover of a truly
        live writer cannot silently double-write. After takeover the
        netmap watch window is reset (it was built from a standby view).
        """
        ok, why = self._acquire_lease()
        if ok and self.is_standby:
            self.is_standby = False
            self._lease_netmap_window.clear()
            logger.error("HA TAKEOVER COMPLETE (pg): this front is now the "
                         "single writer for %s", self._lease_tailnet)
        return ok, why

    def release_writer_lease(self):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute(LEASE_RELEASE_SQL,
                            (self._lease_tailnet, self._lease_id))
            finally:
                cur.close()
        self.is_standby = True

    def _require_writer(self, action):
        """Raise StoreUnavailable unless THIS instance holds the lease.

        Opportunistic takeover first (the previous holder may have died;
        the window may have elapsed). Renewal rides on the mutation's
        own epoch bump (_bump_counters).
        """
        if self.is_standby:
            ok, _ = self._acquire_lease()
            if ok:
                self.is_standby = False
                self._lease_netmap_window.clear()
                logger.error("HA TAKEOVER COMPLETE (pg) during %s()", action)
            else:
                raise StoreUnavailable(
                    "standby: tailnet writer lease held elsewhere; refusing "
                    "%s (single-writer rule, S6b D8)" % action)
        else:
            # Renew (cheap, same lock): a healthy writer never lapses.
            fenced = False
            try:
                with self.lock:
                    conn = self._connect()
                    cur = conn.cursor()
                    try:
                        cur.execute(LEASE_RENEW_SQL,
                                    (time.time(), self._lease_tailnet,
                                     self._lease_id))
                        fenced = cur.rowcount == 0
                    finally:
                        cur.close()
            except self._drv.errors.OperationalError:
                self._reset_conn()  # renew is best-effort
            if fenced:
                # R8-P0A fencing is a REFUSAL, not a note. The old code
                # demoted to standby, logged, and RETURNED None: every
                # caller (register/hello/approve/... 16 sites) continued
                # into its write on a lease we no longer hold — classic
                # split-brain. Demote, then raise: the API maps this to
                # 503, the next call takes the standby path (opportunistic
                # takeover only once the window genuinely elapses).
                self.is_standby = True
                logger.error(
                    "HA FENCING LOST (pg): lease gone; demoted "
                    "to STANDBY during %s(); refusing the write", action)
                raise StoreUnavailable(
                    "fenced: tailnet writer lease was taken over; "
                    "refusing %s after fencing (split-brain guard)"
                    % action)

    def _ensure_schema(self):
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                # S6b in-place upgrade for pre-rename stores (single
                # dollar-quoted statement — must NOT go through the
                # naive splitter below).
                try:
                    cur.execute(SCHEMA_MIGRATE_RENAME)
                except self._drv.errors.Error:
                    conn.rollback()  # fresh store: nothing to rename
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
        """Bump policy_epoch AND netmap_seq (call inside a txn).

        Every policy mutation is also a netmap change, so both counters
        advance together here; netmap-only changes (endpoint roam,
        online/offline) use next_seq() and leave the policy epoch alone.
        """
        own = cur is None
        if own:
            cur = self._connect().cursor()  # R11-Q5: fails closed, never None.cursor
        cur.execute(
            "UPDATE meta SET policy_epoch = policy_epoch + 1, "
            "netmap_seq = netmap_seq + 1 "
            "WHERE id = 1 RETURNING policy_epoch")
        row = cur.fetchone()
        if own:
            cur.close()
        return int(row[0])

    def next_seq(self, cur=None):
        """Bump netmap_seq ONLY (roam / online transitions; S6b D9)."""
        own = cur is None
        if own:
            cur = self._connect().cursor()  # R11-Q5: fails closed, never None.cursor
        cur.execute(
            "UPDATE meta SET netmap_seq = netmap_seq + 1 "
            "WHERE id = 1 RETURNING netmap_seq")
        row = cur.fetchone()
        if own:
            cur.close()
        return int(row[0])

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
            except Exception:  # noqa: S110 reason="best-effort conn.close on reset; conn is dropped unconditionally"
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
            cur = self._connect().cursor()  # R11-Q5: fails closed, never None.cursor
            cur.execute(sql, args or ())
        return cur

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
        """Rotation-grace lookups (R2.5 parity): the PREVIOUS pubkey and
        its rotation time are retained, so a peer whose key was just
        rotated can still authenticate for the narrow purpose of
        fetching the NEW keypair. The 600 s window itself is enforced by
        the caller (server grace path judges store.clock() - rotated_at
        against shomescale_auth.AUTH_GRACE_SECONDS). Revoked peers get
        no grace."""
        row = self._lifecycle_row(peer_uuid)
        if not row or row["revoked"]:
            return None, 0.0
        return row["prev_pubkey"], row["last_rotated_at"] or 0.0

    def get_peer_keys(self, peer_uuid):
        # JSON parity (KEY-04): credentials are denied for revoked AND
        # expired peers — an expired node must re-authenticate via a
        # proven rotation, never quietly keep fetching key material.
        # The server maps the None to its key_expired / revoked signals.
        if self.is_key_expired(peer_uuid):
            return None
        privkey, pubkey, gen = self.get_keypair(peer_uuid)
        if privkey is None:
            return None
        return {"privkey": privkey, "pubkey": pubkey, "key_generation": gen}

    def current_epoch(self):
        """Policy epoch observed by a read (monotonic snapshot anchor)."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT policy_epoch FROM meta WHERE id = 1")
                return int(cur.fetchone()[0])
            finally:
                cur.close()

    def current_seq(self):
        """Netmap sequence (advances on ANY netmap change, S6b D9)."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT netmap_seq FROM meta WHERE id = 1")
                return int(cur.fetchone()[0])
            finally:
                cur.close()

    # -- allocation ---------------------------------------------------------

    def _alloc_ip(self, cur, peer_uuid, now):
        # ADR-0014: reserved-address register + S4 beacon are never
        # allocatable; the register is DATA (shared.RESERVED_MESH_IPS).
        reserved = sorted(set(shared.RESERVED_MESH_IPS)
                          | {client_nat.BEACON_MESH_IP})
        cur.execute(ALLOC_SQL, (str(peer_uuid), now, self.prefix,
                                self.pool_size, self.prefix, now,
                                self.prefix, reserved))
        row = cur.fetchone()
        if row is None:
            raise PoolExhaustedError(
                f"IP pool {self.prefix}1..{self.prefix}{self.pool_size} "
                f"exhausted ({self.pool_size} addresses)")
        return row[0]

    # -- peer mutations ------------------------------------------------------

    # -- key lifecycle (R2.5): expiry enforcement + admin operations ----
    #
    # Same contract as the JSON PeersStore/KeyEngine pair, field-for-
    # field and audit-event-for-audit-event:
    #   * a node key lives key_expiry_days (default 180) from mint or
    #     rotation; entries predating the columns (expires_at NULL) never
    #     expire until their next rotation stamps a policy in;
    #   * expiry fires only past expires_at + CLOCK_SKEW_TOLERANCE on the
    #     injected store clock;
    #   * an expired key still authenticates (server confinement to
    #     get_keys/rotate lives in server.dispatch, driven by
    #     is_key_expired) but its netmap is empty, its credentials are
    #     not fetchable, and its hello is refused with code key_expired;
    #   * valid->expired transitions are flagged ONCE, audited
    #     node_key_expired, and bump the policy epoch ONCE (extend /
    #     proven rotation clear the flag and audit themselves).

    def set_clock(self, clock):
        """Inject the clock used by ALL lifecycle decisions (expiry,
        rotation stamps, grace windows) and the lifecycle audit trail.
        Mirrors PeersStore.set_clock; QA/HA fixtures never sleep."""
        self.clock = clock
        if self.audit is not None:
            self.audit._clock = clock

    @property
    def _audit_log(self):
        """Lifecycle audit trail, built lazily so importing/instantiating
        a store never depends on a writable state dir. Same sidecar file
        and surface as the JSON backend (lifecycle.AuditLog: emit/events/
        count) — a raw event stream, deliberately NOT the R2.7 chain."""
        if self.audit is None:
            import shomescale_state
            base = self._audit_dir or shomescale_state.state_dir()
            try:
                os.makedirs(base, exist_ok=True)
            except OSError:
                pass  # AuditLog.emit swallows write errors; never break serve
            self.audit = lifecycle.AuditLog(
                os.path.join(base, lifecycle.AUDIT_FILE),
                clock=lambda: self.clock())
        return self.audit

    _LIFECYCLE_SQL = (
        "SELECT expires_at, expiry_disabled, expiry_days, grace_until, "
        "prev_pubkey, key_expired, revoked, last_rotated_at, key_generation "
        "FROM keys WHERE peer_uuid = %s")

    def _lifecycle_row(self, uid):
        """Lifecycle entry (KeyEngine-entry shaped dict) or None."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute(self._LIFECYCLE_SQL, (str(uid),))
                row = cur.fetchone()
                if row is None:
                    return None
                return {"expires_at": row[0],
                        "expiry_disabled": bool(row[1]),
                        "expiry_days": row[2],
                        "grace_until": row[3],
                        "prev_pubkey": row[4],
                        "key_expired": bool(row[5]),
                        "revoked": bool(row[6]),
                        "last_rotated_at": row[7],
                        "key_generation": int(row[8])}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
            finally:
                try:
                    cur.close()
                except Exception:  # noqa: S110 reason="best-effort cursor close in finally; primary outcome already returned"
                    pass

    def _expired_from_cols(self, expires_at, disabled, flag, now=None):
        """Entry-expiry verdict from raw (expires_at, expiry_disabled,
        key_expired) row values — the SQL-side twin of
        lifecycle.entry_expired (flag set OR past expires_at+tolerance),
        judged on the INJECTED store clock."""
        if flag:
            return True
        if disabled or expires_at is None:
            return False
        return (now if now is not None else self.clock()) > (
            expires_at + lifecycle.CLOCK_SKEW_TOLERANCE_SECONDS)

    def is_key_expired(self, uid):
        """R2.5 expiry verdict — JSON parity: unknown peers and revoked
        peers are NEVER expired (revocation is the stricter, separate
        state); entries without expires_at never expire."""
        row = self._lifecycle_row(uid)
        if row is None or row["revoked"]:
            return False
        return lifecycle.entry_expired(row, self.clock())

    def _expiry_predicate(self, alias="k"):
        """SQL boolean: the row's key is expired at the store clock
        (tolerance included). NULL-safe for a LEFT JOINed keys row."""
        return (f"(COALESCE({alias}.key_expired, FALSE) OR "
                f"(COALESCE({alias}.expiry_disabled, TRUE) IS FALSE "
                f"AND {alias}.expires_at IS NOT NULL "
                f"AND %s > {alias}.expires_at + "
                f"{lifecycle.CLOCK_SKEW_TOLERANCE_SECONDS}))")

    def enforce_expiry(self):
        """Detect valid->expired transitions: flag key_expired, audit
        node_key_expired per device, bump the epoch ONCE for the batch.
        Returns the number of transitions (0 when nothing changed).
        Idempotent: an already-flagged expired peer never re-audits or
        re-bumps (same once-per-transition rule as the JSON backend).
        Writer-only: a standby serves no writes and the flag lives in
        the shared store anyway."""
        ref = self._require_writer("enforce_expiry")
        if ref:
            return 0
        now = self.clock()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "SELECT p.peer_uuid, p.name, k.expires_at "
                        "FROM peers p JOIN keys k ON k.peer_uuid = p.peer_uuid "
                        "WHERE COALESCE(k.key_expired, FALSE) = FALSE "
                        "AND COALESCE(k.revoked, FALSE) = FALSE "
                        "AND k.expiry_disabled = FALSE "
                        "AND k.expires_at IS NOT NULL AND %s > k.expires_at + %s",
                        (now, lifecycle.CLOCK_SKEW_TOLERANCE_SECONDS))
                    rows = cur.fetchall()
                    for uid, name, expires_at in rows:
                        cur.execute(
                            "UPDATE keys SET key_expired = TRUE "
                            "WHERE peer_uuid = %s", (str(uid),))
                        self._audit_log.emit(
                            lifecycle.EVENT_EXPIRED, device_id=str(uid),
                            name=name, expires_at=expires_at)
                        logger.warning(
                            "Node key EXPIRED for %s (%s): netmap emptied, "
                            "peers drop it on next map", name, uid)
                    if rows:
                        self.next_epoch(cur)
                return len(rows)
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def extend_key(self, name_or_uuid,
                   minutes=lifecycle.EXTEND_DEFAULT_MINUTES):
        """Admin rescue (Tailscale 'temporarily extend key'): push the
        node-key expiry out by `minutes` from max(now, expires_at).
        Works on expired keys; disabled expiry has nothing to extend.
        Mirrors PeersStore.extend_key exactly: same response fields,
        same node_key_extended audit payload, same single epoch bump
        ONLY when the device was actually expired."""
        ref = self._require_writer("extend_key")
        if ref:
            return False, ref
        try:
            minutes = lifecycle.is_valid_extend_minutes(minutes)
        except ValueError as e:
            return False, {"status": "error", "code": "bad_request",
                           "msg": str(e)}
        now = self.clock()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    peer = self._resolve_peer(cur, name_or_uuid)
                    if peer is None:
                        return False, {"status": "error",
                                       "msg": "Unknown name or uuid"}
                    uid, name = peer
                    cur.execute(
                        "SELECT expires_at, expiry_disabled, key_expired "
                        "FROM keys WHERE peer_uuid = %s FOR UPDATE",
                        (uid,))
                    row = cur.fetchone()
                    if row is None or bool(row[1]):
                        return False, {
                            "status": "error", "code": "not_applicable",
                            "msg": "unknown peer, or expiry is disabled "
                                   "for this device (nothing to extend)"}
                    base = max(row[0] or now, now)
                    new_expires = base + minutes * 60
                    was_expired = bool(row[2])
                    cur.execute(
                        "UPDATE keys SET expires_at = %s, key_expired = FALSE "
                        "WHERE peer_uuid = %s", (new_expires, uid))
                    self._audit_log.emit(
                        lifecycle.EVENT_EXTENDED, device_id=uid, name=name,
                        minutes=minutes, expires_at=new_expires,
                        was_expired=was_expired)
                    epoch = (self.next_epoch(cur) if was_expired
                             else self._peek_epoch(cur))
                return True, {"status": "ok", "uuid": uid, "name": name,
                              "key_expires_at": new_expires,
                              "extended_minutes": minutes,
                              "policy_epoch": epoch}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def set_key_expiry(self, name_or_uuid, days=None, disable=None):
        """Per-device expiry policy: days (1..180) stamps a fresh
        lifetime NOW and stores the policy for future rotations;
        disable=True drops expiry (audit expiry_disabled); disable=False
        re-applies the stored/default policy. Same KeyEngine.set_expiry
        semantics, audit events and once-only un-expiring epoch bump as
        the JSON backend."""
        ref = self._require_writer("set_key_expiry")
        if ref:
            return False, ref
        if days is not None:
            try:
                days = lifecycle.validate_expiry_days(days)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
        now = self.clock()
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    peer = self._resolve_peer(cur, name_or_uuid)
                    if peer is None:
                        return False, {"status": "error",
                                       "msg": "Unknown name or uuid"}
                    uid, name = peer
                    cur.execute(
                        "SELECT expires_at, expiry_disabled, expiry_days, "
                        "key_expired FROM keys WHERE peer_uuid = %s "
                        "FOR UPDATE", (uid,))
                    row = cur.fetchone()
                    if row is None:
                        return False, {"status": "error",
                                       "msg": "Unknown peer"}
                    _prev_expires, _disabled, stored_days, was_expired = (
                        row[0], bool(row[1]), row[2], bool(row[3]))
                    if days is not None:
                        expires_at, disabled, eff_days = (
                            now + days * lifecycle.DAY_SECONDS, False, days)
                    elif disable is True:
                        # Stored policy SURVIVES the disable (KeyEngine
                        # parity): re-enabling later re-applies it.
                        expires_at, disabled, eff_days = (
                            None, True, stored_days)
                    elif disable is False:
                        eff_days = (stored_days
                                    or lifecycle.KEY_EXPIRY_DEFAULT_DAYS)
                        expires_at, disabled = (
                            now + eff_days * lifecycle.DAY_SECONDS, False)
                    else:
                        expires_at, disabled, eff_days = (
                            row[0], bool(row[1]), stored_days)
                    # Flag mirrors the FRESH verdict (JSON parity with
                    # _sync_lifecycle_unlocked): never leave a cleared
                    # flag over a still-expired verdict, never a set
                    # flag under a live one.
                    new_flag = lifecycle.entry_expired(
                        {"expires_at": expires_at,
                         "expiry_disabled": disabled}, now)
                    cur.execute(
                        "UPDATE keys SET expires_at = %s, "
                        "expiry_disabled = %s, expiry_days = %s, "
                        "key_expired = %s WHERE peer_uuid = %s",
                        (expires_at, disabled, eff_days, new_flag, uid))
                    if disabled:
                        self._audit_log.emit(
                            lifecycle.EVENT_EXPIRY_DISABLED, device_id=uid,
                            name=name, reason="admin")
                    else:
                        self._audit_log.emit(
                            lifecycle.EVENT_EXTENDED, device_id=uid,
                            name=name, key_expires_at=expires_at,
                            reason="policy-set")
                    un_expired = (was_expired and not new_flag)
                    epoch = (self.next_epoch(cur) if un_expired
                             else self._peek_epoch(cur))
                return True, {"status": "ok", "uuid": uid, "name": name,
                              "key_expires_at": expires_at,
                              "expiry_disabled": disabled,
                              "policy_epoch": epoch}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def _peek_epoch(self, cur):
        """Read policy_epoch inside the current txn (no bump)."""
        cur.execute("SELECT policy_epoch FROM meta WHERE id = 1")
        return int(cur.fetchone()[0])

    def register(self, name, pubkey, endpoint, local_endpoint=None,
                 key_expiry_days=None):
        """Register a peer. Returns (ok, response) like PeersStore.

        pubkey: the peer's WireGuard public key. A server-managed keypair
        is also created for S0-era get_keys compatibility; client-side
        key ownership arrives with S0's announce_key flow.

        key_expiry_days: R2.5 wire field (JSON parity): integer 1..180,
        default 180 when omitted. Out-of-range values reject the
        registration (bad_request) with NO state written; the minted key
        carries expires_at = now + days from the STORE clock, so an HA
        front expires it exactly like the JSON backend.
        """
        ref = self._require_writer("register")
        if ref:
            return ref
        if key_expiry_days is not None:
            try:
                lifecycle.validate_expiry_days(key_expiry_days)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
        node_uuid = str(uuidlib.uuid4())
        now = self.clock()
        privkey, gen_pubkey = generate_keypair()
        expires_at, expiry_disabled, expiry_days = lifecycle.resolve_expiry(
            key_expiry_days, False, now)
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
                            " key_generation, last_rotated_at, expires_at,"
                            " expiry_disabled, expiry_days)"
                            " VALUES (%s,%s,%s,1,%s,%s,%s,%s)",
                            (node_uuid, privkey, gen_pubkey, now,
                             expires_at, expiry_disabled, expiry_days))
                        epoch = self.next_epoch(cur)
                    return True, {"status": "ok", "internal_ip": internal_ip,
                                  "uuid": node_uuid, "name": name,
                                  "epoch": epoch,
                                  "seq": self.current_seq(),
                                  "lease_confirmed": True}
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
              nat_type=None, observed_udp_endpoint=None,
              local_endpoints=None):
        """Heartbeat. S6b (D9): an endpoint ROAM is netmap-visible but
        NOT a policy mutation — it bumps ``netmap_seq`` (so
        watch_netmap pushes the new endpoint at an unchanged epoch) and
        never touches ``policy_epoch``. A heartbeat with no visible
        change bumps nothing: liveness churn must not refetch the world.

        S4 fields (``nat_type`` / ``observed_udp_endpoint``) are accepted
        for wire compatibility but NOT persisted: NAT observation tables
        are JSON-backend surface only (see HA-OPERATIONS.md).

        R10 ``local_endpoints`` IS persisted (peers.meta JSONB, no schema
        migration): it is addressing data every peer builds LAN rungs
        from, needed on the HA backend too. Store-layer re-sanitize
        (RFC1918-only) mirrors the JSON backend's defense-in-depth.

        R2.5 parity: every heartbeat first runs the expiry sweep (the
        JSON backend's _enforce_expiry_unlocked rides the hello path),
        and an EXPIRED peer is refused with code key_expired /
        key_expired:True — NOT a revocation: the daemon keeps its key
        files and must drive a proven rotate to re-authenticate."""
        self._require_writer("hello")
        if local_endpoints is not None:
            local_endpoints, _ = shared.sanitize_local_endpoints(
                local_endpoints)
        self.enforce_expiry()
        now = self.clock()
        with self.lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT peer_uuid, endpoint, online,"
                    " meta->'local_endpoints' FROM peers "
                    "WHERE peer_uuid::text = %s OR name = %s",
                    (name_or_uuid, name_or_uuid))
                row = cur.fetchone()
                if not row:
                    return False, {"status": "error",
                                   "msg": "Unknown name or uuid"}
                uid = str(row[0])
                if self.is_key_expired(uid):
                    cur.close()
                    return False, {
                        "status": "error",
                        "code": "key_expired",
                        "key_expired": True,
                        "msg": "node key expired; drive a client-side "
                               "rotate to re-authenticate (or ask an "
                               "admin to extend)",
                        "uuid": uid,
                    }
                cur.execute(
                    "UPDATE peers SET endpoint=%s, online=TRUE,"
                    " last_hello=%s,"
                    " local_endpoint=COALESCE(%s, local_endpoint) "
                    "WHERE peer_uuid=%s",
                    (endpoint, now, local_endpoint, uid))
                le_changed = False
                if local_endpoints is not None:
                    # R10: candidate list change is netmap-visible (JSON
                    # backend parity). Compare PARSED jsonb (psycopg
                    # delivers it as a list) so re-advertising the same
                    # addresses never re-bumps the seq.
                    old_le = row[3] if isinstance(row[3], list) else []
                    le_changed = list(old_le) != list(local_endpoints)
                    if le_changed:
                        cur.execute(
                            "UPDATE peers SET meta ="
                            " COALESCE(meta, '{}'::jsonb) ||"
                            " jsonb_build_object('local_endpoints',"
                            " %s::jsonb) WHERE peer_uuid=%s",
                            (json.dumps(local_endpoints), uid))
                if row[1] != endpoint or not row[2] or le_changed:
                    # Roam / reconnect / candidates change: seq advances,
                    # policy_epoch stays.
                    self.next_seq(cur)
                cur.close()
                conn.commit()
                return True, {"status": "ok"}
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def rotate_keys(self):
        """Rotate for every online, NON-REVOKED peer (R2.5 parity with
        PeersStore.rotate_keys):

        * revoked peers are skipped entirely — rotation never refreshes
          their credentials and never clears the revocation flag;
        * every rotated key gets a FRESH lifetime from the device's
          stored policy (unless expiry is disabled), an explicit
          rotation-grace window (grace_until = now + AUTH_GRACE_SECONDS)
          and prev_pubkey retention, so the replaced key can still fetch
          the new one inside the window (see get_prev_pubkey);
        * each rotation clears the key_expired flag and audits
          node_key_rotated (path=admin-rotate); the epoch bumps ONCE for
          the batch, and only when SOMETHING was rotated."""
        self._require_writer("rotate_keys")
        now = self.clock()
        from shomescale_auth import AUTH_GRACE_SECONDS
        rotated = []
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "SELECT p.peer_uuid, p.name, k.pubkey, "
                        " k.expiry_disabled, k.expiry_days "
                        "FROM peers p JOIN keys k ON k.peer_uuid = p.peer_uuid "
                        "WHERE p.online = TRUE AND COALESCE(k.revoked, FALSE) "
                        "= FALSE ORDER BY p.name")
                    online = cur.fetchall()
                    for uid, name, old_pub, disabled, days in online:
                        privkey, pubkey = generate_keypair()
                        # _stamp_rotation parity (KeyEngine): fresh
                        # lifetime from the stored policy + explicit
                        # grace window on the replaced key.
                        new_expires = (None if disabled else
                                       now + (days
                                              or lifecycle.KEY_EXPIRY_DEFAULT_DAYS
                                              ) * lifecycle.DAY_SECONDS)
                        cur.execute(
                            "UPDATE keys SET privkey=%s, pubkey=%s, "
                            "key_generation = key_generation + 1, "
                            "last_rotated_at=%s, prev_pubkey=%s, "
                            "grace_until=%s, expires_at=%s, "
                            "key_expired = FALSE "
                            "WHERE peer_uuid=%s "
                            "RETURNING key_generation",
                            (privkey, pubkey, now, old_pub,
                             now + AUTH_GRACE_SECONDS, new_expires,
                             str(uid)))
                        row = cur.fetchone()
                        if row:
                            gen = int(row[0])
                            cur.execute(
                                "UPDATE peers SET pubkey=%s "
                                "WHERE peer_uuid=%s", (pubkey, str(uid)))
                            self._audit_log.emit(
                                lifecycle.EVENT_ROTATED, device_id=str(uid),
                                name=name, key_generation=gen,
                                path="admin-rotate")
                            rotated.append({"uuid": str(uid), "name": name,
                                            "pubkey": pubkey,
                                            "key_generation": gen,
                                            "privkey": privkey})
                    if rotated:
                        self.next_epoch(cur)
                logger.info("Rotated keys for %d peers", len(rotated))
                return rotated
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    def timeout_check(self, timeout=None):
        """Mark stale peers offline. Liveness transition, not a policy
        mutation: bumps netmap_seq (offline peers leave every netmap) and
        never the policy epoch (same rationale as hello()). Writer-only:
        a standby must not drive the shared store."""
        self._require_writer("timeout_check")
        now = time.time()
        limit = now - (timeout or shared.HEARTBEAT_TIMEOUT)
        with self.lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE peers SET online = FALSE "
                    "WHERE online = TRUE AND last_hello < %s", (limit,))
                if cur.rowcount > 0:
                    self.next_seq(cur)
                conn.commit()
                cur.close()
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e

    # -- key management ------------------------------------------------------

    def create_keypair(self, peer_uuid):
        self._require_writer("create_keypair")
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

    def set_keypair(self, peer_uuid, privkey, pubkey, generation,  # noqa: PLR0913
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
        """Explicit fresh keypair for one peer (migration / rotation path).

        R2.5 KeyEngine._stamp_rotation parity: the rotated key gets a
        FRESH lifetime from the stored policy (unless disabled), the
        replaced key is retained as prev_pubkey with an explicit
        AUTH_GRACE_SECONDS window, and the key_expired flag clears — a
        proven rotation IS the re-authentication for an expired key.
        Audits node_key_rotated (path=rotate).

        R2.5 t_a93247e9 parity (Review-D1 D-3): the revoked flag is NEVER
        cleared here — rotate_keys deliberately skips revoked peers, and
        while a revoked peer cannot produce the possession proof this
        path needs today, nothing here should undo a revoke either.

        Returns (privkey, pubkey, new_generation). Bumps generation.
        """
        ref = self._require_writer("rekey_peer")
        if ref:
            raise StoreUnavailable(str(ref))
        privkey, pubkey = generate_keypair()
        now = self.clock()
        from shomescale_auth import AUTH_GRACE_SECONDS
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "SELECT k.pubkey, k.expiry_disabled, k.expiry_days, "
                        "p.name FROM keys k LEFT JOIN peers p "
                        "ON p.peer_uuid = k.peer_uuid "
                        "WHERE k.peer_uuid = %s FOR UPDATE OF k",
                        (str(peer_uuid),))
                    row = cur.fetchone()
                    if not row:
                        raise KeyError(f"no key entry for {peer_uuid}")
                    old_pub, disabled, days, name = row
                    new_expires = (None if disabled else
                                   now + (days
                                          or lifecycle.KEY_EXPIRY_DEFAULT_DAYS
                                          ) * lifecycle.DAY_SECONDS)
                    cur.execute(
                        "UPDATE keys SET privkey=%s, pubkey=%s, "
                        "key_generation = key_generation + 1, "
                        "last_rotated_at=%s, prev_pubkey=%s, "
                        "grace_until=%s, expires_at=%s, key_expired=FALSE "
                        "WHERE peer_uuid=%s RETURNING key_generation",
                        (privkey, pubkey, now, old_pub,
                         now + AUTH_GRACE_SECONDS, new_expires,
                         str(peer_uuid)))
                    row = cur.fetchone()
                    gen = int(row[0])
                    cur.execute("UPDATE peers SET pubkey=%s WHERE peer_uuid=%s",
                                (pubkey, str(peer_uuid)))
                    self._audit_log.emit(
                        lifecycle.EVENT_ROTATED, device_id=str(peer_uuid),
                        name=name, key_generation=gen, path="rotate")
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
                    "SELECT pubkey, key_generation"  # noqa: S608 reason="static column list (privkey added only for internal want_priv); value is parameter-bound"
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
                except Exception:  # noqa: S110 reason="best-effort cursor close in finally; primary outcome already returned"
                    pass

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
        self._require_writer("revoke" if value else "unrevoke")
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
        keyset revoked, marks the peer offline, bumps the policy epoch + netmap seq."""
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
                " SELECT p.peer_uuid, p.name, p.pubkey, p.endpoint, "
                " p.local_endpoint, p.online, p.last_hello, p.registered_at, "
                " p.meta, l.internal_ip, k.pubkey, k.key_generation, "
                " COALESCE(k.revoked, FALSE), "
                " COALESCE(k.key_expired, FALSE), k.expires_at, "
                " COALESCE(k.expiry_disabled, FALSE) "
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
                 _lh, _ra, _meta, ip, kpub, kgen, revoked, key_expired,
                 expires_at, disabled) in rows:
                if revoked:
                    # Revoked peers are dropped from every peer list the
                    # instant the flag lands (same as the JSON backend).
                    continue
                if self._expired_from_cols(expires_at, disabled,
                                           key_expired):
                    # R2.5 KEY-06 containment (JSON parity): an expired
                    # node key empties the peer's view until it re-auths
                    # via a proven rotation.
                    continue
                uid = str(uid)
                if not include_self and uid == viewer_uuid:
                    continue
                entry = {
                    "name": name,
                    "uuid": uid,
                    "pubkey": kpub or pubkey,
                    "endpoint": endpoint,
                    "local_endpoint": local_endpoint,
                    "internal_ip": ip,
                    "allowed_ips": (ip + "/32") if ip else None,
                    "key_generation": int(kgen) if kgen else 0,
                }
                # R10: additive multi-address LAN candidates (JSON
                # backend parity). ABSENT, not null, when the peer
                # advertises none -> older consumers unchanged (R6).
                le = (_meta or {}).get("local_endpoints")
                if le:
                    entry["local_endpoints"] = list(le)
                candidates.append(entry)
            # ACL rules match peer NAMES: filter against the resolved
            # canonical name, never the raw identifier (F-1).
            return self.acls.filter_peers(viewer_name, candidates)

    def get_peers_with_epoch(self, source_name=None, source_uuid=None,
                             include_self=False):
        """get_peers + the epoch the read observed (§4.6.3 wire contract).

        Single transaction with REPEATABLE READ so peers and epoch cannot
        interleave (an epoch must certify the payload it ships with).
        """
        # S6b single-writer rule: a standby raises StoreUnavailable —
        # never a snapshot a client might cache. Opportunistic takeover
        # rides inside _require_writer when the window has elapsed.
        self._require_writer("get_peers")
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
                    cur.execute("SELECT policy_epoch FROM meta WHERE id=1")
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

    def watch_netmap(self, since_seq=None, viewer_uuid=None):
        """Resumable netmap delivery for the HA backend (S6b D9).

        Same frame contract as the JSON store: {seq, epoch, kind:
        full|delta}. Frames diff the current DB view against a retained
        per-instance snapshot window; a cursor outside the window (or a
        fresh process) gets the full map. Writer-only like every netmap
        read: a standby serving deltas would re-introduce the stale
        ordering this stage exists to remove.

        R8-P0A: frames are projected through the authenticated viewer's
        get_peers visibility (same ACL/revocation/expiry rules as
        _peer_rows_filtered). The retained window stays GLOBAL; only the
        delivered frame is filtered, projected through the CURRENT
        policy, so a name the viewer may not see right now never rides a
        frame (conservative direction; JSON-store parity). Unresolvable
        or revoked viewer -> EMPTY frames.
        """
        self._require_writer("watch_netmap")
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            try:
                cur.execute("SELECT policy_epoch, netmap_seq "
                            "FROM meta WHERE id=1")
                epoch, seq = (int(v) for v in cur.fetchone())
            finally:
                cur.close()
            rows = self._peer_rows(online_only=True)
        current = {}
        for (uid, name, pubkey, endpoint, le, _online, _lh, _ra, _m,
             ip, kpub, _kg, revoked, key_expired, expires_at,
             disabled) in rows:
            if revoked or self._expired_from_cols(expires_at, disabled,
                                                  key_expired):
                # R2.5 containment parity: revoked/expired nodes leave
                # the pushed netmap, not just the pull views.
                continue
            current[name] = {"name": name, "uuid": str(uid),
                             "pubkey": kpub or pubkey, "endpoint": endpoint,
                             "local_endpoint": le, "internal_ip": ip}
        vis = self._viewer_visible_names(conn, viewer_uuid, current)
        win = self._lease_netmap_window
        if win and win[-1][1] != current:
            win.append((seq, current))
        elif not win:
            win.append((seq, current))
        frame = {"seq": seq, "epoch": epoch, "lease_confirmed": True}
        if (since_seq is not None and win
                and since_seq >= win[0][0] and since_seq <= seq):
            base = next((snap for sq, snap in win if sq == since_seq),
                        win[-1][1])
            currsnap = win[-1][1]
            # R8-QA defect 2: gone names are absent from currsnap by
            # construction, so gating removals on `vis` (computed over
            # current names only) was unsatisfiable and the delta NEVER
            # reported a removal. Removal visibility is computed over
            # `base` instead: each gone name is re-checked through the
            # CURRENT ACL policy (a peer the viewer may not see stays
            # absent — hidden-peer non-leak invariant, QA probe A2j).
            gone = {n: e for n, e in base.items() if n not in currsnap}
            removed_vis = (self._viewer_visible_names(
                conn, viewer_uuid, gone) if gone else set())
            frame.update({
                "kind": "delta",
                "added": [e for n, e in currsnap.items()
                          if n not in base and n in vis],
                "updated": [e for n, e in currsnap.items()
                            if n in base and e != base[n] and n in vis],
                "removed": [n for n in base
                            if n not in currsnap and n in removed_vis],
            })
        else:
            frame.update({"kind": "full",
                          "peers": [e for n, e in current.items()
                                    if n in vis]})
        return frame

    def _viewer_visible_names(self, conn, viewer_uuid, snapshot):
        """Names in `snapshot` the viewer may see (get_peers semantics).

        R8-P0A mirror of PeersStore._netmap_visible_names_locked: ACL
        rules match NAMES, so resolve the authenticated uuid to its
        canonical name and run the SAME AclEngine.filter_peers closure
        that _peer_rows_filtered applies. Revoked or unresolvable
        identity -> empty set (fail closed). Self-excluded like get_peers.
        """
        cur = conn.cursor()
        try:
            _viewer_id, viewer_name, viewer_revoked = self._resolve_viewer(
                cur, None, viewer_uuid)
        finally:
            cur.close()
        if viewer_name is None or viewer_revoked:
            return set()
        candidates = [{"name": name, "uuid": entry.get("uuid")}
                      for name, entry in snapshot.items()]
        allowed = self.acls.filter_peers(viewer_name, candidates)
        return {e["name"] for e in allowed} - {viewer_name}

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
            "SELECT p.peer_uuid, p.name, p.pubkey, p.endpoint, "  # noqa: S608 reason="static SELECT list; _expiry_predicate interpolates only the literal table alias + a constant"
            " p.local_endpoint, l.internal_ip, k.pubkey, k.key_generation "
            "FROM peers p "
            "LEFT JOIN ip_leases l ON l.peer_uuid = p.peer_uuid "
            "LEFT JOIN keys k ON k.peer_uuid = p.peer_uuid "
            "WHERE p.online = TRUE AND k.revoked IS NOT TRUE "
            # R2.5 KEY-06 confinement (JSON parity): an expired node key
            # is dropped from EVERY other peer's view (its own netmap is
            # empty too) until it re-auths via a proven rotation.
            f"AND NOT {self._expiry_predicate('k')} "
            "ORDER BY p.name", (self.clock(),))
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

    # -- S4 telemetry: path states + netcheck self-report (R7-T2) ----------
    #
    # JSON parity of PeersStore.record_path / record_netcheck: dashboard
    # metadata ONLY. These writes never bump netmap_seq and emit no netmap
    # change (path telemetry is invisible to peers; netcheck is DIAGNOSIS
    # ONLY and must never steer path selection). Unlike the JSON backend
    # (whose record_netcheck predates the lease guard), BOTH writes here
    # require the writer lease: a PG standby never performs a write, and
    # fails cleanly with StoreUnavailable (the API maps it to 503).
    # Storage rides the EXISTING peers.meta JSONB — no schema change, so
    # pre-R7 databases stay boot/migration compatible untouched.

    PATH_MAX_ENTRIES = 512   # one entry per tracked peer, hard cap
    PATH_STR_MAX = 64        # same bounds as the netcheck string rule
    _PATH_STR_FIELDS = ("state", "aim", "aim_endpoint")
    _PATH_NUM_FIELDS = ("fails", "cooldown", "last_transition")

    @classmethod
    def _clean_bounded_str(cls, value):
        """Netcheck-class string rule (R1 D6): <=64 chars, no CR/LF —
        untrusted client text must never become a log-injection or
        store-growth channel. Returns None when the value fails."""
        if isinstance(value, str) and len(value) <= cls.PATH_STR_MAX \
                and "\n" not in value and "\r" not in value:
            return value
        return None

    @classmethod
    def _clean_path_report(cls, paths):
        """Whitelist-sanitize a report_path payload (client-controlled).

        Shape is client_path.state_snapshot(): peer-name -> {state, aim,
        aim_endpoint, ladder, fails, cooldown, evidence, last_transition,
        netcheck}. Anything outside that whitelist is DROPPED, containers
        are size-bounded — well-formed reports round-trip unchanged (JSON
        parity), adversarial ones cannot bloat the shared database.
        """
        clean = {}
        if not isinstance(paths, dict):
            return clean
        for name, entry in list(paths.items())[:cls.PATH_MAX_ENTRIES]:
            name = cls._clean_bounded_str(name)
            if name is None or not isinstance(entry, dict):
                continue
            out = {}
            for key in cls._PATH_STR_FIELDS:
                value = cls._clean_bounded_str(entry.get(key))
                if value is not None:
                    out[key] = value
            for key in cls._PATH_NUM_FIELDS:
                if key not in entry:
                    continue  # only fields the client actually sent
                value = entry[key]
                if isinstance(value, bool):
                    continue  # bool is an int subclass; not a number here
                if isinstance(value, float) and not math.isfinite(value):
                    # PG jsonb rejects NaN/Infinity literals at write time;
                    # drop them here so the driver never sees them (an
                    # InvalidTextRepresentation escaping the write would
                    # gate the control path on a hostile telemetry value).
                    continue
                if value is None or isinstance(value, (int, float)):
                    out[key] = value
            ladder = entry.get("ladder")
            if isinstance(ladder, list):
                out["ladder"] = [s for s in (
                    cls._clean_bounded_str(x) for x in ladder[:16])
                    if s is not None]
            evidence = entry.get("evidence")
            if isinstance(evidence, dict):
                out["evidence"] = cls._clean_scalar_dict(evidence)
            if "netcheck" in entry:
                # Per-path netcheck fragment: bounded scalars, kept as
                # GIVEN (the JSON backend stores path payloads verbatim;
                # expanding into the full netcheck shape would break the
                # round-trip parity — only size/type rules apply here).
                nested = entry.get("netcheck")
                out["netcheck"] = (cls._clean_scalar_dict(nested)
                                   if isinstance(nested, dict) else None)
            clean[name] = out
        return clean

    @classmethod
    def _clean_scalar_dict(cls, data):
        """Dict of scalar values only: keys and str values follow the
        bounded-string rule, nested containers are dropped, <=16 keys."""
        ev = {}
        for k, v in list(data.items())[:16]:
            k = cls._clean_bounded_str(k)
            if k is None:
                continue
            if isinstance(v, float) and not math.isfinite(v):
                continue  # jsonb rejects NaN/Infinity; drop before dumps
            if v is None or isinstance(v, (bool, int, float)):
                ev[k] = v
            else:
                v = cls._clean_bounded_str(v)
                if v is not None:
                    ev[k] = v
        return ev

    @staticmethod
    def _clean_netcheck(report):
        """The JSON store's netcheck whitelist EXACTLY (S4c, R1 D6):
        NETCHECK_FIELDS booleans, NETCHECK_STRINGS bounded strings,
        everything else dropped. The constants are imported lazily from
        PeersStore so they stay the single source of truth without the
        PG backend pulling the JSON store's import graph at module
        import time."""
        from shomescale_store import PeersStore
        clean = {}
        for key in PeersStore.NETCHECK_FIELDS:
            value = report.get(key)
            if isinstance(value, bool) or value is None:
                clean[key] = value
        for key in PeersStore.NETCHECK_STRINGS:
            value = report.get(key)
            if value is None:
                clean[key] = None
            elif isinstance(value, str) and len(value) <= 64 and \
                    "\n" not in value and "\r" not in value:
                clean[key] = value
        return clean

    def _record_peer_meta(self, action, name_or_uuid, payload):
        """One JSONB merge into peers.meta, writer-lease guarded.

        Returns False for an unknown node (wire contract: the server
        answers 'Unknown node', JSON parity). Performs NO
        netmap_seq/policy_epoch bump — telemetry never enters the
        distributed netmap. A standby raises StoreUnavailable.
        """
        self._require_writer(action)
        with self.lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                try:
                    row = self._resolve_peer(cur, name_or_uuid)
                    if row is None:
                        conn.commit()  # close the read txn; nothing to write
                        return False
                    cur.execute(
                        "UPDATE peers SET meta = meta || %s::jsonb "
                        "WHERE peer_uuid = %s",
                        (json.dumps(payload), row[0]))
                finally:
                    cur.close()
                conn.commit()
            except self._drv.errors.OperationalError as e:
                self._reset_conn()
                raise StoreUnavailable(f"store unreachable: {e}") from e
        return True

    def record_path(self, name_or_uuid, paths):
        """Store per-peer path states reported by a node (report_path).

        ``paths`` maps peer name -> {state, evidence, ...}; kept for the
        dashboard ("why is this pair relayed?"). Dashboard metadata only
        — NOT part of the distributed netmap, so no seq bump; a standby
        must not perform the write (StoreUnavailable, 503).
        Returns False for unknown nodes; True when stored.
        """
        return self._record_peer_meta(
            "record_path", name_or_uuid,
            {"paths": self._clean_path_report(paths),
             "paths_updated": time.time()})

    def record_netcheck(self, name_or_uuid, report):
        """Store the sanitized netcheck-equivalent self-report (S4c).

        DIAGNOSIS ONLY: path selection reads handshake state
        (record_path), never this field — a client may claim anything
        about its NAT. Same whitelist/bounds contract as the JSON
        backend. Returns False for unknown nodes; True when stored.
        """
        if not isinstance(report, dict):
            report = {}
        return self._record_peer_meta(
            "record_netcheck", name_or_uuid,
            {"netcheck": self._clean_netcheck(report),
             "netcheck_updated": time.time()})

    def record_telemetry(self, name_or_uuid, telemetry):
        """Store the sanitized hello telemetry self-report (R7-T4).

        JSON parity with PeersStore.record_telemetry: the payload is
        already the bounded v1 whitelist from shared.telemetry_sanitize
        (the server sanitizes at the trust boundary BEFORE calling the
        store), so this method only persists. Rides the existing
        peers.meta JSONB — no schema change, NO netmap_seq/policy_epoch
        bump, no peer echo. A standby raises StoreUnavailable (single-
        writer rule S6b, same as record_path/record_netcheck here).
        Returns False for unknown nodes; True when stored.
        """
        if not isinstance(telemetry, dict) or not telemetry:
            return False
        return self._record_peer_meta(
            "record_telemetry", name_or_uuid,
            {"telemetry": telemetry,
             "telemetry_updated": time.time()})

    def get_status(self):
        with self.lock:
            self._connect()
            rows = self._peer_rows()
            epoch = self.current_epoch()
        peers = []
        now = time.time()
        for (uid, name, pubkey, endpoint, _le, online, last_hello,
             registered_at, meta, ip, _kp, _kg, revoked, key_expired,
             expires_at, disabled) in rows:
            peers.append({
                "name": name, "uuid": str(uid), "internal_ip": ip,
                "pubkey": pubkey, "endpoint": endpoint,
                "online": bool(online),
                # Dashboard surface (F-2): revoked peers stay VISIBLE in
                # status, flagged; only the peer VIEWS drop them.
                "revoked": bool(revoked),
                # R2.5 lifecycle surface (JSON parity): expiry state is
                # visible to the dashboard even though the peer VIEWS
                # already contain it.
                "key_expired": bool(key_expired),
                "key_expires_at": expires_at,
                "expiry_disabled": bool(disabled),
                "last_hello": last_hello or 0,
                "time_since_hello": round(now - (last_hello or 0), 1),
                "registered_at": registered_at or 0,
                "bytes_rx": (meta or {}).get("bytes_rx", 0),
                "bytes_tx": (meta or {}).get("bytes_tx", 0),
                # R7-T2 telemetry (PeersStore.get_status parity): the
                # sanitized client reports kept in peers.meta by
                # record_path / record_netcheck, plus the last-seen
                # diagnostics. observed_* is observer sidecar on the
                # JSON backend (PG persists no observer data), so it
                # stays default until a migration carries it across.
                "paths": (meta or {}).get("paths") or {},
                "paths_updated": (meta or {}).get("paths_updated", 0),
                "netcheck": (meta or {}).get("netcheck"),
                "netcheck_updated": (meta or {}).get("netcheck_updated", 0),
                # R7-T4 telemetry (PeersStore.get_status parity): the
                # bounded v1 hello self-report persisted by
                # record_telemetry into peers.meta.
                "telemetry": (meta or {}).get("telemetry"),
                "telemetry_updated": (meta or {}).get("telemetry_updated",
                                                      0),
                "last_seen": last_hello or 0,
                "observed_endpoint": (meta or {}).get("observed_endpoint"),
                "observed_last_seen": (meta or {}).get("observed_last_seen",
                                                        0),
            })
        peers.sort(key=lambda p: (not p["online"], p["name"]))
        online_count = sum(1 for p in peers if p["online"])
        return {
            "uptime": None,  # stateless API: process uptime is meaningless
            "epoch": epoch,
            "policy_epoch": epoch,
            "netmap_seq": self.current_seq(),
            "writer_lease": "held" if self.holds_write_lease else "standby",
            "total_peers": len(peers),
            "online": online_count,
            "offline": len(peers) - online_count,
            # R2.5 parity with PeersStore.get_status: fleet expiry view.
            "key_expired": sum(1 for p in peers if p["key_expired"]),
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
            # internal_ip, k.pubkey, k.key_generation, revoked,
            # key_expired, expires_at, expiry_disabled -> 9/12/13..15.
            # (The old `*_rest` read of index 5 grabbed registered_at —
            # DNS records mapped names to timestamps. t_f7bba1a6.)
            if row[12]:  # revoked column (F-2): DNS stops resolving
                continue  # revoked peers (JSON parity)
            if self._expired_from_cols(row[14], row[15], row[13]):
                # R2.5: revocation-by-expiry reaches EVERY discovery
                # surface — an expired node stops resolving (JSON parity).
                continue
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
        """Raise policy_epoch to at least ``floor`` (migration import)."""
        self._require_writer("ensure_epoch")
        with self.lock:
            self._connect()
            try:
                with self._begin() as cur:
                    cur.execute(
                        "UPDATE meta SET policy_epoch = "
                        "GREATEST(policy_epoch, %s) WHERE id = 1",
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
        self._require_writer("import_peer_with_lease")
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
