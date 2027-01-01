"""shomescale server: thread-safe peers store with ACL support.

S6b: one WRITER per tailnet. Two PeersStore instances over one peers file
are a failover pair, not a write pool: the instance that did not acquire
the write lease runs STANDBY — it refuses every mutation and refuses to
serve ``get_peers``/``watch_netmap`` (503 store_unavailable), never a
stale snapshot a client might cache. Takeover is by holder-death or
lease TTL expiry (shomescale_ha.WriterLease); the survivor RELOADS the
authoritative files before its first write, so the allocator and both
counters continue from on-disk truth.

Two monotonic counters (S6b rename, research delta D9):
  * ``policy_epoch`` — policy/config changes (membership, keys, ACL,
    route approvals, revocations). Guards against POLICY regressions
    only. Wire field name stays ``epoch`` for client compatibility.
  * ``netmap_seq``   — every netmap change, INCLUDING endpoint roaming
    and online/offline transitions, which produce no policy mutation.
    A resumable ``watch_netmap(since_seq)`` stream is addressed by seq;
    the epoch alone could never push a roam (same-epoch delta).
"""

import collections
import ipaddress
import json
import logging
import os
import threading
import time
import uuid

import shared
import shomescale_identity as ident
import shomescale_lifecycle as lifecycle
from shomescale_ha import StoreUnavailable, WriterLease
from shomescale_store_acls import AclEngine
from shomescale_policy import PolicyEngine, PolicyManager, PolicyRejected, parse_policy_file
from shomescale_rotation import KeyEngine, PROV_ESCROW
import shomescale_keys
import shomescale_lock
from shomescale_routes import RoutesStoreMixin
from shomescale_exit import ExitStoreMixin
from shomescale_store_dns import DnsPolicyStoreMixin
import client_nat

logger = logging.getLogger("shomescale-store")

EPOCH_FILE_SUFFIX = ".epoch.json"
SEQ_FILE_SUFFIX = ".seq.json"

# How many recent netmap frames one watch window retains. A reconnecting
# client whose since_seq is inside the window resumes with a DELTA;
# older cursors fall back to the full map.
NETMAP_WINDOW = 64


def _standby_refusal(action):
    """Uniform (False, payload) refusal for a mutation without the lease.

    Names the lease explicitly: an operator reading the wire error must
    see WHY the write was refused and that it is a failover posture, not
    a data problem.
    """
    return False, {
        "status": "error",
        "code": 503,
        "msg": "store_unavailable (standby: this instance does not hold "
               "the tailnet writer lease)",
        "reason": "writer_lease_unconfirmed",
        "action": action,
    }


class PeersStore(RoutesStoreMixin, ExitStoreMixin, DnsPolicyStoreMixin):
    """Thread-safe peers registry backed by a JSON file.

    v2 identity (R2.2): the durable subject is the DEVICE. A v2 peer is
    keyed by ``device_id = base32(sha256(device_pub)[:16])`` and the
    entry carries ``uuid`` (alias of device_id) and ``device_pub``. The
    pubkey field is the peer's CLIENT-generated node key; the server
    never holds the matching private key.

    Key lifecycle (R2.5): every key carries an optional ``expires_at``
    (see shomescale_lifecycle). Enforcement is "empty netmap + peer-side
    drop", propagated by ONE policy epoch bump per transition:
    an expired node receives an empty peer list and cannot fetch key
    material, and every OTHER peer's next map omits it. The server clock
    is injectable via ``set_clock`` (tests/HA never sleep on wall time).

    Legacy keys are still uuid4 strings; those peers carry
    ``legacy_escrow: True`` while the server holds their private key in
    the escrow quarantine, and the flag clears when they migrate via a
    proven rotate (proof of old node key + device-key signature).

    Carries the two monotonic counters (see module docstring) persisted
    in sidecar files. Mutations that change peer *configuration*
    (register, key rotation, route approvals, revocations) bump BOTH;
    netmap-visible changes that are not policy changes (endpoint roam,
    online/offline) bump ``netmap_seq`` only. ``get_peers_with_epoch``
    ships the policy epoch so clients can refuse stale payloads
    (§4.6.3); ``watch_netmap(since_seq)`` ships the seq for resumable
    delivery (S6b D9).

    Revocation model:
    - The keystore (shomescale_rotation.KeyEngine) is the revocation
      authority: the ``revoked`` flag is persisted to pubkeys.json and
      survives restarts and key rotations.
    - The peers dict mirrors the flag (``info["revoked"]``) for display
      and for the case where a keystore entry is rebuilt from peers.json.
    - All credential / peer-distribution paths (get_peers, get_peer_keys,
      register, hello, DNS records) enforce revocation.

    Route advertisement/approval behaviour comes from RoutesStoreMixin (S2).
    - Revocation-by-expiry is DISTINCT from revocation (KEY-06): an
      expired peer keeps its record and re-authenticates by rotating;
      a revoked peer's credentials are destroyed.
    """

    def __init__(self, peers_file, acls_file=None, reserved=None,
                 lease_ttl=None):
        self.peers_file = peers_file
        base_dir = os.path.dirname(os.path.abspath(peers_file))
        self.lock = threading.Lock()
        self.peers = {}
        self.name_index = {}
        self.ip_counter = 1
        self.policy_epoch = 0
        self.netmap_seq = 0
        self.start_time = time.time()
        self.clock = time.time          # injectable via set_clock (F6)
        # MERGE-GAP (R2.3 PolicyManager x R2.7 chain, t_33bdc3c7) —
        # CLOSED by t_52940d6f: the PolicyManager's policy_applied/
        # policy_rejected sink must NOT share a file with the R2.7 hash
        # chain (two writers corrupt it — AuditLog.head() would read
        # non-chain lines). Raw legacy events live in this sidecar; the
        # chain covers them by ANCHORING every appended line as one
        # ``sidecar_anchored`` chain event (attach_policy_anchor; wired at
        # startup by server.wire_sidecar_anchors).
        self.audit_file = os.path.join(base_dir, "policy-events.jsonl")
        # t_52940d6f: sidecar anchor state (own lock — append_audit_event
        # is called from under self.lock by the mutation paths).
        self._policy_anchor_sink = None
        self._policy_anchor_seq = 0
        self._policy_anchor_lock = threading.Lock()
        self.policy_manager = None
        # Monotonic applied-policy counter (v3 has no engine-side counter;
        # AclEngine keeps its own .version). Used for audit policy_version.
        self._policy_version = 0
        # R2.8: raw policy text + path must be servable to edge proxies
        # (get_policy peer action); remember the configured path.
        self.acls_file = acls_file
        self.acls = self._build_policy_engine(acls_file)
        self.keys = KeyEngine(base_dir)
        self.signer = ident.ServerSigningKey(
            os.path.join(base_dir, ident.SERVER_IDENTITY_FILE))
        self.devices = ident.DeviceEngine(
            os.path.join(base_dir, ident.DEVICES_FILE), self.signer)
        self.audit = lifecycle.AuditLog(
            os.path.join(base_dir, lifecycle.AUDIT_FILE),
            clock=lambda: self.clock())

        # R2.4 enrollment plane: auth keys (sha256 hashes only on disk)
        # and the device-approval setting.
        self.auth_keys = shomescale_keys.AuthKeyEngine(
            os.path.join(base_dir, shomescale_keys.KEYS_FILE))
        self.settings_file = os.path.join(base_dir,
                                          shomescale_keys.SETTINGS_FILE)
        self.require_device_approval = self._load_approval_setting()

        # R2.6 tailnet lock: the coordinator is an OPAQUE carrier for the
        # AUM chain and node-key signatures (lock.json sidecar, 0600). It
        # stores/forwards bytes; it never validates and is never a trust
        # root. The Postgres HA backend carries no relay — every consumer
        # must hasattr/getattr-guard (same pattern as enrollment).
        self.lock_relay = shomescale_lock.LockRelay(
            os.path.join(base_dir, shomescale_lock.LOCK_RELAY_FILE))

        # ADR-0014 reserved-address register (DATA, not code): every
        # entry is skipped by the allocator, unconditionally. Default =
        # the shared register (first entry: the P4 stub resolver);
        # deployments may EXTEND it via ``reserved=``.
        base_reserved = set(shared.RESERVED_MESH_IPS)
        if reserved:
            base_reserved |= {str(a) for a in reserved}
        self.reserved_ips = frozenset(base_reserved)

        # Validated internal-IP pool derived from shared constants.
        self._net = ipaddress.ip_network(
            f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}", strict=False
        )
        self._ip_prefix = str(self._net.network_address).rsplit(".", 1)[0]
        _hosts = list(self._net.hosts())  # excludes network + broadcast
        self._min_octet = int(str(_hosts[0]).rsplit(".", 1)[1])
        self._max_octet = int(str(_hosts[-1]).rsplit(".", 1)[1])

        # Single policy epoch (RoutesStoreMixin sidecar file, S2 §4.2 /
        # S6 §4.6.3 — one counter for routes AND peer-config changes).
        # The legacy JSON sidecar (peers.json.epoch.json) is only read
        # by shomescale_migrate as a floor when importing into PgStore.
        self.epoch_file = peers_file + EPOCH_FILE_SUFFIX
        self._seq_file = peers_file + SEQ_FILE_SUFFIX
        # P2 dns.policy sidecar (path + load only; no lease dependency,
        # so it stays outside the writer-only mutation path).
        self._dns_init(peers_file)

        # S6b: resumable netmap stream state (in-RAM window; the seq
        # counter itself is persisted, a restart forces a full map).
        self._netmap_window = collections.deque(maxlen=NETMAP_WINDOW)
        self._seq_cv = threading.Condition()

        # S6b SINGLE WRITER: exactly one instance over this file may
        # mutate. A store that cannot acquire the lease comes up STANDBY
        # (mutations and netmap reads are refused until takeover).
        lease_kwargs = {"name": os.path.basename(peers_file)}
        if lease_ttl is not None:
            lease_kwargs["ttl"] = lease_ttl
        self.lease = WriterLease(peers_file + ".lease", **lease_kwargs)
        acquired, reason = self.lease.acquire()
        self.is_standby = not acquired
        if self.is_standby:
            logger.error(
                "HA: PeersStore(%s) started as STANDBY — %s. A standby "
                "serves NO mutations and NO get_peers/watch_netmap reads "
                "(503 store_unavailable); it holds its loaded state as a "
                "warm cache and may take over via acquire_writer_lease() "
                "once the takeover window applies (holder PID death or "
                "lease TTL expiry).", peers_file, reason)

        self._load_epoch()
        self._load_seq()
        self._load()
        with self.lock:
            self._record_netmap_frame_unlocked()

    # -- epoch / seq ---------------------------------------------------------

    def _bump_unlocked(self):
        """Policy mutation under self.lock: bump epoch AND netmap seq."""
        e = self._bump_policy_epoch_locked()
        self._bump_seq_unlocked(record=False)
        self._record_netmap_frame_unlocked()
        return e

    def next_epoch(self):
        """Bump the policy epoch + netmap seq (caller holds no lock)."""
        with self.lock:
            return self._bump_unlocked()

    def current_epoch(self):
        with self.lock:
            return self.policy_epoch
    # -- lifecycle plumbing (R2.5) --

    def set_clock(self, clock):
        """Inject the clock used by ALL lifecycle decisions (store,
        KeyEngine and audit log). QA/HA fixtures never sleep on the
        system clock (F6 FakeClock contract)."""
        self.clock = clock
        self.keys.clock = clock

    def _is_expired_unlocked(self, uid) -> bool:
        """Expiry verdict for a KNOWN uid (never for revoked ones:
        revocation is the stricter, separate state)."""
        if uid is None or uid not in self.peers:
            return False
        if self._is_revoked_unlocked(uid):
            return False
        return self.keys.is_expired(uid)

    def is_key_expired(self, uid) -> bool:
        with self.lock:
            return self._is_expired_unlocked(uid)

    def _enforce_expiry_unlocked(self):
        """Detect valid->expired transitions, flag them, audit
        node_key_expired and bump the epoch ONCE per transition. The
        reverse transition (extend / proven rotation) is applied
        directly by extend_key/rotate_node, which audit themselves.
        Caller must hold self.lock."""
        transitions = 0
        for uid, info in self.peers.items():
            expired = self._is_expired_unlocked(uid)
            if expired and not info.get("key_expired"):
                info["key_expired"] = True
                transitions += 1
                self.audit.emit(lifecycle.EVENT_EXPIRED, device_id=uid,
                                name=info.get("name"),
                                expires_at=info.get("key_expires_at"))
                logger.warning("Node key EXPIRED for %s (%s): netmap "
                               "emptied, peers drop it on next map",
                               info.get("name"), uid)
        if transitions:
            self._bump_unlocked()
        return transitions

    def enforce_expiry(self):
        with self.lock:
            return self._enforce_expiry_unlocked()

    def _sync_lifecycle_unlocked(self, uid):
        """Mirror lifecycle fields pubkeys -> peers entry -> device
        record so every surface (dashboard, status, signed record) tells
        the same story. Caller must hold self.lock."""
        expires_at, disabled, rotated_at, grace_until = \
            self.keys.expiry_info(uid)
        info = self.peers.get(uid)
        if info is not None:
            info["key_expires_at"] = expires_at
            info["expiry_disabled"] = disabled
            info["last_rotation"] = rotated_at
            info["key_expired"] = self._is_expired_unlocked(uid)
        device_id = (info or {}).get("device_id") or uid
        self.devices.set_lifecycle(device_id, key_expires_at=expires_at,
                                   expiry_disabled=disabled,
                                   last_rotation=rotated_at,
                                   grace_until=grace_until)

    def current_seq(self):
        with self.lock:
            return self.netmap_seq

    @property
    def epoch(self):
        """Compat alias: the policy epoch (wire field ``epoch``)."""
        return self.policy_epoch

    @property
    def holds_write_lease(self):
        return not self.is_standby and self.lease.held

    def _load_seq(self):
        self.netmap_seq = 0
        try:
            if os.path.exists(self._seq_file):
                with open(self._seq_file) as f:
                    self.netmap_seq = int(f.read().strip() or 0)
        except (OSError, ValueError) as e:
            logger.error("could not load netmap seq file: %s", e)

    def _bump_seq_unlocked(self, record=True):
        """Advance the per-tailnet netmap sequence (ANY netmap change).

        Persists + notifies stream followers. Does NOT touch the policy
        epoch: a roam is not a policy mutation (D9 — an epoch-only rule
        would never push the new endpoint).
        """
        self.netmap_seq += 1
        try:
            tmp = self._seq_file + ".tmp"
            with open(tmp, "w") as f:
                f.write(str(self.netmap_seq))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._seq_file)
        except OSError as e:  # best-effort persistence; loss is loud
            logger.error("could not persist netmap_seq: %s", e)
        if record:
            self._record_netmap_frame_unlocked()
        with self._seq_cv:
            self._seq_cv.notify_all()
        return self.netmap_seq

    def _netmap_viewer_name_locked(self, viewer_uuid):
        """Canonical name of an entitled viewer, or None when the viewer
        must see nothing (unresolvable, pending, revoked, lazily
        expired). Shared fail-closed gate for added/updated AND removal
        projection (caller holds self.lock)."""
        info = self.peers.get(viewer_uuid) if viewer_uuid else None
        if info is None:
            return None
        if info.get("pending_approval") or \
                self._is_revoked_unlocked(viewer_uuid) or \
                self._is_expired_unlocked(viewer_uuid):
            # Expired viewers get empty frames at store level too; the
            # SERVER rejects the stream outright (dispatch-parity gate).
            return None
        return info["name"]

    def _netmap_candidate_visible_locked(self, uid):
        """Per-CANDIDATE current-state gate mirroring get_peers exactly
        (caller holds self.lock): pending_approval (R2.4 invisible to
        everyone), revoked, and key-expired — flagged OR lazily flipped
        since the window snapshot was recorded — are invisible to ALL
        viewers (R8-QA defect 1: candidate state must be re-checked at
        READ time, not only at snapshot time)."""
        info = self.peers.get(uid) if uid else None
        if info is None:
            return False
        if info.get("pending_approval"):
            return False
        if self._is_revoked_unlocked(uid):
            return False
        if info.get("key_expired") or self._is_expired_unlocked(uid):
            return False
        return True

    def _netmap_visible_names_locked(self, viewer_uuid, snapshot):
        """Names in `snapshot` this viewer may see (caller holds self.lock).

        R8-P0A: watch_netmap frames must carry EXACTLY the viewer's
        get_peers visibility. Identity is resolved by uuid only (the
        server passes the authenticated ident); a pending_approval or
        revoked viewer sees NOTHING (pending devices get no netmap at
        all, R2.4). Candidates pass the SAME per-candidate gates
        get_peers applies (pending/expiry/revocation, CURRENT state at
        read time — R8-QA defect 1) before the ACL closure. The
        candidate shape fed to the ACL engine carries name/uuid like
        _peer_entry entries, so name-based rules apply identically.
        Fails closed: unresolvable identity -> empty set.
        Self-exclusion parity with get_peers: the viewer's OWN name is
        always dropped (the protocol excludes self unconditionally).
        """
        viewer_name = self._netmap_viewer_name_locked(viewer_uuid)
        if viewer_name is None:
            return set()
        entries = [{"name": name, "uuid": entry.get("uuid")}
                   for name, entry in snapshot.items()
                   if self._netmap_candidate_visible_locked(
                       entry.get("uuid"))]
        allowed = self.acls.filter_peers(viewer_name, entries)
        return {e["name"] for e in allowed} - {viewer_name}

    def _netmap_removed_names_locked(self, viewer_uuid, base, current):
        """Names that vanished base -> current AND remain ACL-visible to
        the viewer RIGHT NOW (caller holds self.lock).

        R8-QA defect 2: gone names are, by construction, absent from
        `current`, so gating removals on the current-snapshot visibility
        set is unsatisfiable and the delta could never report a removal.
        Removal visibility is computed over `base` instead: each gone
        name is re-checked through the CURRENT ACL policy (a peer the
        viewer may not see stays absent from the delta — hidden-peer
        non-leak invariant, QA probe A2j), the conservative direction
        already documented on watch_netmap. Viewer-state gates are the
        same fail-closed ones as every other projection.
        """
        viewer_name = self._netmap_viewer_name_locked(viewer_uuid)
        if viewer_name is None:
            return []
        gone = [{"name": name, "uuid": entry.get("uuid")}
                for name, entry in base.items() if name not in current]
        if not gone:
            return []
        allowed = self.acls.filter_peers(viewer_name, gone)
        return [e["name"] for e in allowed if e["name"] != viewer_name]

    def _netmap_snapshot_unlocked(self):
        """Netmap-visible view: name -> distributed fields.

        This is what watch_netmap deltas diff over — membership,
        endpoints, key material, online state. Revoked/offline peers are
        not in the netmap, so their transitions show up as removals.
        """
        snap = {}
        for uid, info in self.peers.items():
            if not info.get("online") or self._is_revoked_unlocked(uid):
                continue
            if info.get("pending_approval"):
                # R2.4: a pending device is invisible to EVERYONE until
                # an operator approves it — it must not even enter the
                # windowed snapshots that full frames and deltas diff
                # over (R8-QA defect 1: real approval-gated enroll
                # leaked `carol` into other viewers' frames).
                continue
            if info.get("key_expired") or self._is_expired_unlocked(uid):
                # R8-P0A R2.5 containment parity (PG watch already did
                # this): an expired node leaves the PUSHED netmap, not
                # just the pull views; the transition ships as a removal.
                continue
            snap[info["name"]] = {
                "name": info["name"],
                "uuid": uid,
                "pubkey": info.get("pubkey"),
                "endpoint": info.get("endpoint"),
                "local_endpoint": info.get("local_endpoint"),
                "internal_ip": info.get("internal_ip"),
                "observed_endpoint": info.get("observed_endpoint"),
            }
        return snap

    def _record_netmap_frame_unlocked(self):
        self._netmap_window.append((self.netmap_seq,
                                    self._netmap_snapshot_unlocked()))

    def watch_netmap(self, since_seq=None, viewer_uuid=None):
        """Resumable netmap delivery (S6b D9).

        ``since_seq=None`` -> full map. Cursor inside the retained
        window -> delta {added, updated, removed} up to the current
        seq. Cursor older than the window (or after a store restart,
        when no window is retained) -> full map. Every frame carries
        {seq, epoch, kind}; ``seq`` advances on ANY netmap change
        (including endpoint roam at an UNCHANGED epoch), ``epoch``
        certifies policy and guards regressions only.

        R8-P0A: frames are PROJECTED through the authenticated viewer's
        get_peers visibility (ACL closure, pending/expiry/revocation,
        self-exclusion). Snapshots are projected through the CURRENT
        policy AND the CURRENT per-candidate state on every read, so
        the stream can never reveal a name the viewer may not see right
        now (pending, revoked or lazily expired candidates are dropped
        even when they ride a retained-window snapshot — R8-QA defect
        1). Peers that vanish from the netmap surface in the delta's
        ``removed`` list while they remain ACL-visible to the viewer
        (visibility of gone names is checked over the base snapshot;
        a peer the viewer may not see stays absent from the delta
        entirely — the conservative direction; R8-QA defect 2).
        An unresolvable/pending/revoked viewer gets EMPTY frames.

        A STANDBY answers StoreUnavailable: a standby-served netmap is
        exactly the stale data clients must never cache.
        """
        if self.is_standby:
            raise StoreUnavailable(
                "standby: no writer lease — refusing watch_netmap (a "
                "standby must never serve netmap frames clients might "
                "cache)")
        self._maybe_renew_lease()
        with self.lock:
            cur = self.netmap_seq
            epoch = self.policy_epoch
            frame = {"seq": cur, "epoch": epoch,
                     "lease_confirmed": True}
            window = self._netmap_window
            if (since_seq is not None and window
                    and since_seq >= window[0][0]
                    and since_seq <= cur):
                base = None
                for seq_i, snap_i in window:
                    if seq_i == since_seq:
                        base = snap_i
                if base is None:
                    base = window[-1][1]  # since_seq == cur
                current = window[-1][1]
                vis = self._netmap_visible_names_locked(viewer_uuid, current)
                added = [entry for name, entry in current.items()
                         if name not in base and name in vis]
                updated = [entry for name, entry in current.items()
                           if name in base and entry != base[name]
                           and name in vis]
                removed = self._netmap_removed_names_locked(
                    viewer_uuid, base, current)
                frame.update({"kind": "delta", "added": added,
                              "updated": updated, "removed": removed})
                return frame
            peers = [dict(entry)
                     for entry in window[-1][1].values()] \
                if window else []
            if not peers:
                peers = list(self._netmap_snapshot_unlocked().values())
            vis = self._netmap_visible_names_locked(
                viewer_uuid, {p["name"]: p for p in peers})
            peers = [p for p in peers if p["name"] in vis]
            frame.update({"kind": "full", "peers": peers})
            return frame

    def wait_for_seq_change(self, last_seq, timeout=30.0):
        """Block until netmap_seq > last_seq (stream follower support).

        Returns the new seq, or last_seq unchanged on timeout.
        """
        deadline = time.time() + timeout
        while True:
            with self._seq_cv:
                # Deliberate direct read (no self.lock here): the bump
                # path notifies while HOLDING self.lock, so grabbing the
                # store lock inside the condvar would invert lock order.
                cur = self.netmap_seq
                if cur > last_seq:
                    return cur
                remaining = deadline - time.time()
                if remaining <= 0:
                    return cur
                self._seq_cv.wait(timeout=min(remaining, 1.0))

    def acquire_writer_lease(self, force=False):
        """Take over the tailnet (standby -> writer), per D8.

        On success the store RELOADS peers/epoch/seq from disk BEFORE
        the takeover is advertised, so the allocator, the policy epoch
        and the netmap seq all continue from authoritative on-disk
        state (a standby that took over blind could regress both).

        ``force=True`` is the operator/live-migration path: it fences a
        live holder (loud ERROR log; stop the old writer first).
        """
        ok, reason = self.lease.acquire(force=force)
        if ok and self.is_standby:
            with self.lock:
                self.reload_unlocked()
            self.is_standby = False
            logger.error(
                "HA TAKEOVER COMPLETE for %s: this instance is now the "
                "single writer (policy_epoch=%d netmap_seq=%d reloaded "
                "from disk; %d peers). Reason: %s",
                self.peers_file, self.policy_epoch, self.netmap_seq,
                len(self.peers), reason)
        return ok, reason

    def release_writer_lease(self):
        """Graceful handoff (shutdown / live migration to another front)."""
        self.lease.release()

    def _require_writer(self, action):
        """Mutation gate. Caller must NOT hold self.lock. Returns a
        (False, refusal) payload when this instance is a standby."""
        if self.is_standby:
            # Opportunistic takeover: the previous holder may have died
            # or let the lease lapse (documented window elapsed).
            ok, _ = self.acquire_writer_lease()
            if not ok:
                return _standby_refusal(action)
        else:
            if not self.lease.renew():
                # FENCING LOSS: a newer holder took the lease while we were
                # quiet (documented takeover). Demote BEFORE mutating —
                # two writers on one stream is exactly what S6b exists to
                # prevent, so a fenced writer refuses, not double-writes.
                if not self.lease.held:
                    self.is_standby = True
                    logger.error(
                        "HA: demoting to STANDBY before '%s': the write "
                        "lease moved to another instance; refusing to "
                        "mutate from a fenced writer.", action)
                    return _standby_refusal(action)
        return None

    def _maybe_renew_lease(self):
        """Rate-limited lease refresh on SERVED READS.

        A healthy writer with no mutations (idle tailnet, or a front whose
        writes land on heartbeats only a few seconds apart) must still
        keep its lease fresh against the cross-host TTL fallback. Rewrite
        at most once per ttl/3 to keep the fsync cost off the hot path.
        """
        if self.is_standby:
            return
        now = time.time()
        if now - getattr(self, "_lease_renewed_at", 0.0) < self.lease.ttl / 3.0:
            return
        if self.lease.renew():
            self._lease_renewed_at = now

    def reload_unlocked(self):
        """Re-read all authoritative sidecar files (takeover path).

        Caller holds self.lock. Drops the standby's possibly-stale view
        and re-derives the allocator cursor from on-disk truth.
        """
        self.peers = {}
        self.name_index = {}
        self.ip_counter = 1
        self._netmap_window.clear()
        self._load_epoch()
        self._load_seq()
        self._load()
        self._record_netmap_frame_unlocked()

    def _load(self):
        if os.path.exists(self.peers_file):
            with open(self.peers_file, "r") as f:
                data = json.load(f)
        else:
            self._save_unlocked()
            return

        if data:
            first_key = next(iter(data))
            first_val = next(iter(data.values()))
            old_format = (
                isinstance(first_val, dict)
                and "name" not in first_val
                and first_key.count("-") != 4
            )

            if old_format:
                self.peers = {}
                for old_name, info in data.items():
                    uid = str(uuid.uuid4())
                    info["name"] = old_name
                    info["uuid"] = uid
                    info.setdefault("online", False)
                    info.setdefault("last_hello", 0)
                    self.peers[uid] = info
                    self.name_index[old_name] = uid
            else:
                self.peers = data
                for uid, info in self.peers.items():
                    name = info.get("name", "")
                    if name:
                        self.name_index[name] = uid

            if self.peers:
                # Resume the counter above the highest valid host octet seen.
                # Malformed internal_ip values are skipped, not fatal.
                max_octet = 0
                for info in self.peers.values():
                    tail = str(info.get("internal_ip", "")).rsplit(".", 1)[-1]
                    if tail.isdigit():
                        max_octet = max(max_octet, int(tail))
                self.ip_counter = max_octet + 1

        now = time.time()
        for _uid, info in self.peers.items():
            if info.get("online", False) and not info.get("revoked"):
                info["last_hello"] = now
            else:
                # Revoked peers never come back online on load
                info["online"] = False
                info["last_hello"] = 0

        # Backfill keystore for peers migrated from older versions
        for uid, info in self.peers.items():
            privkey, pubkey, gen = self.keys.get_keypair(uid)
            if gen == 0 and info.get("pubkey"):
                # No keystore entry - create one (key_generation stays at 1).
                # Preserve any revocation flag recorded on the peer entry.
                #
                # F2 (pubkey-in-privkey fix): a legacy peer's keypair was
                # generated CLIENT-side, so the server never held its
                # private key; and under key-hierarchy v2 the server holds
                # NO private keys at all. The entry carries pubkey plus a
                # needs_rotation marker: auth still works (possession
                # proofs verify against the real pubkey), and key
                # distribution stays closed until the peer drives a
                # client-side rotation.
                self.keys.keystore[uid] = {
                    "pubkey": info["pubkey"],
                    "key_generation": 1,
                    "last_rotated_at": info.get("registered_at", now),
                    "revoked": bool(info.get("revoked", False)),
                    "provenance": "legacy_client",
                    "needs_rotation": True,
                }
            elif gen > 0 and info.get("revoked") and not self.keys.keystore[uid].get("revoked"):
                # peers.json says revoked but the keystore flag was lost: fail closed
                self.keys.keystore[uid]["revoked"] = True
            # Escrow marking / device binding (v2 provenance bookkeeping).
            if self.keys.provenance(uid) == PROV_ESCROW:
                info["legacy_escrow"] = True
            rec = self.devices.get_by_uid(uid)
            if rec:
                info["device_id"] = rec["device_id"]
                info.setdefault("device_pub", rec["device_pub"])
        self.keys._save()

    def _save_unlocked(self):
        # Save peers + key generation info together
        data = {}
        for uid, info in self.peers.items():
            if info.get("ephemeral"):
                # R2.4/S6: ephemeral state is memory-only by contract.
                continue
            data[uid] = dict(info)
            _, _, gen = self.keys.get_keypair(uid)
            if gen > 0:
                data[uid]["key_generation"] = gen
        # peers.json holds per-peer metadata (pubkey, endpoints, IPs) and
        # key generations only — auth tokens are gone (possession proofs)
        # and private keys live in keystore.json. Still owner-only:
        # topology metadata + revocation flags are sensitive. Created
        # owner-only from the first byte via O_EXCL 0600, never
        # momentarily world-readable (P2-13).
        shared.write_private_json(self.peers_file, data)

    def _name_taken(self, name):
        return name in self.name_index

    def _allocate_ip_unlocked(self):
        """Allocate a unique internal IP inside the valid host range.

        Wraps around at the end of the pool and skips addresses still in
        use PLUS every entry of the reserved-address register (ADR-0014
        — data-driven, no per-address special case; the P4 stub resolver
        100.64.0.100 is the register's first entry) and the S4 observer
        beacon. Returns None when the pool is exhausted (caller must
        reject registration instead of emitting invalid/out-of-range
        addresses).
        """
        used = {info.get("internal_ip") for info in self.peers.values()}
        # S4: the observer-beacon address is never allocated.
        used.add(client_nat.BEACON_MESH_IP)
        # ADR-0014: allocator-owned reserved register.
        used |= self.reserved_ips
        span = self._max_octet - self._min_octet + 1
        octet = self.ip_counter
        if octet < self._min_octet or octet > self._max_octet:
            octet = self._min_octet
        for _ in range(span):
            candidate = f"{self._ip_prefix}.{octet}"
            if candidate not in used:
                # Next allocation starts after the one just handed out.
                self.ip_counter = octet + 1
                return candidate
            octet = self._min_octet if octet >= self._max_octet else octet + 1
        return None

    def _resolve_uid_unlocked(self, name_or_uuid):
        """Resolve a name or uuid to a peer uuid. Caller must hold self.lock."""
        if not name_or_uuid:
            return None
        if name_or_uuid in self.peers:
            return name_or_uuid
        return self.name_index.get(name_or_uuid)

    def _is_revoked_unlocked(self, uid):
        """Revocation check for a *known* uid. Unknown uids are not 'revoked'.

        A peer counts as revoked if either the keystore (authority) or the
        peer entry carries the flag. Caller must hold self.lock.
        """
        if uid is None or uid not in self.peers:
            return False
        return bool(self.peers[uid].get("revoked")) or self.keys.is_revoked(uid)

    # -- revocation management --

    def is_revoked(self, name_or_uuid):
        """True only for KNOWN peers that are revoked."""
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            return self._is_revoked_unlocked(uid)

    def revoke_peer(self, name_or_uuid):
        """Revoke a peer by name or uuid.

        Effects: credentials are denied (get_peer_keys), the peer disappears
        from every other peer's peer list (get_peers -> wg syncconf drops it),
        heartbeats and re-registration are rejected, DNS records stop
        resolving it, and the flag persists in keystore.json + peers.json.
        """
        ref = self._require_writer("revoke_peer")
        if ref:
            return ref
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return False, {"status": "error", "msg": "Unknown name or uuid"}
            self.keys.revoke(uid)
            self.peers[uid]["revoked"] = True
            self.peers[uid]["online"] = False
            self.peers[uid]["key_expired"] = False
            # R8-P0B: exit approval NEVER survives revocation (the S3-B
            # contract this closes). Drop the exit request record AND this
            # node's own exit selection, so a revoke -> unrevoke cycle can
            # never resurrect a previously approved (or selected) exit
            # without a FRESH advertise + admin approve_exit.
            self.peers[uid].pop("exit_advertisement", None)
            self.peers[uid].pop("exit_selected", None)
            self.audit.emit("peer_revoked", device_id=uid,
                            name=self.peers[uid].get("name"))
            self._bump_unlocked()
            self._save_unlocked()
            # S6b: revocation is exactly the policy mutation the epoch
            # exists to certify; a bump here is what makes "the
            # revocation landed at epoch N" checkable by clients and
            # caches (KEY-05/HA-06 contract).
            self._bump_unlocked()
            logger.info("Peer revoked: %s (%s) (policy_epoch=%d)",
                        self.peers[uid].get("name"), uid, self.policy_epoch)
            return True, {
                "status": "ok",
                "uuid": uid,
                "name": self.peers[uid].get("name"),
                "revoked": True,
            }

    def unrevoke_peer(self, name_or_uuid):
        """Lift a revocation. Server-side only: there is NO automatic
        client recovery.

        Server-side effects: credentials for the existing keypair become
        retrievable again (get_peer_keys), the entry returns to other
        peers' peer lists, and DNS resolves it again.

        What does NOT happen: the client never comes back by itself. A
        daemon that was revoked wiped its private key and wg0.conf
        (client_daemon.handle_revocation) and exits; on restart it refuses
        to start without credentials and NEVER re-registers on its own.
        Credentials for a revoked-then-unrevoked peer are never
        auto-recreated; fresh enrollment still goes through the
        enrollment gate like any new peer.

        Recovery is a manual operator procedure — see README
        'Recovering a revoked node': restore the escrowed keypair from the
        server's keystore.json into the peer's config.json, or re-enroll
        the node via a fresh register.
        """
        ref = self._require_writer("unrevoke_peer")
        if ref:
            return ref
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return False, {"status": "error", "msg": "Unknown name or uuid"}
            self.keys.clear_revocation(uid)
            self.peers[uid]["revoked"] = False
            self.audit.emit("peer_unrevoked", device_id=uid,
                            name=self.peers[uid].get("name"))
            self._bump_unlocked()
            self._save_unlocked()
            # S6b: an un-revocation is a POLICY change — certify it.
            self._bump_unlocked()
            logger.info("Revocation lifted: %s (%s)", self.peers[uid].get("name"), uid)
            return True, {
                "status": "ok",
                "uuid": uid,
                "name": self.peers[uid].get("name"),
                "revoked": False,
                # Contract (see docstring): the client is NOT recovered by
                # this call; the operator must restore credentials or
                # re-enroll the node manually.
                "recovery": "manual",
            }
    # -- key lifecycle admin operations (R2.5) --

    def extend_key(self, name_or_uuid,
                   minutes=lifecycle.EXTEND_DEFAULT_MINUTES):
        """Admin rescue for a stranded/expired device: push the node-key
        expiry out by `minutes` (default 30). Restores connectivity
        without touching key material; emits node_key_extended and bumps
        the epoch once so peers re-include the device on their next map.
        """
        try:
            minutes = lifecycle.is_valid_extend_minutes(minutes)
        except ValueError as e:
            return False, {"status": "error", "code": "bad_request",
                           "msg": str(e)}
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return False, {"status": "error",
                               "msg": "Unknown name or uuid"}
            try:
                new_expires = self.keys.extend(uid, minutes=minutes)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
            if new_expires is None:
                return False, {"status": "error", "code": "not_applicable",
                               "msg": "unknown peer, or expiry is disabled "
                                      "for this device (nothing to extend)"}
            was_expired = bool(self.peers[uid].get("key_expired"))
            self._sync_lifecycle_unlocked(uid)
            self.audit.emit(lifecycle.EVENT_EXTENDED, device_id=uid,
                            name=self.peers[uid].get("name"),
                            minutes=minutes, expires_at=new_expires,
                            was_expired=was_expired)
            if was_expired:
                self._bump_unlocked()
            self._save_unlocked()
            return True, {"status": "ok", "uuid": uid,
                          "name": self.peers[uid].get("name"),
                          "key_expires_at": new_expires,
                          "extended_minutes": minutes,
                          "policy_epoch": self.policy_epoch}

    def set_key_expiry(self, name_or_uuid, days=None, disable=None):
        """Per-device expiry policy: `days` (1..180), or
        `disable=True/False`. Disabling emits expiry_disabled; any
        change that un-expiring a device bumps the epoch once.
        """
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return False, {"status": "error",
                               "msg": "Unknown name or uuid"}
            try:
                res = self.keys.set_expiry(uid, days=days, disable=disable)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
            if res is None:
                return False, {"status": "error", "msg": "Unknown peer"}
            expires_at, disabled = res
            was_expired = bool(self.peers[uid].get("key_expired"))
            self._sync_lifecycle_unlocked(uid)
            if disabled:
                self.audit.emit(lifecycle.EVENT_EXPIRY_DISABLED,
                                device_id=uid,
                                name=self.peers[uid].get("name"),
                                reason="admin")
            else:
                self.audit.emit(lifecycle.EVENT_EXTENDED, device_id=uid,
                                name=self.peers[uid].get("name"),
                                key_expires_at=expires_at,
                                reason="policy-set")
            if was_expired and not self._is_expired_unlocked(uid):
                self._bump_unlocked()
            self._save_unlocked()
            return True, {"status": "ok", "uuid": uid,
                          "name": self.peers[uid].get("name"),
                          "key_expires_at": expires_at,
                          "expiry_disabled": disabled,
                          "policy_epoch": self.policy_epoch}

    # -- public, lock-protected methods --

    def register(self, name, pubkey, endpoint, local_endpoint=None,
                 key_expiry_days=None):
        """Register a new peer - server generates the keypair.

        Args:
            endpoint: the public/NAT'd endpoint seen by the server.
            local_endpoint: the LAN endpoint reported by the client (optional).
            key_expiry_days: optional per-device node-key lifetime
                (1..180); default 180 (R2.5). Out-of-range rejects
                registration (bad_request) with no state written.

        Both endpoints are re-validated HERE (defense in depth behind the
        server trust boundary): these strings are distributed to every peer
        and rendered into wg0.conf, so a newline would be root code execution
        via wg-quick PreUp/PreDown. Non-canonical values are refused.

        S6b: registration is a WRITE — a standby without the writer lease
        refuses with 503 naming the lease, and never touches the file.

        R2.4: with the device-approval gate ON the new entry is created
        pending_approval — returned as such and invisible to every other
        viewer (get_peers AND watch_netmap) until approve_device.
        """
        endpoint = shared.canonical_ipv4_endpoint(endpoint)
        if endpoint is None:
            return False, {"status": "error",
                           "msg": "endpoint must be IPv4:port"}
        if local_endpoint is not None:
            local_endpoint = shared.canonical_ipv4_endpoint(local_endpoint)
            if local_endpoint is None:
                return False, {"status": "error",
                               "msg": "local_endpoint must be IPv4:port"}
        if key_expiry_days is not None:
            try:
                lifecycle.validate_expiry_days(key_expiry_days)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
        ref = self._require_writer("register")
        if ref:
            return ref
        with self.lock:
            existing_uid = self.name_index.get(name)
            if existing_uid is not None and self._is_revoked_unlocked(existing_uid):
                # A revoked identity cannot re-register until an admin lifts it
                return False, {"status": "error", "msg": "Peer revoked", "revoked": True}
            if self._name_taken(name):
                return False, {"status": "error", "msg": "Name already taken"}

            node_uuid = str(uuid.uuid4())
            internal_ip = self._allocate_ip_unlocked()
            if internal_ip is None:
                # S6/T10: explicit typed exhaustion, never a bogus octet.
                # The SERVER maps this to a 409 pool_exhausted wire error.
                from shomescale_store_pg import PoolExhaustedError
                raise PoolExhaustedError(
                    f"Internal IP pool {self._ip_prefix}.1.."
                    f"{self._ip_prefix}.{self._max_octet} exhausted")
            try:
                privkey, pubkey = self.keys.create_keypair(
                    node_uuid, key_expiry_days=key_expiry_days)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
            now = self.clock()
            # R9 (R8-QA defect 1): the R2.4 approval gate must gate the
            # LEGACY enrollment path too — server.py:909 still registers
            # legacy peers through HERE, so with the gate ON a legacy
            # enroll used to bypass approval entirely (and the pending
            # device then rode watch_netmap frames, invisible only to
            # get_peers). Same semantics as register_v2: entry is
            # created online but flagged pending_approval, invisible to
            # EVERYONE until an operator approves it (R2.4).
            pending = bool(self.require_device_approval)
            self.peers[node_uuid] = {
                "name": name,
                "uuid": node_uuid,
                "pubkey": pubkey,
                "endpoint": endpoint,
                "local_endpoint": local_endpoint,
                "internal_ip": internal_ip,
                "online": True,
                "pending_approval": pending,
                "last_hello": now,
                "last_seen": now,
                "registered_at": now,
                "bytes_rx": 0,
                "bytes_tx": 0,
                "revoked": False,
                # Dual-accept window marker: the server minted this key
                # and quarantines the private half until the peer
                # migrates via a proven rotate (see KeyEngine).
                "legacy_escrow": True,
                "accept_dns": True,
            }
            self.name_index[name] = node_uuid
            self._sync_lifecycle_unlocked(node_uuid)
            self._save_unlocked()
            self._bump_unlocked()

        return True, {
            "status": "pending_approval" if pending else "ok",
            "internal_ip": internal_ip,
            "uuid": node_uuid,
            "name": name,
            "epoch": self.policy_epoch,
            # S6b D9: the netmap cursor this write produced, and the
            # lease attestation the client guard checks (HA-06).
            "seq": self.netmap_seq,
            "lease_confirmed": True,
        }

    # -- key-hierarchy v2 (R2.2) --

    def register_v2(self, name, device_pub, node_pub, endpoint,
                    local_endpoint=None, enroll_msg=None, device_sig=None,
                    tags=None, owner="", auth_caps=None,
                    key_expiry_days=None):
        """Enroll a v2 device. PUBLIC halves only - never a private key.

        The client proves possession of its device key with an Ed25519
        signature over the canonical enroll message. The durable subject
        is device_id (also returned as ``uuid`` for compatibility), so
        later node-key rotations keep this peer's identity, IP and ACL
        position.

        Key expiry (R2.5): the new node key gets ``key_expiry_days``
        (1..180) from the injected clock, default 180; TAGGED devices
        get expiry DISABLED unless ``key_expiry_days`` is passed
        explicitly (override). A device whose key is currently EXPIRED
        may NOT recover it through re-enroll: an enroll proves only the
        device key, so allowing it would turn every expired node's
        forgotten node.key into a bypass. The sanctioned paths are a
        client-driven ``rotate`` (proves BOTH keys, for a reachable
        device) or an admin ``extend`` (README KEY-LIFECYCLE runbook).

        Re-enroll: an existing peer presenting the SAME device key may
        refresh a lost node key (keeps IP/name); a different device key
        for a taken name is rejected like any name collision.
        """
        endpoint = shared.canonical_ipv4_endpoint(endpoint)
        if endpoint is None:
            return False, {"status": "error",
                           "msg": "endpoint must be IPv4:port"}
        if local_endpoint is not None:
            local_endpoint = shared.canonical_ipv4_endpoint(local_endpoint)
            if local_endpoint is None:
                return False, {"status": "error",
                               "msg": "local_endpoint must be IPv4:port"}
        try:
            ident.require_pub_b64(device_pub, "device_pub")
            ident.require_pub_b64(node_pub, "node_pub")
        except Exception as e:  # AuthError carries the protocol code
            code = getattr(e, "code", "bad_key")
            return False, {"status": "error", "code": code, "msg": str(e)}
        if key_expiry_days is not None:
            try:
                lifecycle.validate_expiry_days(key_expiry_days)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
        if enroll_msg is None or device_sig is None:
            return False, {"status": "error", "code": "auth_required",
                           "msg": "v2 register requires a device-key "
                                  "signature over the enroll message"}
        if not ident.verify_enroll(device_pub, enroll_msg, device_sig):
            return False, {"status": "error", "code": "invalid_proof",
                           "msg": "device signature does not verify"}

        # R2.4: a redeemed auth key OVERWRITES the enrollment intent.
        # Tags/ephemeral/pre-approval come ONLY from the key — the client
        # request is never consulted (client-claimed tags would be a
        # self-granted identity).
        if auth_caps is not None:
            tags = list(auth_caps.get("tags") or [])
            key_ephemeral = bool(auth_caps.get("ephemeral"))
            key_preapproved = bool(auth_caps.get("preapproved"))
            key_id = str(auth_caps.get("id", ""))
        else:
            key_ephemeral = key_preapproved = False
            key_id = ""

        device_id = ident.device_id_for_pub(device_pub)
        with self.lock:
            existing = self.peers.get(device_id)
            if existing is not None:
                if self._is_revoked_unlocked(device_id):
                    return False, {"status": "error",
                                   "msg": "Peer revoked", "revoked": True}
                if existing.get("name") != name:
                    return False, {"status": "error",
                                   "code": "device_enrolled",
                                   "msg": "device already enrolled under "
                                          "another name"}
                if existing.get("pubkey") == node_pub:
                    # Idempotent replay of the original enroll.
                    rec = self.devices.get(device_id) or {}
                    return True, {
                        "status": ("pending_approval"
                                   if existing.get("pending_approval")
                                   else "ok"),
                        "internal_ip": existing["internal_ip"],
                        "uuid": device_id, "device_id": device_id,
                        "name": name,
                        "key_generation": self.keys.get_pubkey(device_id)[1],
                        "server_pub": self.signer.public,
                        "record_sig": rec.get("sig", ""),
                    }
                # Same device, fresh node key: recover in place. The
                # device signature above is the proof of entitlement.
                # A STALE offer (the current binding OR any key that was
                # already replaced) is refused: replaying an old enroll
                # must not roll a peer back to a dead key.
                if self.devices.is_stale_pub(device_id, node_pub):
                    return False, {"status": "error", "code": "stale_binding",
                                   "msg": "offered node key is older than "
                                          "the recorded binding"}
                # R2.5 survival rule: an EXPIRED key is not recoverable
                # through re-enroll (enroll proves only the device key).
                # Rotate (both keys) or admin extend are the sanctioned
                # paths; see docs/KEY-LIFECYCLE.md.
                if self._is_expired_unlocked(device_id):
                    return False, {"status": "error", "code": "key_expired",
                                   "key_expired": True,
                                   "msg": "node key expired; drive a "
                                          "proven rotate or ask an admin "
                                          "to extend this device"}
                res = self.keys.apply_client_rotation(device_id, node_pub)
                if res is None:
                    return False, {"status": "error", "msg": "Key store "
                                                             "refused rotation"}
                existing["pubkey"] = node_pub
                self.devices.bind(device_id, device_id, device_pub, node_pub,
                                  name, tags=tags, owner=owner)
                self.devices.retire(device_id, res[2])
                self._sync_lifecycle_unlocked(device_id)
                self.audit.emit(lifecycle.EVENT_ROTATED, device_id=device_id,
                                name=name, key_generation=res[1],
                                path="enroll-recovery")
                self._bump_unlocked()
                self._save_unlocked()
                rec = self.devices.get(device_id) or {}
                return True, {
                    "status": "ok", "internal_ip": existing["internal_ip"],
                    "uuid": device_id, "device_id": device_id, "name": name,
                    "key_generation": res[1],
                    "server_pub": self.signer.public,
                    "record_sig": rec.get("sig", ""),
                }

            if self._is_revoked_unlocked(self.name_index.get(name)):
                return False, {"status": "error",
                               "msg": "Peer revoked", "revoked": True}
            if self._name_taken(name):
                return False, {"status": "error", "msg": "Name already taken"}

            internal_ip = self._allocate_ip_unlocked()
            if internal_ip is None:
                return False, {"status": "error",
                               "msg": "Internal IP pool exhausted"}
            now = self.clock()
            pending = (bool(self.require_device_approval)
                       and not key_preapproved)
            tagged = bool(tags)
            try:
                self.keys.add_client_pubkey(device_id, node_pub,
                                            ephemeral=key_ephemeral,
                                            key_expiry_days=key_expiry_days,
                                            tagged=tagged)
            except ValueError as e:
                return False, {"status": "error", "code": "bad_request",
                               "msg": str(e)}
            self.peers[device_id] = {
                "name": name,
                "uuid": device_id,          # alias of device_id (compat)
                "device_id": device_id,
                "device_pub": device_pub,
                "pubkey": node_pub,
                "key_schema": 2,
                "endpoint": endpoint,
                "local_endpoint": local_endpoint,
                "internal_ip": internal_ip,
                "online": True,
                "last_hello": now,
                "registered_at": now,
                "bytes_rx": 0,
                "bytes_tx": 0,
                "revoked": False,
                "tags": list(tags or []),
                "pending_approval": pending,
                "approved": not pending,
                "ephemeral": key_ephemeral,
                "enrolled_by_key": key_id,
            }
            self.name_index[name] = device_id
            if key_ephemeral:
                # S6: the signed device record is a DURABLE artifact;
                # ephemeral nodes never get one (and never touch
                # devices.json).
                rec = {}
            else:
                rec = self.devices.bind(device_id, device_id, device_pub,
                                        node_pub, name, tags=tags,
                                        owner=owner)
                self._sync_lifecycle_unlocked(device_id)
            if self.peers[device_id].get("expiry_disabled"):
                # Tagged devices default to expiry-disabled (R2.5): the
                # event makes the auto-decision auditable.
                self.audit.emit(lifecycle.EVENT_EXPIRY_DISABLED,
                                device_id=device_id, name=name,
                                reason="tagged-default" if tagged and
                                key_expiry_days is None else "policy")
            self._save_unlocked()
            self._audit_event("device_enrolled", {
                "device_id": device_id, "name": name, "key_id": key_id,
                "tags": list(tags or []), "ephemeral": key_ephemeral,
                "pending_approval": pending,
            })
            if pending:
                self._audit_event("device_pending_approval",
                                  {"device_id": device_id, "name": name})

        if pending:
            return True, {
                "status": "pending_approval",
                "internal_ip": internal_ip,
                "uuid": device_id,
                "device_id": device_id,
                "name": name,
                "key_generation": 1,
                "server_pub": self.signer.public,
                "record_sig": "",
                "msg": "device enrolled; awaiting administrator approval "
                       "(shomescale server approve %s)" % device_id,
            }
        return True, {
            "status": "ok",
            "internal_ip": internal_ip,
            "uuid": device_id,
            "device_id": device_id,
            "name": name,
            "key_generation": 1,
            "server_pub": self.signer.public,
            "record_sig": rec.get("sig", ""),
        }

    def rotate_node(self, uid, new_node_pub, rotate_msg=None, device_sig=None,
                    device_pub=None):
        """Client-driven node-key rotation for a bound or migrating peer.

        The CALLER (server dispatch) already proved possession of the
        CURRENT node key via auth-v1 wg-keyproof. This method enforces
        the second half: an Ed25519 signature over the canonical rotate
        message from the peer's BOUND device key. For legacy escrowed
        peers the first rotate doubles as migration: it must carry the
        new device_pub, which becomes the peer's binding, and the
        quarantined private key is deleted.

        Identity survives: same device record, same IP, same name, same
        ACL position - only the WireGuard key changes.
        """
        try:
            ident.require_pub_b64(new_node_pub, "new_node_pub")
        except Exception as e:
            code = getattr(e, "code", "bad_key")
            return False, {"status": "error", "code": code, "msg": str(e)}
        with self.lock:
            info = self.peers.get(uid)
            if info is None:
                return False, {"status": "error", "msg": "Unknown peer"}
            if self._is_revoked_unlocked(uid):
                return False, {"status": "error", "msg": "Peer revoked",
                               "revoked": True}
            current_pub = info.get("pubkey")
            bound_device_pub = info.get("device_pub") \
                or (self.devices.get_by_uid(uid) or {}).get("device_pub")

            if bound_device_pub is None:
                # Migration rotate: legacy peer binding its first device.
                if not device_pub:
                    return False, {"status": "error", "code": "auth_required",
                                   "msg": "rotation requires a device key; "
                                          "first rotate must carry "
                                          "device_pub"}
                try:
                    ident.require_pub_b64(device_pub, "device_pub")
                except Exception as e:
                    code = getattr(e, "code", "bad_key")
                    return False, {"status": "error", "code": code,
                                   "msg": str(e)}
                new_device_id = ident.device_id_for_pub(device_pub)
                existing_rec = self.devices.get(new_device_id)
                if existing_rec and existing_rec.get("uid") != uid:
                    return False, {"status": "error", "code": "device_taken",
                                   "msg": "device key already bound to "
                                          "another peer"}
                trusted_device_pub = device_pub
            else:
                if device_pub and device_pub != bound_device_pub:
                    # Stale device record after a re-install: the old
                    # device key can no longer speak for this peer.
                    return False, {"status": "error", "code": "stale_device",
                                   "msg": "device key does not match the "
                                          "recorded binding"}
                trusted_device_pub = bound_device_pub

            if rotate_msg is None or device_sig is None:
                return False, {"status": "error", "code": "auth_required",
                               "msg": "rotation requires a device-key "
                                      "signature over the rotate message"}
            expected = ident.rotate_message(uid, current_pub, new_node_pub,
                                            rotate_msg.get("server_nonce", ""))
            if rotate_msg != expected:
                return False, {"status": "error", "code": "bad_request",
                               "msg": "rotate message does not match the "
                                      "current binding"}
            if not ident.verify_rotate(trusted_device_pub, rotate_msg,
                                       device_sig):
                return False, {"status": "error", "code": "invalid_proof",
                               "msg": "device signature does not verify"}

            res = self.keys.apply_client_rotation(uid, new_node_pub)
            if res is None:
                return False, {"status": "error", "msg": "Key store refused "
                                                         "rotation"}
            new_pub, gen, prev_pub = res
            info["pubkey"] = new_pub
            info["legacy_escrow"] = False
            info["key_schema"] = 2
            device_id = info.get("device_id") or ident.device_id_for_pub(
                trusted_device_pub)
            rec = self.devices.bind(device_id, uid, trusted_device_pub,
                                    new_pub, info["name"],
                                    tags=(self.devices.get(device_id)
                                          or {}).get("tags"),
                                    owner=(self.devices.get(device_id)
                                           or {}).get("owner", ""))
            info["device_id"] = device_id
            info["device_pub"] = trusted_device_pub
            self.devices.retire(device_id, prev_pub)
            # R2.5: a proven rotation IS the re-auth for an expired key
            # (the fresh key carries a fresh lifetime, stamped by
            # KeyEngine). Clear the expiry flag, mirror the lifecycle,
            # audit and bump the epoch ONCE so peers refresh immediately.
            info["key_expired"] = False
            self._sync_lifecycle_unlocked(uid)
            self.audit.emit(lifecycle.EVENT_ROTATED, device_id=device_id,
                            name=info["name"], key_generation=gen,
                            path="rotate")
            self._bump_unlocked()
            self._save_unlocked()

        return True, {
            "status": "ok",
            "uuid": uid,
            "device_id": device_id,
            "key_generation": gen,
            "record_sig": rec.get("sig", ""),
        }

    def rotate_keys(self):
        """Rotate keys for every online, non-revoked peer.

        Legacy escrowed peers: the server mints a fresh keypair (the
        peer fetches it via get_keys inside the grace window).
        v2 / client-owned peers: the server CANNOT mint - it bumps the
        generation and flags needs_rotation so the daemon drives a
        client-side rotation proving BOTH keys. Revoked peers are
        skipped entirely; rotation never refreshes their credentials and
        never clears the revocation flag.
        Returns list of rotated entries (legacy peers only carry a
        privkey field).
        """
        ref = self._require_writer("rotate_keys")
        if ref:
            return []
        with self.lock:
            rotated = []
            for uid, info in self.peers.items():
                if not info.get("online", False):
                    continue
                if self._is_revoked_unlocked(uid):
                    continue
                privkey, pubkey, gen = self.keys.rotate(uid)
                if privkey:
                    info["pubkey"] = pubkey
                    info["key_expired"] = False
                    self._sync_lifecycle_unlocked(uid)
                    self.audit.emit(lifecycle.EVENT_ROTATED, device_id=uid,
                                    name=info["name"], key_generation=gen,
                                    path="admin-rotate")
                    rotated.append({
                        "uuid": uid,
                        "name": info["name"],
                        "pubkey": pubkey,
                        "key_generation": gen,
                        "privkey": privkey,
                    })
            self._save_unlocked()
            if rotated:
                self._bump_unlocked()
            logger.info("Rotated keys for %d peers", len(rotated))
        return rotated

    def hello(self, name_or_uuid, endpoint, local_endpoint=None,
              nat_type=None, observed_udp_endpoint=None,
              local_endpoints=None):
        """Update heartbeat. Accepts name or uuid.

        Revoked peers are rejected with ``revoked: True`` so their daemon
        can tear down local WireGuard state.

        Args:
            endpoint: the public/NAT'd endpoint.
            local_endpoint: the LAN endpoint reported by the client (optional).
            nat_type: client's own STUN classification (S4, optional).
            observed_udp_endpoint: client's best guess of its tunnel tuple
                (S4, informational; the observer's tuple wins on distribution).

        Endpoint fields are refused unless strictly canonical IPv4:port
        (see register() — same wg0.conf injection defence).

        S6b (D9): an endpoint ROAM is netmap-visible but NOT a policy
        mutation — it bumps ``netmap_seq`` (so watch_netmap pushes the
        new endpoint at an unchanged epoch) and deliberately does not
        touch ``policy_epoch``. A heartbeat with no netmap-visible
        change bumps nothing: liveness churn must not refetch the world.
        """
        endpoint = shared.canonical_ipv4_endpoint(endpoint)
        if endpoint is None:
            return False, {"status": "error",
                           "msg": "endpoint must be IPv4:port"}
        if local_endpoint is not None:
            local_endpoint = shared.canonical_ipv4_endpoint(local_endpoint)
            if local_endpoint is None:
                return False, {"status": "error",
                               "msg": "local_endpoint must be IPv4:port"}
        if local_endpoints is not None:
            # R10: re-sanitize at the store layer too (defense-in-depth,
            # same RFC1918-only rules as the server's trust-boundary
            # filter) so no dispatch path that forgets the gate can ever
            # persist unvalidated client aim data.
            local_endpoints, _ = shared.sanitize_local_endpoints(
                local_endpoints)
        ref = self._require_writer("hello")
        if ref:
            return ref
        with self.lock:
            self._enforce_expiry_unlocked()
            uid = self.peers.get(name_or_uuid, {}).get("uuid")
            if uid is None:
                uid = self.name_index.get(name_or_uuid)
            if uid is None:
                return False, {"status": "error", "msg": "Unknown name or uuid"}

            if self._is_revoked_unlocked(uid):
                return False, {
                    "status": "error",
                    "msg": "Peer revoked",
                    "revoked": True,
                    "uuid": uid,
                }

            if self._is_expired_unlocked(uid):
                # R2.5: an expired key may not heartbeat (it is out of
                # the mesh). NOT a revocation: the daemon keeps its key
                # files and must drive a proven rotate to re-auth.
                return False, {
                    "status": "error",
                    "code": "key_expired",
                    "key_expired": True,
                    "msg": "node key expired; drive a client-side rotate "
                           "to re-authenticate (or ask an admin to extend)",
                    "uuid": uid,
                }

            info = self.peers[uid]
            netmap_changed = (
                info.get("endpoint") != endpoint
                or not info.get("online", False)
            )
            info["endpoint"] = endpoint
            if local_endpoint is not None:
                netmap_changed = netmap_changed or \
                    info.get("local_endpoint") != local_endpoint
                info["local_endpoint"] = local_endpoint
            if local_endpoints is not None:
                # R10: a changed candidate list is netmap-visible (it is
                # the LAN aiming data every peer builds rungs from):
                # seq bumps, policy epoch stays. Absent key = untouched.
                netmap_changed = netmap_changed or \
                    list(info.get("local_endpoints") or []) != \
                    list(local_endpoints)
                info["local_endpoints"] = local_endpoints
            if nat_type is not None:
                if nat_type in client_nat.NAT_TYPES:
                    info["nat_type"] = nat_type
                else:
                    logger.warning("Ignoring unknown nat_type %r from %s",
                                   nat_type, name_or_uuid)
            if observed_udp_endpoint is not None:
                # S4 informational field: validated like every other
                # client-supplied endpoint (fail-soft: ignored, never
                # stored raw — a future consumer must not inherit
                # unvalidated client input).
                canon = shared.canonical_ipv4_endpoint(observed_udp_endpoint)
                if canon is None:
                    logger.warning(
                        "Ignoring non-canonical observed_udp_endpoint %r "
                        "from %s", observed_udp_endpoint, name_or_uuid)
                else:
                    if info.get("observed_candidate") != canon:
                        netmap_changed = True
                    info["observed_candidate"] = canon
            info["last_hello"] = self.clock()
            # P1 DNS retention clock: names stay resolvable for
            # DNS_RECORD_RETENTION after last_seen (offline sweep reads it).
            info["last_seen"] = info["last_hello"]
            info["online"] = True
            self._save_unlocked()
            if netmap_changed:
                # Roam / reconnect: seq advances, policy_epoch stays put.
                self._bump_seq_unlocked()

        return True, {"status": "ok"}

    # -- S4: observed endpoints (passive observer) and path reporting --------

    def record_observed(self, pubkey, observed, ts=None):
        """Attribute an observer-recorded tunnel tuple to the peer holding
        that WireGuard public key. Returns the matched uuid or None.

        A CHANGED observed tuple is netmap-visible (it is distributed to
        peers as the aiming point): bump netmap_seq so watchers get the
        delta. A repeated identical observation bumps nothing.
        """
        ts = time.time() if ts is None else ts
        ref = self._require_writer("record_observed")
        if ref:
            return None
        with self.lock:
            for uid, info in self.peers.items():
                if info.get("pubkey") == pubkey:
                    changed = info.get("observed_endpoint") != observed
                    if changed:
                        logger.info("observed_endpoint %s: %s -> %s",
                                    info.get("name"),
                                    info.get("observed_endpoint"), observed)
                    info["observed_endpoint"] = observed
                    info["observed_last_seen"] = ts
                    self._save_unlocked()
                    if changed:
                        self._bump_seq_unlocked()
                    return uid
            return None

    def record_path(self, name_or_uuid, paths):
        """Store per-peer path states reported by a node (report_path).

        ``paths`` maps peer name -> {state, evidence, ...}; kept for the
        dashboard ("why is this pair relayed?"). Dashboard metadata
        only — NOT part of the distributed netmap, so no seq bump; but
        it is a file write, so a standby must not perform it.
        """
        ref = self._require_writer("record_path")
        if ref:
            return False
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid")
            if uid is None:
                uid = self.name_index.get(name_or_uuid)
            if uid is None:
                return False
            self.peers[uid]["paths"] = paths
            self.peers[uid]["paths_updated"] = time.time()
            self._save_unlocked()
        return True

    # Fields accepted from a client netcheck self-report (S4c, R1 D6).
    # Anything else is dropped: the payload is untrusted client output
    # and must not become a store-growth or log-injection channel.
    NETCHECK_FIELDS = ("udp", "udp_blocked", "ipv6_supported",
                       "mapping_varies_by_dest", "hairpin")
    NETCHECK_STRINGS = ("ipv4", "ipv6", "port_mapping", "nat_type",
                        "port_mapping_endpoint")

    def record_netcheck(self, name_or_uuid, report):
        """Store the sanitized netcheck-equivalent self-report (S4c).

        DIAGNOSIS ONLY: path selection reads handshake state (record_path),
        never this field — a client may claim anything about its NAT.
        Returns False for unknown nodes; True when stored.
        """
        clean = {}
        for key in self.NETCHECK_FIELDS:
            value = report.get(key)
            if isinstance(value, bool) or value is None:
                clean[key] = value
        for key in self.NETCHECK_STRINGS:
            value = report.get(key)
            if value is None:
                clean[key] = None
            elif isinstance(value, str) and len(value) <= 64 and \
                    "\n" not in value and "\r" not in value:
                clean[key] = value
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid")
            if uid is None:
                uid = self.name_index.get(name_or_uuid)
            if uid is None:
                return False
            self.peers[uid]["netcheck"] = clean
            self.peers[uid]["netcheck_updated"] = time.time()
            self._save_unlocked()
        return True

    def record_telemetry(self, name_or_uuid, telemetry):
        """Store the sanitized hello telemetry self-report (R7-T4).

        ``telemetry`` must already be the bounded v1 whitelist produced
        by shared.telemetry_sanitize at the server trust boundary; this
        method adds no validation of its own beyond persisting. Same
        security class as record_netcheck: DIAGNOSIS ONLY metadata —
        never part of the distributed netmap (no seq bump), never echoed
        to peers, and a standby must not perform the file write.
        Returns False for unknown nodes; True when stored.
        """
        if not isinstance(telemetry, dict) or not telemetry:
            return False
        ref = self._require_writer("record_telemetry")
        if ref:
            return False
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid")
            if uid is None:
                uid = self.name_index.get(name_or_uuid)
            if uid is None:
                return False
            self.peers[uid]["telemetry"] = telemetry
            self.peers[uid]["telemetry_updated"] = time.time()
            self._save_unlocked()
        return True

    def set_home_region(self, name_or_uuid, region_id):
        """Store the node's MEASURED home relay region (S5a, report_home_
        region). Validation against the map (unknown / STUN-only regions)
        is the server layer's job — the store only persists ints.
        Returns False for an unknown node."""
        try:
            region_id = int(region_id)
        except (TypeError, ValueError):
            return False
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid")
            if uid is None:
                uid = self.name_index.get(name_or_uuid)
            if uid is None:
                return False
            self.peers[uid]["home_region"] = region_id
            self._save_unlocked()
        return True

    def get_peers(self, source_name=None, source_uuid=None,
                  all_peers=False, include_self=False):
        """Return list of online peers the requesting peer is allowed to see.

        Identity resolution: source_uuid wins, then source_name (a name or a
        uuid). ACL rules are evaluated against the resolved canonical *name*
        so name-pattern rules work regardless of how the client identified.

        Deny-by-default: a request whose identity cannot be resolved gets an
        empty list — anonymous peer-list requests must never bypass ACL
        filtering. A pending_approval requester likewise gets an empty
        list (store-level mirror of the wire dispatch's pending gate; R9
        note-2 symmetry). The requester's own entry is excluded unless
        include_self=True (store-level router convenience; the SERVER
        protocol keeps self-exclusion unconditionally).

        ``allowed_ips`` is computed per VIEWER (S2 design §4.2.3):
        ``[internal_ip/32] + [approved prefixes the ACL closure allows]``.
        An unresolvable identity fails closed — /32 only, never prefixes.

        all_peers=True skips ACL/self filtering entirely. Trusted admin
        surfaces (web dashboard) only — never reachable via the client
        protocol.
        """
        return self.get_peers_with_epoch(
            source_name, source_uuid, include_self, all_peers)[1]

    def get_peers_with_epoch(self, source_name=None, source_uuid=None,
                             include_self=False, all_peers=False):
        """Return (epoch, peers). The epoch certifies the peer payload
        (§4.6.3 wire contract: clients refuse payloads whose epoch is
        below their last good epoch). Signature matches PgStore.

        S6b single-writer rule: a STANDBY raises StoreUnavailable —
        a replica that cannot prove it holds the write lease must answer
        503 store_unavailable, NEVER a snapshot read a client might
        cache (that was S6's degraded behaviour; superseded).
        """
        if self.is_standby:
            # Opportunistic takeover inside the documented window: after
            # holder death the standby serves again without a restart.
            ok, _ = self.acquire_writer_lease()
            if not ok:
                raise StoreUnavailable(
                    "standby: this instance does not hold the tailnet "
                    "writer lease; refusing to serve get_peers (a "
                    "standby-served peer set is stale data clients must "
                    "not cache)")
        self._maybe_renew_lease()
        epoch = self.current_epoch()
        return epoch, self._get_peers_impl(
            source_name, source_uuid, all_peers, include_self)

    def _get_peers_impl(self, source_name=None, source_uuid=None,
                        all_peers=False, include_self=False):
        """Peer-view computation (ACL/revocation filtering). Caller holds no lock."""
        with self.lock:
            self._enforce_expiry_unlocked()
            # Resolve identity -> (uuid, canonical name)
            resolved_uuid = None
            resolved_name = None
            if source_uuid and source_uuid in self.peers:
                resolved_uuid = source_uuid
                resolved_name = self.peers[source_uuid]["name"]
            elif source_name:
                if source_name in self.peers:  # uuid passed as name
                    resolved_uuid = source_name
                    resolved_name = self.peers[source_name]["name"]
                elif source_name in self.name_index:
                    resolved_uuid = self.name_index[source_name]
                    resolved_name = source_name

            if resolved_uuid and self._is_revoked_unlocked(resolved_uuid):
                # Fail-closed defense-in-depth: a revoked identity must never
                # receive a peer list, even if an upstream auth layer is
                # bypassed or mis-wired (revocation-branch invariant).
                logger.warning("get_peers from revoked peer %s; denied",
                               resolved_name)
                return None

            if resolved_uuid and self._is_expired_unlocked(resolved_uuid):
                # R2.5 revocation-by-expiry: the expired node's netmap is
                # EMPTY (not a filtered subset, not an error): its peers
                # vanish from its map, and its own key leaves theirs.
                # KEY-04 contract: [] and never None (None = revoked).
                return []

            if resolved_uuid and self.peers.get(resolved_uuid, {}) \
                    .get("pending_approval"):
                # R9 note-2 (store/wire symmetry): a PENDING VIEWER gets an
                # empty netmap from the STORE layer too. The wire dispatch
                # already answers {"status":"pending_approval","peers":[]}
                # before it ever calls into the store, so wire behaviour is
                # unchanged; this mirror is defense-in-depth so a direct
                # store call — or any future dispatch that forgets the wire
                # gate — cannot hand an unapproved device a peer list
                # (S8 device approval). Empty list, never None ([] = empty
                # view, None = revoked; KEY-04 contract as above). This
                # fires BEFORE the all_peers branch on purpose: pending is
                # an APPROVAL state, not an ACL position, and the trusted
                # admin surface lists pending devices via pending_devices(),
                # never via a requester-scoped peer view.
                return []

            if all_peers:
                candidates = []
                for uid, info in self.peers.items():
                    if not info["online"]:
                        continue
                    if self._is_expired_unlocked(uid):
                        continue  # peers drop the expired node (KEY-04)
                    candidates.append(self._peer_entry(uid, info))
                return candidates

            if resolved_name is None:
                logger.warning(
                    "get_peers from unresolvable identity %r; returning no peers",
                    source_uuid or source_name)
                return []

            candidates = []
            # S2b (R1 D10): HA groups. One viewer-scoped view per call:
            # each shared prefix is served ONLY under its elected primary,
            # plus the per-prefix HA map and the blackhole pins
            # (longest-prefix, no broader-prefix fallback) for the response.
            ha_view = self.routes_ha_view_locked(resolved_name)
            ha_served = ha_view["served"]
            for uid, info in self.peers.items():
                if not info["online"]:
                    continue
                if info.get("pending_approval"):
                    # R2.4: a pending device is invisible to everyone
                    # until an operator approves it.
                    continue
                if info.get("key_expired") or self._is_expired_unlocked(uid):
                    # R2.5 KEY-06: an expired node key empties the
                    # peer's view until it re-auths via rotation.
                    continue
                if not include_self and uid == resolved_uuid:
                    continue
                # Per-VIEWER prefix closure (S2 design §4.2.3): /32 plus
                # the approved prefixes the ACL closure allows for THIS
                # viewer. Computed only for a resolved identity — an
                # unresolvable one never reaches this loop ([] return).
                entry = self._peer_entry(uid, info)
                approved = self._routes_for_candidate(
                    resolved_name, info.get("name", uid), info, self.peers,
                    assigned=ha_served.get(uid, []))
                if approved:
                    entry["allowed_ips"] += ", " + ", ".join(approved)
                    entry["approved_routes"] = ", ".join(approved)
                # S4: NAT classification + fresh observed tuple (beacon).
                entry["nat_type"] = info.get("nat_type")
                # S5a: home relay region (peers know where to reach it).
                entry["home_region"] = info.get("home_region")
                observed = info.get("observed_endpoint")
                if observed and time.time() - info.get("observed_last_seen", 0) \
                        > client_nat.OBSERVED_TTL:
                    observed = None  # stale beacon: do not aim at a dead mapping
                entry["observed_endpoint"] = observed
                # R10: additive multi-address LAN candidates (server has
                # already fail-soft validated RFC1918-only). ABSENT, not
                # null, when the peer advertises none: older consumers'
                # payloads stay byte-identical (R6).
                if info.get("local_endpoints"):
                    entry["local_endpoints"] = list(info["local_endpoints"])
                candidates.append(entry)

            # Apply ACL filtering against the canonical name
            allowed = self.acls.filter_peers(resolved_name, candidates)

        return allowed

    def _peer_entry(self, uid, info):
        """Build a peer-list entry (caller must hold self.lock)."""
        entry = {
            "name": info["name"],
            "uuid": uid,
            "pubkey": info["pubkey"],
            "endpoint": info["endpoint"],
            "local_endpoint": info.get("local_endpoint"),
            "internal_ip": info["internal_ip"],
            "allowed_ips": info["internal_ip"] + "/32",
            "approved_routes": "",
            "key_generation": self.keys.get_pubkey(uid)[1],
        }
        device_id = info.get("device_id")
        if device_id:
            # v2 provenance: the durable subject behind this pubkey.
            entry["device_id"] = device_id
            # R2.8 identity binding (card item 2): the SIGNED device record
            # rides the peer entry so every node can verify pubkey/tailnet-IP
            # -> device_id/tags/owner itself. Public material + server sig
            # only; the edge refuses unverified records (fail-closed).
            rec = self.devices.get(device_id)
            if rec:
                entry["device_record"] = rec
        # R2.8 Serve: the node's self-generated TLS public key, so `ca
        # issue` can re-sign after expiry without the node being online.
        if info.get("tls_pub"):
            entry["tls_pub"] = info["tls_pub"]
        return entry

    def set_tls_pub(self, uid, tls_pub):
        """Record the node's self-generated TLS public key (R2.8 Serve).

        Validation lives at the trust boundary (server dispatch); this is
        the authoritative store-side write of the value the CA signs for.
        """
        with self.lock:
            info = self.peers.get(uid)
            if info is None:
                return False
            if info.get("tls_pub") != tls_pub:
                info["tls_pub"] = tls_pub
                self._save_unlocked()
            return True

    def get_peer_keys(self, peer_uuid):
        """Get the current keypair for a peer (privkey + pubkey + generation).

        Returns None for revoked AND expired peers (credentials denied):
        an expired node must re-authenticate, never quietly keep fetching
        key material (KEY-04: "expired node cannot fetch peer keys AT ALL").
        """
        with self.lock:
            self._enforce_expiry_unlocked()
            if self._is_revoked_unlocked(peer_uuid):
                return None
            if self._is_expired_unlocked(peer_uuid):
                return None
            privkey, pubkey, gen = self.keys.get_keypair(peer_uuid)
            if privkey is None:
                return None
            return {
                "privkey": privkey,
                "pubkey": pubkey,
                "key_generation": gen,
            }

    def get_status(self):
        """Full status for web dashboard."""
        with self.lock:
            self._enforce_expiry_unlocked()
            uptime = self.clock() - self.start_time
            peers = []
            for uid, info in self.peers.items():
                time_since_hello = self.clock() - info.get("last_hello", 0)
                peers.append({
                    "name": info["name"],
                    "uuid": uid,
                    "device_id": info.get("device_id", ""),
                    "internal_ip": info["internal_ip"],
                    "pubkey": info["pubkey"],
                    "endpoint": info["endpoint"],
                    "online": info["online"],
                    "revoked": self._is_revoked_unlocked(uid),
                    "legacy_escrow": bool(info.get("legacy_escrow")),
                    "pending_approval": bool(info.get("pending_approval")),
                    "ephemeral": bool(info.get("ephemeral")),
                    "tags": list(info.get("tags") or []),
                    # R2.5 key lifecycle
                    "key_expired": bool(info.get("key_expired")),
                    "key_expires_at": info.get("key_expires_at"),
                    "expiry_disabled": bool(info.get("expiry_disabled")),
                    "last_rotation": info.get("last_rotation", 0),
                    "last_hello": info.get("last_hello", 0),
                    "time_since_hello": round(time_since_hello, 1),
                    "registered_at": info.get("registered_at", 0),
                    "bytes_rx": info.get("bytes_rx", 0),
                    "bytes_tx": info.get("bytes_tx", 0),
                    # R7-T1 telemetry: the client self-reports stored by
                    # record_path / record_netcheck (already sanitized at
                    # write time; netcheck is DIAGNOSIS ONLY). This is the
                    # status/dashboard serializer only — get_peers() and
                    # the netmap are untouched, so these fields never
                    # steer path selection or peer distribution.
                    "paths": info.get("paths") or {},
                    "paths_updated": info.get("paths_updated", 0),
                    "netcheck": info.get("netcheck"),
                    "netcheck_updated": info.get("netcheck_updated", 0),
                    # R7-T4 telemetry: the bounded v1 hello self-report
                    # (shared.telemetry_sanitize at the server gate).
                    # Status serializer only — get_peers()/netmap untouched.
                    "telemetry": info.get("telemetry"),
                    "telemetry_updated": info.get("telemetry_updated", 0),
                    # Last-seen diagnostics: same security class as the
                    # already-exposed "endpoint" (client-observed wire
                    # address), kept for console/metrics consumers.
                    "last_seen": (info.get("last_seen")
                                  or info.get("last_hello", 0)),
                    "observed_endpoint": info.get("observed_endpoint"),
                    "observed_last_seen": info.get("observed_last_seen", 0),
                })
            peers.sort(key=lambda p: (not p["online"], p["name"]))
            online_count = sum(1 for p in peers if p["online"])

        return {
            "uptime": round(uptime, 1),
            "total_peers": len(peers),
            "online": online_count,
            "offline": len(peers) - online_count,
            "revoked": sum(1 for p in peers if p["revoked"]),
            "key_expired": sum(1 for p in peers if p["key_expired"]),
            "policy_epoch": self.policy_epoch,
            "netmap_seq": self.netmap_seq,
            "writer_lease": "held" if self.holds_write_lease else "standby",
            "peers": peers,
        }

    def get_dns_records(self):
        """Return {name_lower: ip} for DNS A records.

        Identity-stable (P1): every *known* peer keeps its records
        regardless of online state until DNS_RECORD_RETENTION seconds
        have passed since last_seen (a sleeping node does not lose its
        name). Stricter states still refuse to resolve (train): revoked,
        expired (revocation-by-expiry reaches every discovery surface)
        and pending-approval peers.
        """
        cutoff = self.clock() - shared.DNS_RECORD_RETENTION
        with self.lock:
            self._enforce_expiry_unlocked()
            records = {}
            for uid, info in self.peers.items():
                if (self._is_revoked_unlocked(uid)
                        or self._is_expired_unlocked(uid)
                        or info.get("pending_approval")):
                    continue
                last_seen = (
                    info.get("last_seen")
                    or info.get("last_hello")
                    or info.get("registered_at")
                    or 0
                )
                info.setdefault("last_seen", last_seen)
                if last_seen >= cutoff:
                    records[info["name"].lower()] = info["internal_ip"]
                    records[uid[:8]] = info["internal_ip"]
        return records

    # -- R2.4 enrollment: settings, approval gate, ephemeral, logout ------

    def _load_approval_setting(self):
        """require_device_approval: settings.json wins; env seeds once.

        A CORRUPT settings file defaults the gate ON (fail closed: we do
        not silently open the tailnet to unapproved devices)."""
        try:
            with open(self.settings_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "require_device_approval" in data:
                return bool(data["require_device_approval"])
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            logger.exception("settings unreadable at %s; approval gate "
                             "forced ON (fail closed)", self.settings_file)
            return True
        env = os.environ.get(shomescale_keys.APPROVAL_ENV, "")
        enabled = env.strip().lower() in ("1", "true", "yes", "on")
        shared.write_private_json(
            self.settings_file, {"require_device_approval": enabled})
        return enabled

    def set_require_approval(self, enabled, actor=""):
        # R2.6 MUTUAL EXCLUSION (S4): device approval and tailnet lock are
        # alternative enrollment authorities; turning the gate ON while a
        # live lock chain exists would let the operator approve devices
        # that the lock then locks out (and vice versa). Disable the lock
        # first. Computed OUTSIDE self.lock: the relay has its own lock
        # and must never be taken under the store lock (ordering).
        if enabled:
            head, disabled = self.lock_relay.head_and_disabled()
            if head and not disabled:
                return {"status": "error", "code": "lock_active",
                        "msg": "tailnet lock is active (head %s); device "
                               "approval cannot be enabled while the lock "
                               "chain is live — run `client lock disable` "
                               "first" % head[:12]}
        with self.lock:
            self.require_device_approval = bool(enabled)
            shared.write_private_json(
                self.settings_file,
                {"require_device_approval": self.require_device_approval})
        self._audit_event("approval_mode_changed",
                          {"enabled": bool(enabled), "actor": actor})
        logger.info("device approval gate %s (actor %r)",
                    "ON" if enabled else "OFF", actor)
        return {"status": "ok",
                "require_device_approval": bool(enabled)}

    # ------------------------------------------------------------------
    # R2.6 tailnet lock: opaque relay surface (see shomescale_lock)
    # ------------------------------------------------------------------

    def lock_advertisement(self):
        """hello/get_peers advertisement fields.

        lock_head is ADVISORY ONLY (public replay over the stored bytes);
        every node re-derives the head from AUM bytes it can verify.
        approval_gate rides along so `lock init` can refuse while the
        device-approval gate is on (mutual exclusion, client side).
        """
        head, disabled = self.lock_relay.head_and_disabled()
        return {"lock_head": head, "lock_disabled": bool(disabled),
                "approval_gate": bool(self.require_device_approval)}

    def lock_publish_aum(self, aum_b64):
        try:
            return self.lock_relay.publish_aum(aum_b64)
        except shomescale_lock.LockError as e:
            return {"status": "error", "code": e.code, "msg": e.msg}

    def lock_chain(self):
        head, disabled = self.lock_relay.head_and_disabled()
        return {"status": "ok", "aums": self.lock_relay.raw_aums(),
                "head": head, "disabled": bool(disabled)}

    def lock_publish_sig(self, node_pub, tlpub, sig):
        """Store a node-key signature. The SUBJECT must be a registered
        peer's CURRENT node key (the coordinator must not be usable as an
        oracle that vouches for arbitrary attacker keys — the sig VALUE is
        still verified only by nodes; this gate only bounds storage)."""
        if not isinstance(node_pub, str) or not isinstance(sig, str):
            return {"status": "error", "code": "bad_request",
                    "msg": "node_pub and sig must be strings"}
        with self.lock:
            found = any(p.get("pubkey") == node_pub
                        for p in self.peers.values())
        if not found:
            return {"status": "error", "code": "unknown_node_pub",
                    "msg": "node_pub matches no registered peer's current "
                           "node key"}
        try:
            return self.lock_relay.publish_sig(node_pub, tlpub, sig)
        except shomescale_lock.LockError as e:
            return {"status": "error", "code": e.code, "msg": e.msg}

    def lock_own_sig(self, uid):
        """Relayed node-key signature for THIS peer's current pubkey."""
        with self.lock:
            pub = self.peers.get(uid, {}).get("pubkey")
        if not pub:
            return None
        entry = self.lock_relay.sig_for(pub)
        if not entry:
            return None
        return {"tlpub": entry["tlpub"], "sig": entry["sig"]}

    def lock_attach_sigs(self, peers):
        """Attach stored node_key_sig to netmap entries (verification is
        still done by the receiving NODE against its own TKA — the relay
        attribution is data, not authority)."""
        for p in peers:
            entry = self.lock_relay.sig_for(p.get("pubkey") or "")
            if entry:
                p["node_key_sig"] = {"tlpub": entry["tlpub"],
                                     "sig": entry["sig"]}
        return peers

    def is_pending(self, name_or_uuid):
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            return bool(uid and self.peers.get(uid, {})
                        .get("pending_approval"))

    def pending_devices(self):
        with self.lock:
            return [{"device_id": uid,
                     "uuid": uid,
                     "name": info.get("name"),
                     "internal_ip": info.get("internal_ip"),
                     "tags": list(info.get("tags") or []),
                     "ephemeral": bool(info.get("ephemeral")),
                     "registered_at": info.get("registered_at", 0)}
                    for uid, info in self.peers.items()
                    if info.get("pending_approval")]

    def _set_approval_state(self, name_or_uuid, approved, actor, event):
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None or uid not in self.peers:
                return False, {"status": "error",
                               "msg": "Unknown name or uuid"}
            info = self.peers[uid]
            info["approved"] = bool(approved)
            info["pending_approval"] = not approved
            self._save_unlocked()
            self._bump_unlocked()
        self._audit_event(event, {"device_id": uid,
                                  "name": info.get("name"), "actor": actor})
        logger.info("device %s -> %s (actor %r)", uid, event, actor)
        return True, {"status": "ok", "device_id": uid,
                      "name": info.get("name"),
                      "pending_approval": not approved}

    def approve_device(self, name_or_uuid, actor=""):
        return self._set_approval_state(name_or_uuid, True, actor,
                                        "device_approved")

    def unapprove_device(self, name_or_uuid, actor=""):
        """Re-lock an approved device.

        Tailscale incompatibility note (S4): Tailnet Lock and device
        approval are MUTUALLY EXCLUSIVE products. When R2.6 lands, the
        lock being enabled must refuse this setting (and vice versa)."""
        return self._set_approval_state(name_or_uuid, False, actor,
                                        "device_unapproved")

    def _remove_peer_unlocked(self, uid, persist=True):
        """Drop a peer record entirely (ephemeral expiry / logout)."""
        info = self.peers.pop(uid, None)
        if info is None:
            return None
        if self.name_index.get(info.get("name")) == uid:
            self.name_index.pop(info.get("name"), None)
        self.keys.remove(uid)
        if persist:
            self._save_unlocked()
        return info

    def logout(self, uid):
        """Peer-initiated departure (S6). Ephemeral nodes are REMOVED
        from the tailnet immediately; persistent ones merely go
        offline."""
        with self.lock:
            info = self.peers.get(uid)
            if info is None:
                return {"status": "error", "msg": "Unknown peer"}
            if info.get("ephemeral"):
                self._remove_peer_unlocked(uid, persist=False)
                self._bump_unlocked()
                self._audit_event("ephemeral_logout",
                                  {"device_id": uid,
                                   "name": info.get("name")})
                logger.info("ephemeral node %s logged out; removed",
                            info.get("name"))
                return {"status": "ok", "removed": True}
            info["online"] = False
            self._save_unlocked()
            return {"status": "ok", "removed": False}

    def sweep_ephemeral(self, now=None):
        """Auto-remove ephemeral peers idle past EPHEMERAL_TTL_SECONDS.

        Full removal (peers + keystore + name index): a re-enrolled node
        is a NEW enrollment and gets a fresh IP, matching Tailscale
        ephemeral nodes (S6)."""
        now = time.time() if now is None else now
        cutoff = now - shared.EPHEMERAL_TTL_SECONDS
        removed = []
        with self.lock:
            for uid, info in list(self.peers.items()):
                if (info.get("ephemeral")
                        and float(info.get("last_hello", 0)) < cutoff):
                    self._remove_peer_unlocked(uid, persist=False)
                    removed.append(info.get("name") or uid)
            if removed:
                self._bump_unlocked()
                self._save_unlocked()
        for name in removed:
            self._audit_event("ephemeral_expired", {"name": name})
        if removed:
            logger.info("ephemeral sweep removed %d node(s)", len(removed))
        return len(removed)

    def timeout_check(self):
        """Mark peers stale as offline; enforce key expiry transitions so
        an idle server still propagates revocation-by-expiry.

        Offline transitions are netmap-visible -> netmap_seq bump (the
        epoch is untouched: a timeout is not a policy mutation). A
        STANDBY skips: it must not write the shared file; the writer's
        own checker owns this mutation.
        """
        if self.is_standby:
            return
        now = self.clock()
        with self.lock:
            self._enforce_expiry_unlocked()
            changed = False
            for info in self.peers.values():
                if (
                    info["last_hello"] < now - shared.HEARTBEAT_TIMEOUT
                    and info.get("online")
                ):
                    info["online"] = False
                    changed = True
            if changed:
                self._save_unlocked()
                self._bump_seq_unlocked()
        self.sweep_ephemeral(now=now)
        self.prune_route_requests(now=now)

    def reload_acls(self):
        """Reload ACL configuration from disk.

        R2.3 fail-closed rule: when the configured file is a policy-v3
        document, an invalid file is *rejected* — the previously applied
        policy keeps serving and a ``policy_rejected`` audit event names the
        precise failing path. Legacy ``acls.json`` keeps the S1/F1 semantics
        (corrupt file on disk -> deny-all inside AclEngine).
        """
        if self.policy_manager is not None:
            try:
                engine = self.policy_manager.apply()
            except PolicyRejected:
                logger.error("policy reload rejected; previous policy keeps serving")
                return False
            self.acls = engine
            self._policy_version += 1
            self.next_epoch()
            return True
        self.acls.reload()
        self.next_epoch()
        return True

    # -- policy / audit surfaces (R2.3; audit is upgraded by R2.7) -----------

    def _build_policy_engine(self, acls_file):
        """Route v3 policy files to the PolicyManager; legacy to AclEngine."""
        if not acls_file:
            return AclEngine(None)
        try:
            doc, _text, _c, _p = parse_policy_file(acls_file)
            is_v3 = doc.get("version") == 3
        except PolicyRejected:
            is_v3 = False     # unparsable even as HuJSON -> legacy semantics (fail closed)
        except Exception:
            is_v3 = False
        if not is_v3:
            return AclEngine(acls_file)
        self.policy_manager = PolicyManager(acls_file, audit=self._audit_event,
                                            devices_fn=self._policy_devices)
        try:
            return self.policy_manager.apply()
        except PolicyRejected:
            logger.error("initial policy load rejected; failing closed (deny-all)")
            return PolicyEngine.deny_all()

    def _policy_devices(self):
        """Device facts (name/tags/owner/IP) for policy compilation/tests."""
        with self.lock:
            return [dict(info) for info in self.peers.values()]

    def attach_policy_anchor(self, sink, start_seq: int = 0) -> None:
        """t_52940d6f: bind policy-events.jsonl to the audit chain.

        ``sink(line, seq)`` is called exactly once per successfully
        appended sidecar line (``seq`` = 1-based line number); the wiring
        side covers pre-existing lines with a whole-file baseline anchor.
        """
        with self._policy_anchor_lock:
            self._policy_anchor_sink = sink
            self._policy_anchor_seq = max(0, int(start_seq))

    def append_audit_event(self, event, **details):
        """Append one JSONL audit record. R2.7 upgrades this to the hash chain;
        the event names (policy_applied / policy_rejected) are the contract.

        Review-D1 (D-4): the file write and the anchor-seq assignment share
        _policy_anchor_lock, so a line and its seq can never interleave
        under a future caller that does not hold store.lock (same shape
        as the lifecycle AuditLog.emit, which writes+anchors under its
        own lock). The sink itself runs OUTSIDE the lock."""
        record = {"ts": time.time(), "event": event}
        record.update(details)
        line = json.dumps(record, sort_keys=True) + "\n"
        anchored = False
        seq = 0
        with self._policy_anchor_lock:
            try:
                # Created 0600 (shared with the R2.5 lifecycle AuditLog,
                # which enforces the same mode): plain open() here would
                # win the creation race at 0644 and fail the perms sweep.
                exists = os.path.exists(self.audit_file)
                fd = os.open(self.audit_file,
                             os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(line)
                if not exists:
                    os.chmod(self.audit_file, 0o600)
            except OSError:
                logger.exception("audit append failed for %s", event)
            else:
                sink = self._policy_anchor_sink
                if sink is not None:
                    self._policy_anchor_seq += 1
                    seq = self._policy_anchor_seq
                    anchored = True
        if anchored:
            # Anchor failure must never break the serving path; the raw
            # sidecar line is already durably written.
            try:
                sink(line, seq)
            except Exception:
                logger.exception("sidecar anchor failed for %s seq %d",
                                 self.audit_file, seq)

    def _audit_event(self, event, details):
        self.append_audit_event(event, **(details or {}))

    def get_audit_events(self, limit=100):
        """Return the last ``limit`` audit records (oldest first)."""
        try:
            with open(self.audit_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return []
        out = []
        for line in lines[-max(0, int(limit)):]:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def try_reload_acls(self):
        """Audit-friendly reload: (ok, result) with verbatim diff or the
        exact rejection reason; never mutates on rejection. Handles BOTH
        policy-v3 (PolicyManager, R2.3) and the legacy AclEngine
        (AclEngine.reload_and_diff, R2.7)."""
        mgr = self.policy_manager
        if mgr is not None:
            before = mgr.engine.raw_text if mgr.engine is not None else ""
            try:
                engine = mgr.apply()
            except PolicyRejected:
                return False, {"reason": mgr.last_error or "policy rejected"}
            self.acls = engine
            self._policy_version += 1
            self.next_epoch()
            return True, {
                "diff": {"before": before or "", "after": engine.raw_text or ""},
                "policy_version": self._policy_version,
                "policy_hash": engine.policy_hash,
            }
        return self.acls.reload_and_diff()

    def get_topology(self):
        """Return nodes + edges for the ACL topology graph.

        Returns all peers as nodes, and ALL pairwise directed edges
        showing whether the ACL allows or blocks communication.
        This reveals the full policy even for peers that can't see
        each other (unlike get_peers which filters out blocked peers).
        """
        with self.lock:
            nodes = []
            peer_names = []  # for group resolution
            for uid, info in self.peers.items():
                nodes.append({
                    "name": info["name"],
                    "uuid": uid,
                    "internal_ip": info["internal_ip"],
                    "online": info.get("online", False),
                    "revoked": self._is_revoked_unlocked(uid),
                    "_k": uid,
                })
                peer_names.append(info["name"])

            edges = []
            peer_lookup = {p["name"]: p["uuid"] for p in nodes}
            for src_name, src_uuid in peer_lookup.items():
                for dst_name, dst_uuid in peer_lookup.items():
                    if src_uuid == dst_uuid:
                        continue
                    allowed = self.acls.is_allowed(src_name, dst_name)
                    edges.append({
                        "from": src_uuid,
                        "to": dst_uuid,
                        "allowed": allowed,
                    })

        rules_data = self.acls.get_rules_data(peer_names)
        return {
            "nodes": nodes,
            "edges": edges,
            "rules": rules_data,
        }
