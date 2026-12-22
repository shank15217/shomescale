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
from shomescale_ha import StoreUnavailable, WriterLease
from shomescale_store_acls import AclEngine
from shomescale_rotation import KeyEngine
from shomescale_routes import RoutesStoreMixin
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


class PeersStore(RoutesStoreMixin, DnsPolicyStoreMixin):
    """Thread-safe peers registry backed by a JSON file.

    Keys are uuid4 strings. Human names are display names only.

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
      authority: the ``revoked`` flag is persisted to keystore.json and
      survives restarts and key rotations.
    - The peers dict mirrors the flag (``info["revoked"]``) for display
      and for the case where a keystore entry is rebuilt from peers.json.
    - All credential / peer-distribution paths (get_peers, get_peer_keys,
      register, hello, DNS records) enforce revocation.

    Route advertisement/approval behaviour comes from RoutesStoreMixin (S2).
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
        self.acls = AclEngine(acls_file)
        self.keys = KeyEngine(base_dir)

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

    def watch_netmap(self, since_seq=None):
        """Resumable netmap delivery (S6b D9).

        ``since_seq=None`` -> full map. Cursor inside the retained
        window -> delta {added, updated, removed} up to the current
        seq. Cursor older than the window (or after a store restart,
        when no window is retained) -> full map. Every frame carries
        {seq, epoch, kind}; ``seq`` advances on ANY netmap change
        (including endpoint roam at an UNCHANGED epoch), ``epoch``
        certifies policy and guards regressions only.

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
            if (since_seq is not None and self._netmap_window
                    and since_seq >= self._netmap_window[0][0]
                    and since_seq <= cur):
                base = None
                for seq_i, snap_i in self._netmap_window:
                    if seq_i == since_seq:
                        base = snap_i
                if base is None:
                    base = self._netmap_window[-1][1]  # since_seq == cur
                current = self._netmap_window[-1][1]
                added = [entry for name, entry in current.items()
                         if name not in base]
                updated = [entry for name, entry in current.items()
                           if name in base and entry != base[name]]
                removed = [name for name in base if name not in current]
                frame.update({"kind": "delta", "added": added,
                              "updated": updated, "removed": removed})
                return frame
            peers = [dict(entry)
                     for entry in self._netmap_window[-1][1].values()] \
                if self._netmap_window else []
            if not peers:
                peers = list(self._netmap_snapshot_unlocked().values())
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
                # private key. The old backfill wrote the *pubkey* into the
                # privkey slot, and any key fetch handed that garbage to the
                # peer to install as a WireGuard private key. The entry now
                # carries privkey=None plus a needs_rotation marker: auth
                # still works (possession proofs verify against the real
                # pubkey), key distribution stays closed until the first
                # rotation mints a server-side keypair.
                self.keys.keystore[uid] = {
                    "privkey": None,
                    "pubkey": info["pubkey"],
                    "key_generation": 1,
                    "last_rotated_at": info.get("registered_at", now),
                    "revoked": bool(info.get("revoked", False)),
                    "needs_rotation": True,
                }
            elif gen > 0 and info.get("revoked") and not self.keys.keystore[uid].get("revoked"):
                # peers.json says revoked but the keystore flag was lost: fail closed
                self.keys.keystore[uid]["revoked"] = True
        self.keys._save()

    def _save_unlocked(self):
        # Save peers + key generation info together
        data = {}
        for uid, info in self.peers.items():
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
    # -- public, lock-protected methods --

    def register(self, name, pubkey, endpoint, local_endpoint=None):
        """Register a new peer - server generates the keypair.

        Args:
            endpoint: the public/NAT'd endpoint seen by the server.
            local_endpoint: the LAN endpoint reported by the client (optional).

        Both endpoints are re-validated HERE (defense in depth behind the
        server trust boundary): these strings are distributed to every peer
        and rendered into wg0.conf, so a newline would be root code execution
        via wg-quick PreUp/PreDown. Non-canonical values are refused.

        S6b: registration is a WRITE — a standby without the writer lease
        refuses with 503 naming the lease, and never touches the file.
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
            privkey, pubkey = self.keys.create_keypair(node_uuid)
            now = time.time()
            self.peers[node_uuid] = {
                "name": name,
                "uuid": node_uuid,
                "pubkey": pubkey,
                "endpoint": endpoint,
                "local_endpoint": local_endpoint,
                "internal_ip": internal_ip,
                "online": True,
                "last_hello": now,
                "last_seen": now,
                "registered_at": now,
                "bytes_rx": 0,
                "bytes_tx": 0,
                "revoked": False,
                "accept_dns": True,
            }
            self.name_index[name] = node_uuid
            self._save_unlocked()
            self._bump_unlocked()

        return True, {
            "status": "ok",
            "internal_ip": internal_ip,
            "uuid": node_uuid,
            "name": name,
            "epoch": self.policy_epoch,
            # S6b D9: the netmap cursor this write produced, and the
            # lease attestation the client guard checks (HA-06).
            "seq": self.netmap_seq,
            "lease_confirmed": True,
        }

    def rotate_keys(self):
        """Rotate keypair for every online, non-revoked peer.

        Revoked peers are skipped entirely: rotation never refreshes their
        credentials and never clears the revocation flag.
        Returns list of rotated entries.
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
              nat_type=None, observed_udp_endpoint=None):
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
        ref = self._require_writer("hello")
        if ref:
            return ref
        with self.lock:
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
            if nat_type is not None:
                if nat_type in client_nat.NAT_TYPES:
                    info["nat_type"] = nat_type
                else:
                    logger.warning("Ignoring unknown nat_type %r from %s",
                                   nat_type, name_or_uuid)
            if observed_udp_endpoint is not None:
                if info.get("observed_candidate") != observed_udp_endpoint:
                    netmap_changed = True
                info["observed_candidate"] = observed_udp_endpoint
            info["last_hello"] = time.time()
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

    def get_peers(self, source_name=None, source_uuid=None,
                  all_peers=False, include_self=False):
        """Return list of online peers the requesting peer is allowed to see.

        Identity resolution: source_uuid wins, then source_name (a name or a
        uuid). ACL rules are evaluated against the resolved canonical *name*
        so name-pattern rules work regardless of how the client identified.

        Deny-by-default: a request whose identity cannot be resolved gets an
        empty list — anonymous peer-list requests must never bypass ACL
        filtering. The requester's own entry is excluded unless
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

            if all_peers:
                candidates = []
                for uid, info in self.peers.items():
                    if not info["online"]:
                        continue
                    candidates.append(self._peer_entry(uid, info))
                return candidates

            if resolved_name is None:
                logger.warning(
                    "get_peers from unresolvable identity %r; returning no peers",
                    source_uuid or source_name)
                return []

            candidates = []
            for uid, info in self.peers.items():
                if not info["online"]:
                    continue
                if not include_self and uid == resolved_uuid:
                    continue
                # Per-VIEWER prefix closure (S2 design §4.2.3): /32 plus
                # the approved prefixes the ACL closure allows for THIS
                # viewer. Computed only for a resolved identity — an
                # unresolvable one never reaches this loop ([] return).
                entry = self._peer_entry(uid, info)
                approved = self._routes_for_candidate(
                    resolved_name, info.get("name", uid), info, self.peers)
                if approved:
                    entry["allowed_ips"] += ", " + ", ".join(approved)
                    entry["approved_routes"] = ", ".join(approved)
                # S4: NAT classification + fresh observed tuple (beacon).
                entry["nat_type"] = info.get("nat_type")
                observed = info.get("observed_endpoint")
                if observed and time.time() - info.get("observed_last_seen", 0) \
                        > client_nat.OBSERVED_TTL:
                    observed = None  # stale beacon: do not aim at a dead mapping
                entry["observed_endpoint"] = observed
                candidates.append(entry)

            # Apply ACL filtering against the canonical name
            allowed = self.acls.filter_peers(resolved_name, candidates)

        return allowed

    def _peer_entry(self, uid, info):
        """Build a peer-list entry (caller must hold self.lock)."""
        return {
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

    def get_peer_keys(self, peer_uuid):
        """Get the current keypair for a peer (privkey + pubkey + generation).

        Returns None for revoked peers (credentials denied).
        """
        with self.lock:
            if self._is_revoked_unlocked(peer_uuid):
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
            uptime = time.time() - self.start_time
            peers = []
            for uid, info in self.peers.items():
                time_since_hello = time.time() - info.get("last_hello", 0)
                peers.append({
                    "name": info["name"],
                    "uuid": uid,
                    "internal_ip": info["internal_ip"],
                    "pubkey": info["pubkey"],
                    "endpoint": info["endpoint"],
                    "online": info["online"],
                    "revoked": self._is_revoked_unlocked(uid),
                    "last_hello": info.get("last_hello", 0),
                    "time_since_hello": round(time_since_hello, 1),
                    "registered_at": info.get("registered_at", 0),
                    "bytes_rx": info.get("bytes_rx", 0),
                    "bytes_tx": info.get("bytes_tx", 0),
                })
            peers.sort(key=lambda p: (not p["online"], p["name"]))
            online_count = sum(1 for p in peers if p["online"])

        return {
            "uptime": round(uptime, 1),
            "total_peers": len(peers),
            "online": online_count,
            "offline": len(peers) - online_count,
            "revoked": sum(1 for p in peers if p["revoked"]),
            "policy_epoch": self.policy_epoch,
            "netmap_seq": self.netmap_seq,
            "writer_lease": "held" if self.holds_write_lease else "standby",
            "peers": peers,
        }

    def get_dns_records(self):
        """Return {name_lower: ip} for DNS records.

        Identity-stable: every *known* peer keeps its records regardless of
        online state until DNS_RECORD_RETENTION seconds have passed since
        last_seen (a sleeping node does not lose its name).
        """
        cutoff = time.time() - shared.DNS_RECORD_RETENTION
        with self.lock:
            records = {}
            for uid, info in self.peers.items():
                # P2 merge: revocation guard (train) + retention-bounded
                # identity stability (P1) — revoked peers never resolve,
                # known peers keep records until retention lapses.
                if self._is_revoked_unlocked(uid):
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

    def timeout_check(self):
        """Mark peers stale as offline; prune dead route requests.

        Offline transitions are netmap-visible -> netmap_seq bump (the
        epoch is untouched: a timeout is not a policy mutation). A
        STANDBY skips: it must not write the shared file; the writer's
        own checker owns this mutation.
        """
        if self.is_standby:
            return
        now = time.time()
        with self.lock:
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
        self.prune_route_requests(now=now)

    def reload_acls(self):
        """Reload ACL configuration from disk."""
        self.acls.reload()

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
