"""shomescale key store v2: public keys on disk, private keys never.

R2.2 replaced the server-side escrow with client-generated node keys:

* ``pubkeys.json``  - every peer's WireGuard PUBLIC key, generation,
  revocation flag and provenance. This is all the server needs:
  auth-v1 possession proofs verify against the registered PUBKEY with
  the server's own ephemeral, so the server never requires the peer's
  private key for anything except legacy handouts.
* ``escrow.json``   - QUARANTINE FILE for private keys only. Written
  solely for peers that registered through the legacy (pre-v2) protocol
  and for legacy-register dual-accept handouts. Every entry is a
  migration TODO: the key is deleted the moment the peer rotates to a
  client-generated node key (proof of possession of old node key +
  device-key signature; automatic since the R2.5 client-driven rotation
  flow), or when the peer is revoked. When the file is
  empty it is removed; a fleet with no escrow.json has no escrow.

Legacy ``keystore.json`` is migrated on first load (split into the two
files above, then deleted) so an upgraded coordination host drops its
bulk escrow immediately and holds per-peer keys only until each peer
runs its one-time migration.

Flow:
1. v2 peers register with node_pub (public half only) - nothing private
   is ever received or generated for them server-side.
2. Legacy peers keep working (dual-accept window); their private key
   lives in escrow.json until they migrate via `rotate`.
3. Rotation bumps key_generation; clients detect the bump and drive a
   client-side rotation (the server cannot mint keys for v2 peers).
"""

import json
import logging
import os
import threading
import time
from typing import Callable, Optional

import shared
import shomescale_lifecycle as lifecycle

logger = logging.getLogger("shomescale-rotation")

# Historical filename (used by KeystoreTests and by PeersStore callers to
# derive the state directory). The legacy file is migrated away on load.
KEYSTORE_FILE = "keystore.json"
PUBKEYS_FILE = "pubkeys.json"    # public material only - the v2 store
ESCROW_FILE = "escrow.json"      # legacy quarantine: private keys, per-peer

# Provenance of a peer's current node key.
PROV_ESCROW = "escrow"           # legacy register: server minted it
PROV_CLIENT = "client"           # v2: client generated it (or migrated)
PROV_LEGACY = "legacy_client"    # historical client-side key, pre-v2


def generate_keypair():
    """Generate a WireGuard-format X25519 keypair, stdlib-only.

    Pure Python (RFC 7748 clamp) - the old implementation shelled out to
    `wg genkey`, coupling the *server* to a data-plane binary it no
    longer needs. Same output format as `wg` (base64 of 32 raw bytes).
    """
    import shomescale_identity as ident
    priv = ident.new_node_key()
    return priv, ident.node_pub_for(priv)


class KeyEngine:
    """Per-peer public key registry (plus a legacy private-key quarantine).

    The class keeps its historical name and the ``keystore`` attribute
    (dict of PUBLIC entries keyed by peer uuid) for compatibility.
    Server is NOT the key authority anymore: it stores public material
    and verifies proof-of-possession; private keys appear in memory only
    transiently for legacy registration/rotation handouts.
    """

    def __init__(self, base_dir=".", clock: Optional[Callable[[], float]] = None):
        self.lock = threading.Lock()
        self.clock: Callable[[], float] = clock or time.time
        self.keystore: dict[str, dict] = {}  # uid -> public entry (no privkey)
        self.escrow: dict[str, str] = {}     # uid -> privkey_b64 (quarantine)
        self.store_file = os.path.join(base_dir, PUBKEYS_FILE)
        self.escrow_file = os.path.join(base_dir, ESCROW_FILE)
        self.legacy_file = os.path.join(base_dir, KEYSTORE_FILE)
        # The keystore directory may not exist yet (fresh state dir, or a
        # per-test tmp subdir named before creation): create it eagerly so
        # the first save cannot die on a missing parent (KEY-05 path).
        try:
            if base_dir and not os.path.isdir(base_dir):
                os.makedirs(base_dir, exist_ok=True)
        except OSError as e:
            logger.error("could not create keystore dir %s: %s", base_dir, e)
        self._load()

    # -- persistence --

    def _load(self):
        if os.path.exists(self.store_file):
            try:
                with open(self.store_file) as f:
                    self.keystore = json.load(f)
            except Exception:
                logger.warning("Failed to load pubkeys, starting fresh")
                self.keystore = {}
        if os.path.exists(self.escrow_file):
            try:
                with open(self.escrow_file) as f:
                    self.escrow = json.load(f)
            except Exception:
                logger.warning("Failed to load escrow quarantine")
                self.escrow = {}
        if os.path.exists(self.legacy_file):
            self._migrate_keystore_json()
        # Defensive: pubkeys.json must never carry private material. If a
        # pre-fix file (or a crash mid-migration) left one behind, move it
        # into the quarantine instead of silently dropping or trusting it.
        for uid, entry in list(self.keystore.items()):
            stray = entry.pop("privkey", None)
            if stray and not entry.get("revoked"):
                self.escrow.setdefault(uid, stray)
        self._save()

    def _migrate_keystore_json(self):
        """Split the legacy bulk-escrow file and delete it immediately.

        Private material for peers that have NOT yet migrated moves to
        the per-peer quarantine (revoked peers are dropped outright);
        the bulk file is removed in the same load, so the upgraded host
        no longer holds one file that yields every node's identity.
        """
        try:
            with open(self.legacy_file) as f:
                legacy = json.load(f)
        except Exception:
            legacy = {}
        moved = 0
        for uid, entry in (legacy or {}).items():
            if not isinstance(entry, dict):
                continue
            priv = entry.get("privkey")
            pub = entry.get("pubkey")
            revoked = bool(entry.get("revoked"))
            rec = {
                "pubkey": pub,
                "prev_pubkey": entry.get("prev_pubkey"),
                "key_generation": entry.get("key_generation", 1),
                "last_rotated_at": entry.get("last_rotated_at", 0),
                "revoked": revoked,
                "provenance": PROV_ESCROW if priv else PROV_LEGACY,
            }
            if entry.get("needs_rotation"):
                rec["needs_rotation"] = True
            self.keystore[uid] = rec
            if priv and not revoked:
                self.escrow[uid] = priv
                moved += 1
        try:
            os.remove(self.legacy_file)
        except OSError:
            pass
        logger.warning(
            "keystore.json migrated: %d public entries to %s; %d private "
            "keys quarantined to %s (deleted per-peer on migration or "
            "revocation). Bulk escrow file REMOVED.",
            len(self.keystore), PUBKEYS_FILE, moved, ESCROW_FILE)

    def _save(self):
        # pubkeys.json is public material but still 0600 (topology).
        # R2.4/S6: ephemeral peers are MEMORY-ONLY — their keystore
        # entries never reach disk (a restart forgets them entirely).
        shared.write_private_json(
            self.store_file,
            {k: v for k, v in self.keystore.items()
             if not v.get("ephemeral")})
        if self.escrow:
            shared.write_private_json(self.escrow_file, self.escrow)
        elif os.path.exists(self.escrow_file):
            try:
                os.remove(self.escrow_file)
            except OSError:
                pass

    # -- expiry policy (R2.5) --

    def _apply_expiry_policy(self, entry, key_expiry_days=None, tagged=False):
        """Stamp expires_at/expiry_disabled/expiry_days from the
        INJECTED clock. Entries never carry private material; these
        fields are public lifecycle metadata."""
        expires_at, disabled, days = lifecycle.resolve_expiry(
            key_expiry_days, tagged, self.clock())
        entry["expires_at"] = expires_at
        entry["expiry_disabled"] = disabled
        entry["expiry_days"] = days

    # -- registration paths --

    def add_client_pubkey(self, peer_uuid, pubkey, revoked=False,
                          ephemeral=False, key_expiry_days=None,
                          tagged=False):
        """Record a CLIENT-generated node public key (v2 path).

        No private material is created or accepted here - by design the
        server cannot add a client private key to its own store.
        ephemeral=True (R2.4/S6): the entry lives only in memory and is
        filtered out of every persist; the node is forgotten on restart.

        Raises ValueError for an out-of-range key_expiry_days (caller
        maps it to a protocol bad_request BEFORE any state is written).
        """
        # Validate BEFORE touching state.
        probe = {}
        self._apply_expiry_policy(probe, key_expiry_days, tagged)
        with self.lock:
            entry = {
                "pubkey": pubkey,
                "key_generation": 1,
                "last_rotated_at": self.clock(),
                "revoked": revoked,
                "provenance": PROV_CLIENT,
            }
            entry["expires_at"] = probe["expires_at"]
            entry["expiry_disabled"] = probe["expiry_disabled"]
            entry["expiry_days"] = probe["expiry_days"]
            if ephemeral:
                entry["ephemeral"] = True
            self.keystore[peer_uuid] = entry
            self.escrow.pop(peer_uuid, None)
            if not ephemeral:
                self._save()
            return pubkey

    def remove(self, peer_uuid):
        """Drop every trace of a peer from the key store (ephemeral
        expiry / logout). Idempotent."""
        with self.lock:
            existed = self.keystore.pop(peer_uuid, None) is not None
            self.escrow.pop(peer_uuid, None)
            if existed:
                self._save()
            return existed

    def create_keypair(self, peer_uuid, key_expiry_days=None, tagged=False):
        """LEGACY register only: mint a keypair and quarantine its priv.

        Kept for the dual-accept window (old clients have no local key).
        The private key is returned once to the registering peer and
        parked in escrow.json until that peer migrates to a
        client-generated node key or is revoked. Raises ValueError for
        out-of-range key_expiry_days BEFORE any state is written.
        """
        probe = {}
        self._apply_expiry_policy(probe, key_expiry_days, tagged)
        with self.lock:
            privkey, pubkey = generate_keypair()
            self.keystore[peer_uuid] = {
                "pubkey": pubkey,
                "key_generation": 1,
                "last_rotated_at": self.clock(),
                "revoked": False,
                "provenance": PROV_ESCROW,
                "expires_at": probe["expires_at"],
                "expiry_disabled": probe["expiry_disabled"],
                "expiry_days": probe["expiry_days"],
            }
            self.escrow[peer_uuid] = privkey
            self._save()
            return privkey, pubkey

    # -- rotation --

    def _stamp_rotation(self, entry):
        """Common bookkeeping after any successful rotation (R2.5):
        a rotated key gets a FRESH lifetime from the device's stored
        policy, and the replaced key's grace window is made explicit.
        Caller must hold self.lock."""
        from shomescale_auth import AUTH_GRACE_SECONDS
        now = self.clock()
        entry["last_rotated_at"] = now
        entry["grace_until"] = now + AUTH_GRACE_SECONDS
        if not entry.get("expiry_disabled"):
            days = entry.get("expiry_days") or lifecycle.KEY_EXPIRY_DEFAULT_DAYS
            entry["expires_at"] = now + days * lifecycle.DAY_SECONDS

    def rotate(self, peer_uuid):
        """Rotate a LEGACY escrowed peer server-side. Returns
        (privkey, pubkey, generation), or (None, None, gen) for a
        client-generated peer, whose rotation MUST be client-driven:
        the entry is flagged needs_rotation and the generation bumped so
        the daemon notices and proves a fresh node key via `rotate`.

        Revoked peers are never rotated.
        """
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, None, 0
            entry = self.keystore[peer_uuid]
            if entry.get("revoked"):
                return None, None, 0
            if entry.get("provenance", PROV_ESCROW) != PROV_ESCROW or \
                    peer_uuid not in self.escrow:
                # Client-owned key: force client-driven rotation instead.
                # NO grace window here: the key itself did not change,
                # only the demanded generation (the old key keeps working
                # until the client proves the new one).
                entry["needs_rotation"] = True
                entry["key_generation"] = entry.get("key_generation", 1) + 1
                self._save()
                return None, None, entry["key_generation"]
            entry["prev_pubkey"] = entry["pubkey"]  # grace-rotation window
            privkey, pubkey = generate_keypair()
            entry["pubkey"] = pubkey
            entry["key_generation"] = entry.get("key_generation", 1) + 1
            self._stamp_rotation(entry)
            self.escrow[peer_uuid] = privkey
            self._save()
            return privkey, pubkey, entry["key_generation"]

    def rotate_all_online(self, peer_uuids):
        """Bulk rotation (admin `rotate_keys`). Returns processed count.

        Legacy escrowed peers get a fresh server-minted keypair (they
        fetch it via get_keys inside the grace window). Client-generated
        peers CANNOT be rotated by the server: their generation is
        bumped and needs_rotation flagged so the daemon proves a fresh
        node key through the `rotate` endpoint. Unknown and revoked
        peers are skipped entirely.
        """
        count = 0
        for uid in list(peer_uuids):
            _priv, _pub, gen = self.rotate(uid)
            if gen > 0:
                count += 1
        return count

    def apply_client_rotation(self, peer_uuid, new_pubkey):
        """Commit a client-driven rotation (v2 `rotate` endpoint).

        Called by the store ONLY after the caller proved possession of
        BOTH the current node key (auth-v1 wg-keyproof) and the device
        key (Ed25519 over the canonical rotate message). Drops any
        escrowed private key for this peer - this is the migration step
        off server-side keys.
        Returns (pubkey, generation, prev_pubkey) or None if unknown or
        revoked.
        """
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            if entry is None or entry.get("revoked"):
                return None
            prev = entry.get("pubkey")
            entry["prev_pubkey"] = prev
            entry["pubkey"] = new_pubkey
            entry["key_generation"] = entry.get("key_generation", 1) + 1
            entry["provenance"] = PROV_CLIENT
            entry.pop("needs_rotation", None)
            # R2.5: a proven client rotation is also the RE-AUTH for an
            # expired key - the fresh key carries a fresh lifetime.
            self._stamp_rotation(entry)
            had_escrow = self.escrow.pop(peer_uuid, None) is not None
            self._save()
            if had_escrow:
                logger.info("Peer %s migrated off server escrow: private "
                            "key deleted", peer_uuid)
            return new_pubkey, entry["key_generation"], prev

    # -- queries --

    def get_keypair(self, peer_uuid):
        """Return (privkey, pubkey, generation) or (None, None, 0).

        privkey is non-None ONLY for legacy escrowed peers; v2 peers
        read (None, pubkey, gen). Auth never needs the privkey.
        """
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, None, 0
            entry = self.keystore[peer_uuid]
            return (self.escrow.get(peer_uuid), entry["pubkey"],
                    entry.get("key_generation", 0))

    def get_pubkey(self, peer_uuid):
        """Return (pubkey, generation) or (None, 0)."""
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, 0
            entry = self.keystore[peer_uuid]
            return entry["pubkey"], entry.get("key_generation", 0)

    def get_prev_pubkey(self, peer_uuid):
        """Return (previous pubkey, rotated_at) for the grace-rotation window.

        After a rotation, a peer's OLD key may still authenticate for the
        narrow purpose of fetching its NEW key (bounded by
        shomescale_auth.AUTH_GRACE_SECONDS). Revoked peers get no grace.
        """
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            if not entry or entry.get("revoked"):
                return None, 0
            return entry.get("prev_pubkey"), entry.get("last_rotated_at", 0)

    def provenance(self, peer_uuid):
        with self.lock:
            entry = self.keystore.get(peer_uuid) or {}
            return entry.get("provenance", PROV_ESCROW)

    # -- key expiry / lifecycle (R2.5) --

    def is_expired(self, peer_uuid) -> bool:
        """Expiry verdict against the INJECTED clock (+skew tolerance).
        Unknown peers and entries predating R2.5 (no expires_at) are
        NOT expired; expiry begins at the next rotation."""
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            return lifecycle.entry_expired(entry, self.clock())

    def expiry_info(self, peer_uuid):
        """(expires_at|None, expiry_disabled, last_rotated_at,
        grace_until) for a peer; all-None tuple when unknown."""
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            if entry is None:
                return None, None, 0, 0
            return (entry.get("expires_at"),
                    bool(entry.get("expiry_disabled")),
                    entry.get("last_rotated_at", 0),
                    entry.get("grace_until", 0))

    def extend(self, peer_uuid, minutes=lifecycle.EXTEND_DEFAULT_MINUTES):
        """Admin rescue: push the expiry out by `minutes` from
        max(now, current expires_at). Works on expired keys (that is the
        point: the stranded device comes back without re-enrollment).
        Returns the new expires_at, or None when unknown or when expiry
        is disabled (nothing to extend)."""
        minutes = lifecycle.is_valid_extend_minutes(minutes)
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            if entry is None or entry.get("expiry_disabled"):
                return None
            base = max(entry.get("expires_at") or self.clock(), self.clock())
            entry["expires_at"] = base + minutes * 60
            self._save()
            return entry["expires_at"]

    def set_expiry(self, peer_uuid, days=None, disable=None):
        """Per-device expiry policy change.

        days=1..180  -> expires_at = now + days, policy stored for
                        future rotations;
        disable=True -> expiry disabled (tagged-infrastructure default);
        disable=False -> re-apply the stored/default policy now.

        Returns (expires_at, expiry_disabled) or None when unknown.
        Raises ValueError for out-of-range days.
        """
        if days is not None:
            days = lifecycle.validate_expiry_days(days)
        with self.lock:
            entry = self.keystore.get(peer_uuid)
            if entry is None:
                return None
            if days is not None:
                entry["expiry_days"] = days
                entry["expiry_disabled"] = False
                entry["expires_at"] = self.clock() + days * lifecycle.DAY_SECONDS
            elif disable is True:
                entry["expiry_disabled"] = True
                entry["expires_at"] = None
            elif disable is False:
                entry["expiry_disabled"] = False
                days = entry.get("expiry_days") or lifecycle.KEY_EXPIRY_DEFAULT_DAYS
                entry["expiry_days"] = days
                entry["expires_at"] = self.clock() + days * lifecycle.DAY_SECONDS
            self._save()
            return entry.get("expires_at"), bool(entry.get("expiry_disabled"))

    # -- revocation --

    def revoke(self, peer_uuid):
        """Mark a peer revoked. Returns True if an entry was marked.

        Revocation ALSO deletes any escrowed private key: a revoked
        node's compromised identity must not remain restorable from the
        server disk.
        """
        with self.lock:
            if peer_uuid not in self.keystore:
                return False
            self.keystore[peer_uuid]["revoked"] = True
            self.escrow.pop(peer_uuid, None)
            self._save()
            return True

    def clear_revocation(self, peer_uuid):
        """Lift a revocation. Returns True if a keystore entry was cleared.

        NOTE: revocation deleted the escrowed private key, so a
        revoked-then-unrevoked legacy peer is never handed its old key
        again; recovery is re-enrollment (see README).
        """
        with self.lock:
            if peer_uuid not in self.keystore:
                return False
            self.keystore[peer_uuid]["revoked"] = False
            self._save()
            return True

    def is_revoked(self, peer_uuid):
        with self.lock:
            if peer_uuid not in self.keystore:
                return True
            return self.keystore[peer_uuid].get("revoked", False)

    def revoked_uuids(self):
        with self.lock:
            return [uid for uid, e in self.keystore.items() if e.get("revoked")]
