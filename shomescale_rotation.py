"""shomescale key rotation engine.

Server-managed WireGuard key generation and rotation.
Keys are stored server-side and distributed to clients over the
coordination channel. This allows automatic revocation via rotation
- compromised peers get excluded from the key update cycle.

Flow:
1. Server generates keypair for each peer during registration
2. Server persists keystore to keystore.json (survives restarts)
3. Rotation bumps key_generation and generates fresh keypairs
4. Clients detect generation change via peer list and fetch new keys
"""

import json
import logging
import os
import subprocess
import threading
import time

import shared

logger = logging.getLogger("shomescale-rotation")

KEYSTORE_FILE = "keystore.json"  # persisted alongside peers.json


def generate_keypair():
    """Generate a WireGuard keypair using the wg CLI."""
    privkey = subprocess.check_output(["wg", "genkey"]).decode().strip()
    pubkey = subprocess.check_output(
        ["wg", "pubkey"], input=privkey.encode()
    ).decode().strip()
    return privkey, pubkey


class KeyEngine:
    """Manages WireGuard keypairs for all peers.

    Server is the authority: generates, stores, and distributes keys.
    Persisted to keystore.json for crash recovery.
    """

    def __init__(self, base_dir="."):
        self.lock = threading.Lock()
        self.keystore = {}
        self.store_file = os.path.join(base_dir, KEYSTORE_FILE)
        # The keystore directory may not exist yet (fresh state dir, or a
        # per-test tmp subdir named before creation): create it eagerly so
        # the first save cannot die on a missing parent (KEY-05 path).
        try:
            if base_dir and not os.path.isdir(base_dir):
                os.makedirs(base_dir, exist_ok=True)
        except OSError as e:
            logger.error("could not create keystore dir %s: %s", base_dir, e)
        self._load()

    def _load(self):
        if os.path.exists(self.store_file):
            try:
                with open(self.store_file) as f:
                    self.keystore = json.load(f)
                logger.info("Loaded keystore: %d entries", len(self.keystore))
            except Exception:
                logger.warning("Failed to load keystore, starting fresh")
                self.keystore = {}

    def _save(self):
        # keystore holds private keys: created owner-only from the first
        # byte via O_EXCL 0600 (never momentarily world-readable - P2-13).
        shared.write_private_json(self.store_file, self.keystore)

    # -- public API --

    def create_keypair(self, peer_uuid):
        """Generate initial keypair for a newly registered peer."""
        with self.lock:
            privkey, pubkey = generate_keypair()
            self.keystore[peer_uuid] = {
                "privkey": privkey,
                "pubkey": pubkey,
                "key_generation": 1,
                "last_rotated_at": time.time(),
                "revoked": False,
            }
            self._save()
            return privkey, pubkey

    def rotate(self, peer_uuid):
        """Rotate keypair for a single peer. Returns (privkey, pubkey, generation).

        Revoked peers are never rotated: rotation must not hand fresh
        credentials to a revoked node, and must not clear its revocation.
        """
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, None, 0
            entry = self.keystore[peer_uuid]
            if entry.get("revoked"):
                return None, None, 0
            entry["prev_pubkey"] = entry["pubkey"]  # grace-rotation window
            privkey, pubkey = generate_keypair()
            entry["privkey"] = privkey
            entry["pubkey"] = pubkey
            entry["key_generation"] = entry.get("key_generation", 1) + 1
            entry["last_rotated_at"] = time.time()
            self._save()
            return privkey, pubkey, entry["key_generation"]

    def rotate_all_online(self, online_uuids):
        """Rotate keys for a set of peers. Revoked peers are skipped.

        Returns rotated count. Revocation is preserved across rotations.
        """
        with self.lock:
            count = 0
            for uid in online_uuids:
                if uid in self.keystore:
                    entry = self.keystore[uid]
                    if entry.get("revoked"):
                        continue
                    entry["prev_pubkey"] = entry["pubkey"]  # grace-rotation window
                    privkey, pubkey = generate_keypair()
                    entry["privkey"] = privkey
                    entry["pubkey"] = pubkey
                    entry["key_generation"] = entry.get("key_generation", 1) + 1
                    entry["last_rotated_at"] = time.time()
                    count += 1
            if count:
                self._save()
            return count

    def get_keypair(self, peer_uuid):
        """Return (privkey, pubkey, generation) or (None, None, 0)."""
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, None, 0
            entry = self.keystore[peer_uuid]
            return entry["privkey"], entry["pubkey"], entry["key_generation"]

    def get_pubkey(self, peer_uuid):
        """Return (pubkey, generation) or (None, 0)."""
        with self.lock:
            if peer_uuid not in self.keystore:
                return None, 0
            entry = self.keystore[peer_uuid]
            return entry["pubkey"], entry["key_generation"]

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

    def revoke(self, peer_uuid):
        """Mark a peer revoked. Returns True if a keystore entry was marked."""
        with self.lock:
            if peer_uuid in self.keystore:
                self.keystore[peer_uuid]["revoked"] = True
                self._save()
                return True
            return False

    def clear_revocation(self, peer_uuid):
        """Lift a revocation. Returns True if a keystore entry was cleared."""
        with self.lock:
            if peer_uuid in self.keystore:
                self.keystore[peer_uuid]["revoked"] = False
                self._save()
                return True
            return False

    def is_revoked(self, peer_uuid):
        with self.lock:
            if peer_uuid not in self.keystore:
                return True
            return self.keystore[peer_uuid].get("revoked", False)

    def revoked_uuids(self):
        with self.lock:
            return [uid for uid, e in self.keystore.items() if e.get("revoked")]
