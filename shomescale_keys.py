"""Auth-key enrollment credentials (R2.4, design §3.3/§7.4, Tailscale S5).

An auth key is a per-purpose enrollment secret an admin mints and hands to
exactly the workload that needs it (CI job, container fleet, one laptop).
It is the ONLY credential that carries enrollment intent: tags, ephemeral
lifetime and pre-approval ride on the key, never on the client request.

Secret format:  ``skey-<id8>-<base32(32 random bytes)>``

The server stores ONLY ``sha256(secret)`` plus the capability record — the
secret is shown once at creation and is unrecoverable (mirrors admin
credentials and Tailscale's ``tskey-`` model). The state directory must
therefore never contain the literal ``skey-`` string: verify with
``grep -rn "skey-" <state dir>`` (hashes only).

Capability model (S5/S6):
  style        "one_off" (single use, max_uses forced 1) | "reusable"
  max_uses     usage cap; 0 = unlimited (reusable only)
  used         redemptions so far (one-off: 1 after first use, forever)
  expires_at   epoch seconds; TTL 1..90 days, default 90
  ephemeral    enrolled node is memory-only and expires after last hello
  preapproved  device skips the approval gate (when one is enabled)
  tags         tag identity the device ASSUMES at enrollment (S16);
               key creation enforces tagOwners — fail-closed
  created_by   principal asserted at mint time (audited; tagOwners-checked)
  revoked      kills FUTURE enrollment only — already-enrolled nodes stay
               enrolled (S5: "Revoking a key does not deauthorize nodes
               using the key"). Node removal is `revoke` on the device.

Concurrency: redeem() is the single hot path. The check (valid? budget?)
and the consume (used += 1 + persist) happen under one lock, so a one-off
key presented by N concurrent enrollments exactly ONE wins.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
import time

import shared

logger = logging.getLogger("shomescale-keys")

SECRET_PREFIX = "skey"  # noqa: S105 reason="public secret-format prefix, not a secret value"
# Server-state file names (live next to peers.json).
KEYS_FILE = "keys.json"
SETTINGS_FILE = "settings.json"
# Env seed for the approval gate (read once when settings.json is absent).
APPROVAL_ENV = "SHOMESCALE_REQUIRE_DEVICE_APPROVAL"
MIN_EXPIRY_DAYS = 1
MAX_EXPIRY_DAYS = 90
DEFAULT_EXPIRY_DAYS = 90

_KEY_LEN = 32          # random secret bytes
_ID_LEN = 8            # id characters in the secret


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=").lower()


def _secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def parse_secret(secret):
    """Return (id8, secret) or None for anything not shaped like a key.

    Never raises: an attacker controls this field on every register.
    """
    if not isinstance(secret, str) or not secret.startswith(SECRET_PREFIX + "-"):
        return None
    parts = secret.split("-", 2)
    if len(parts) != 3 or len(parts[1]) != _ID_LEN or len(parts[2]) < 16:
        return None
    return parts[1], secret


class AuthKeyEngine:
    """File-backed auth-key store. Thread-safe, atomically persisted.

    keys.json layout: {"keys": {id: {hash, name, style, max_uses, used,
    expires_at, ephemeral, preapproved, tags, created_by, revoked,
    created_at}}}. 0600 from the first byte (shared.write_private_json:
    tmp + fsync + replace via O_EXCL), same discipline as keystore.json.
    """

    def __init__(self, keys_file):
        self.keys_file = keys_file
        self._lock = threading.Lock()
        self._keys = {}
        self._load()

    # -- persistence --------------------------------------------------------

    def _load(self):
        if not os.path.exists(self.keys_file):
            return
        try:
            with open(self.keys_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            logger.exception("auth keys unreadable at %s; starting empty "
                             "(fail closed: no redeemable keys)",
                             self.keys_file)
            return
        keys = data.get("keys") if isinstance(data, dict) else None
        if isinstance(keys, dict):
            self._keys = {str(k): v for k, v in keys.items()
                          if isinstance(v, dict) and v.get("hash")}

    def _persist_unlocked(self):
        shared.write_private_json(self.keys_file, {"keys": self._keys})

    # -- minting ------------------------------------------------------------

    def create(self, name="", reusable=False, max_uses=1,
               expiry_days=DEFAULT_EXPIRY_DAYS, ephemeral=False,
               preapproved=False, tags=None, created_by="", now=None):
        """Mint a key. Returns (id8, secret) — the secret exists ONLY here.

        Raises ValueError on invalid capabilities (callers map this to a
        protocol error; never silently clamp).
        """
        if expiry_days is None:
            expiry_days = DEFAULT_EXPIRY_DAYS
        try:
            expiry_days = int(expiry_days)
        except (TypeError, ValueError):
            raise ValueError("expiry_days must be an integer") from None
        if not MIN_EXPIRY_DAYS <= expiry_days <= MAX_EXPIRY_DAYS:
            raise ValueError("expiry_days must be between %d and %d"
                             % (MIN_EXPIRY_DAYS, MAX_EXPIRY_DAYS))
        tags = [str(t).lower().removeprefix("tag:") for t in (tags or [])]
        for t in tags:
            if not t or any(c.isspace() for c in t):
                raise ValueError("invalid tag %r" % t)
        now = time.time() if now is None else float(now)
        if reusable:
            try:
                max_uses = int(max_uses)
            except (TypeError, ValueError):
                raise ValueError("max_uses must be an integer") from None
            if max_uses < 0:
                raise ValueError("max_uses must be >= 0 (0 = unlimited)")
        else:
            # ONE-OFF: single redemption, full stop. Not a default to
            # negotiate with — Tailscale's ephemeral one-off semantics.
            max_uses = 1
        key_id = _b32(os.urandom(5))[:_ID_LEN]
        secret = "%s-%s-%s" % (SECRET_PREFIX, key_id, _b32(os.urandom(_KEY_LEN)))
        record = {
            "hash": _secret_hash(secret),
            "name": str(name or ""),
            "style": "reusable" if reusable else "one_off",
            "max_uses": max_uses,
            "used": 0,
            "expires_at": now + expiry_days * 86400.0,
            "expiry_days": expiry_days,
            "ephemeral": bool(ephemeral),
            "preapproved": bool(preapproved),
            "tags": tags,
            "created_by": str(created_by or ""),
            "revoked": False,
            "created_at": now,
        }
        with self._lock:
            self._keys[key_id] = record
            self._persist_unlocked()
        return key_id, secret

    # -- redemption (enrollment hot path) ------------------------------------

    def redeem(self, secret, now=None):
        """Validate one presentation and CONSUME it. (ok, result).

        ok=True -> result is the capability dict (copy) to apply to the
        enrollment. ok=False -> result is {"code": ..., "msg": ...}; codes:
        bad_format | unknown_key | revoked | expired | used_up.

        The compare is constant-time over the stored hash. The consume
        happens in the same critical section as the validity checks, so a
        one-off key cannot be redeemed twice by racing requests.
        """
        parsed = parse_secret(secret)
        if parsed is None:
            return False, {"code": "bad_format",
                           "msg": "not a valid auth key"}
        key_id, presented = parsed
        presented_hash = _secret_hash(presented)
        now = time.time() if now is None else float(now)
        with self._lock:
            rec = self._keys.get(key_id)
            if rec is None or not hmac.compare_digest(rec["hash"],
                                                      presented_hash):
                return False, {"code": "unknown_key",
                               "msg": "unknown auth key"}
            if rec.get("revoked"):
                return False, {"code": "revoked",
                               "msg": "auth key revoked"}
            if now >= float(rec.get("expires_at", 0)):
                return False, {"code": "expired",
                               "msg": "auth key expired"}
            max_uses = int(rec.get("max_uses", 1))
            used = int(rec.get("used", 0))
            if max_uses and used >= max_uses:
                return False, {"code": "used_up",
                               "msg": "auth key usage cap reached"}
            rec["used"] = used + 1
            rec["last_used"] = now
            self._persist_unlocked()
            out = dict(rec)
        out.pop("hash", None)
        out["id"] = key_id
        return True, out

    # -- administration -------------------------------------------------------

    def list(self):
        """Capability records WITHOUT hashes or secrets (newest first)."""
        with self._lock:
            out = []
            for key_id, rec in self._keys.items():
                row = {k: v for k, v in rec.items() if k != "hash"}
                row["id"] = key_id
                out.append(row)
        out.sort(key=lambda r: r.get("created_at", 0), reverse=True)
        return out

    def get(self, key_id):
        with self._lock:
            rec = self._keys.get(key_id)
            if rec is None:
                return None
            row = {k: v for k, v in rec.items() if k != "hash"}
            row["id"] = key_id
            return row

    def revoke(self, key_id):
        """Kill FUTURE enrollment with this key (S5). Already-enrolled
        devices are untouched — that is device revocation (`revoke`),
        a different operation by design."""
        with self._lock:
            rec = self._keys.get(key_id)
            if rec is None:
                return False
            rec["revoked"] = True
            self._persist_unlocked()
        return True
