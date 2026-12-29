"""shomescale identity v2: client-generated two-key hierarchy (R2.2).

Replaces the server-side key escrow (server minted AND stored every
peer's WireGuard private key) with the Tailscale model:

    state/device.key   Ed25519  0600  machine identity; signs enroll/rotate
    state/node.key     X25519   0600  the WireGuard key; NEVER transmitted
    devices.json       server:   0600  signed device records (public only)

The server only ever sees PUBLIC halves. ``device_id`` =
base32(sha256(device_pub)[:16]) is the durable subject: it survives node
key rotations, so IP, name, ACL identity and audit history stay pinned
to the machine across key churn.

Rotation proof (Tailscale S1: "replace old node keys by proving
ownership of both"): the client authenticates with the OLD node key via
auth-v1's wg-keyproof challenge, and additionally delivers an Ed25519
signature over the canonical rotation message from its device key.

Signing format note (drift item D3 / R5): every server signature covers
SCHEMA_TAG + type + canonical JSON with sorted keys. The SSH certificate
path (R5.1) does NOT extend the device record: an ``sshcert`` statement
will be its own signed type hanging off the same ``device_id``, so
adding it later requires no device-record migration.
"""

import base64
import hashlib
import json
import os
import secrets
import threading
import time

from shomescale_auth import AuthError, x25519_pub, _b64d

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SCHEMA_TAG = b"shomescale-keys-v2"

DEVICE_KEY_FILE = "device.key"    # client state dir, Ed25519 seed, 0600
NODE_KEY_FILE = "node.key"        # client state dir, X25519 priv, 0600

DEVICES_FILE = "devices.json"           # server: signed device records
SERVER_IDENTITY_FILE = "server_identity.json"  # server: Ed25519 signing key


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def require_pub_b64(value, what="key"):
    """Validate a WireGuard-style base64 32-byte public key."""
    if not isinstance(value, str):
        raise AuthError("bad_key", f"{what} must be a base64 string")
    raw = _b64d(value)  # raises AuthError('bad_key') on garbage
    if raw == b"\x00" * 32 or raw == b"\xff" * 32:
        raise AuthError("bad_key", f"{what} is not a usable curve point")
    return value


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032). cryptography backend, pure-Python fallback.
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey,
    )

    def _ed_pub_from_seed(seed: bytes) -> bytes:
        return (Ed25519PrivateKey.from_private_bytes(seed)
                .public_key().public_bytes_raw())

    def _ed_sign(seed: bytes, msg: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)

    def _ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except Exception:
            return False

    ED_BACKEND = "cryptography"
except ImportError:  # pragma: no cover - exercised when crypto absent
    ED_BACKEND = "pure-python"

    _ED_P = 2 ** 255 - 19
    _ED_L = 2 ** 252 + 27742317777372353535851937790883648493
    _ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
    _ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)

    # Extended twisted-Edwards coordinates (X:Y:Z:T), x=X/Z, y=Y/Z,
    # T/Z = x*y. Addition law (Hisil-Wong-Costa-Dunkelman, a=-1) uses
    # ONLY multiplications: no modular inversions inside double-and-add.
    def _ed_point_add(P, Q):
        x1, y1, z1, t1 = P
        x2, y2, z2, t2 = Q
        a = (y1 - x1) * (y2 - x2) % _ED_P
        b = (y1 + x1) * (y2 + x2) % _ED_P
        c = t1 * 2 * _ED_D * t2 % _ED_P
        dd = z1 * 2 * z2 % _ED_P
        e = b - a
        f = dd - c
        g = dd + c
        h = b + a
        return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)

    def _ed_point_mul(s, P):
        # iterative double-and-add (MSB first)
        R = (0, 1, 1, 0)
        for bit in bin(s)[2:]:
            R = _ed_point_add(R, R)
            if bit == "1":
                R = _ed_point_add(R, P)
        return R

    def _ed_point_equal(P, Q):
        x1, y1, z1, _t = P
        x2, y2, z2, _t = Q
        if x1 * z2 % _ED_P != x2 * z1 % _ED_P:
            return False
        return y1 * z2 % _ED_P == y2 * z1 % _ED_P

    def _ed_recover_x(y, sign):
        if y >= _ED_P:
            return None
        xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
        if xx == 0:
            return None if sign else 0
        x = pow(xx, (_ED_P + 3) // 8, _ED_P)
        if (x * x - xx) % _ED_P != 0:
            x = x * _ED_I % _ED_P
        if (x * x - xx) % _ED_P != 0:
            return None
        if x % 2 != sign:
            x = _ED_P - x
        return x

    def _ed_decodepoint(b):
        if len(b) != 32:
            return None
        y = int.from_bytes(b, "little") & ((1 << 255) - 1)
        sign = (b[31] >> 7) & 1
        x = _ed_recover_x(y, sign)
        if x is None:
            return None
        return (x, y, 1, x * y % _ED_P)

    _ED_GY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
    _ED_GX = _ed_recover_x(_ED_GY, 0)
    _ED_G = (_ED_GX, _ED_GY, 1, _ED_GX * _ED_GY % _ED_P)

    def _ed_encodepoint(P) -> bytes:
        # projective tuple is (X, Y, Z, T) with x=X/Z, y=Y/Z, T=x*y*Z
        x, y, z, _t = P
        zi = pow(z, _ED_P - 2, _ED_P)
        x = x * zi % _ED_P
        y = y * zi % _ED_P
        b = bytearray((y & ((1 << 255) - 1)).to_bytes(32, "little"))
        b[31] |= (x & 1) << 7
        return bytes(b)

    def _ed_sha(b: bytes) -> bytes:
        return hashlib.sha512(b).digest()

    def _ed_scalar_from_hash(h: bytes) -> int:
        # Full 512-bit little-endian value reduced mod L (matches OpenSSL
        # and RFC 8032: NONCE and CHALLENGE scalars both reduce the whole
        # SHA-512 output, not just its low 32 bytes).
        return int.from_bytes(h, "little") % _ED_L

    def _ed_secret_expand(seed: bytes):
        h = _ed_sha(seed)
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        return a, h[32:]

    def _ed_pub_from_seed(seed: bytes) -> bytes:
        a, _prefix = _ed_secret_expand(seed)
        return _ed_encodepoint(_ed_point_mul(a, _ED_G))

    def _ed_sign(seed: bytes, msg: bytes) -> bytes:
        a, prefix = _ed_secret_expand(seed)
        pub = _ed_encodepoint(_ed_point_mul(a, _ED_G))
        r = _ed_scalar_from_hash(_ed_sha(prefix + msg))
        R = _ed_point_mul(r, _ED_G)
        Rb = _ed_encodepoint(R)
        h = _ed_scalar_from_hash(_ed_sha(Rb + pub + msg))
        s = (r + h * a) % _ED_L
        return Rb + s.to_bytes(32, "little")

    def _ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pub) != 32 or len(sig) != 64:
            return False
        A = _ed_decodepoint(pub)
        R = _ed_decodepoint(sig[:32])
        if A is None or R is None:
            return False
        s = int.from_bytes(sig[32:], "little")
        if s >= _ED_L:  # canonical-S check (rejects malleable signatures)
            return False
        h = _ed_scalar_from_hash(_ed_sha(sig[:32] + pub + msg))
        # check [8][s]B == [8](R + [h]A) (cofactorless is fine on this
        # prime-order subgroup for our purposes; 8* keeps it faithful)
        lhs = _ed_point_mul(8 * s, _ED_G)
        rhs = _ed_point_mul(8, _ed_point_add(R, _ed_point_mul(h, A)))
        return _ed_point_equal(lhs, rhs)


def ed25519_pub_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise AuthError("bad_key", "Ed25519 seed must be 32 bytes")
    return _ed_pub_from_seed(seed)


def ed25519_sign(seed_b64: str, msg: bytes) -> str:
    """Signature over raw bytes; returns base64."""
    seed = _b64d(seed_b64)
    return _b64e(_ed_sign(seed, msg))


def ed25519_verify(pub_b64: str, msg: bytes, sig_b64: str) -> bool:
    """Constant-enough boolean verify; never raises on garbage input."""
    try:
        pub = _b64d(pub_b64)
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    if len(sig) == 0:
        return False
    try:
        return _ed_verify(pub, msg, sig)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Canonical signing format ("CBOR-ish": deterministic, sorted, no spaces)
# ---------------------------------------------------------------------------

def canonical_bytes(stype: str, payload: dict) -> bytes:
    """Deterministic bytes for signing: TAG|type|compact-sorted-JSON.

    R5 note: ``stype`` is a closed namespace ("enroll", "rotate",
    "device-record", ...). The future "sshcert" statement reuses this
    function with a new type tag and its own payload — the device record
    itself never needs to change.
    """
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)
    return SCHEMA_TAG + b"|" + stype.encode("ascii") + b"|" + body.encode()


# ---------------------------------------------------------------------------
# device_id derivation
# ---------------------------------------------------------------------------

def device_id_for_pub(device_pub_b64: str) -> str:
    """device_id = base32(sha256(device_pub)[:16]) (no padding)."""
    raw = _b64d(device_pub_b64)
    digest = hashlib.sha256(raw).digest()[:16]
    return base64.b32encode(digest).decode().rstrip("=")


# ---------------------------------------------------------------------------
# Client key material: device.key (Ed25519 seed) + node.key (X25519 priv)
# ---------------------------------------------------------------------------

def _write_key_file(path: str, text: str) -> None:
    tmp = path + ".tmp"
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _read_key_file(path: str):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        value = f.read().strip()
    return value or None


def new_node_key() -> str:
    """Fresh WireGuard-compatible X25519 private key (base64, wg format)."""
    while True:
        priv = bytearray(os.urandom(32))
        priv[0] &= 248
        priv[31] &= 127
        priv[31] |= 64
        pub = x25519_pub(bytes(priv))
        if pub != b"\x00" * 32:
            return _b64e(bytes(priv))


def load_or_create_device_key(state_dir: str):
    """(device_pub_b64, device_seed_b64); created 0600 on first run."""
    path = os.path.join(state_dir, DEVICE_KEY_FILE)
    seed = _read_key_file(path)
    if seed is None:
        seed = _b64e(secrets.token_bytes(32))
        _write_key_file(path, seed + "\n")
    pub = _b64e(ed25519_pub_from_seed(_b64d(seed)))
    return pub, seed


def load_or_create_node_key(state_dir: str):
    """(node_priv_b64, node_pub_b64); created 0600 on first run."""
    path = os.path.join(state_dir, NODE_KEY_FILE)
    priv = _read_key_file(path)
    if priv is None:
        priv = new_node_key()
        _write_key_file(path, priv + "\n")
    return priv, _b64e(x25519_pub(_b64d(priv)))


def save_node_key(state_dir: str, priv_b64: str) -> None:
    """Persist a freshly rotated node key (0600, atomic)."""
    _write_key_file(os.path.join(state_dir, NODE_KEY_FILE), priv_b64 + "\n")


def node_pub_for(priv_b64: str) -> str:
    return _b64e(x25519_pub(_b64d(priv_b64)))


# ---------------------------------------------------------------------------
# Protocol signatures (client side helpers; server verifies the same bytes)
# ---------------------------------------------------------------------------

def enroll_message(device_pub: str, node_pub: str, name: str) -> dict:
    return {"device_pub": device_pub, "node_pub": node_pub, "name": name,
            "ts": int(time.time())}


def sign_enroll(device_seed_b64: str, device_pub: str, node_pub: str,
                name: str):
    msg = enroll_message(device_pub, node_pub, name)
    sig = ed25519_sign(device_seed_b64, canonical_bytes("enroll", msg))
    return msg, sig


def verify_enroll(device_pub: str, msg: dict, sig_b64: str) -> bool:
    if (msg.get("device_pub") != device_pub):
        return False
    return ed25519_verify(device_pub, canonical_bytes("enroll", msg), sig_b64)


def rotate_message(device_id: str, old_node_pub: str, new_node_pub: str,
                   server_nonce: str) -> dict:
    return {"device_id": device_id, "old_node_pub": old_node_pub,
            "new_node_pub": new_node_pub, "server_nonce": server_nonce}


def sign_rotate(device_seed_b64: str, device_id: str, old_node_pub: str,
                new_node_pub: str, server_nonce: str):
    msg = rotate_message(device_id, old_node_pub, new_node_pub, server_nonce)
    sig = ed25519_sign(device_seed_b64, canonical_bytes("rotate", msg))
    return msg, sig


def verify_rotate(device_pub: str, msg: dict, sig_b64: str) -> bool:
    return ed25519_verify(device_pub, canonical_bytes("rotate", msg), sig_b64)


# ---------------------------------------------------------------------------
# Server side: signing identity + device records (public material only)
# ---------------------------------------------------------------------------

class ServerSigningKey:
    """The coordinator's Ed25519 attestation key.

    Its signature over a device record is explicitly 'a statement by the
    coordinator, not a trust root' (design §7.2): it can be revoked, it
    does not authorise data-plane traffic, and the coordinator can never
    use it to forge a client's device signature (different keypair).
    """

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.seed: str = ""
        self.public: str = ""
        self._load_or_create()

    def _load_or_create(self):
        seed = _read_key_file(self.path)
        if seed is None:
            seed = _b64e(secrets.token_bytes(32))
            _write_key_file(self.path, seed + "\n")
        self.seed = seed
        self.public = _b64e(ed25519_pub_from_seed(_b64d(seed)))

    def sign(self, stype: str, payload: dict) -> str:
        with self.lock:
            return ed25519_sign(self.seed, canonical_bytes(stype, payload))

    def verify(self, stype: str, payload: dict, sig_b64: str) -> bool:
        return ed25519_verify(self.public, canonical_bytes(stype, payload),
                              sig_b64)


class DeviceEngine:
    """Signed device records: the durable subject of the netmap.

    Record schema (public material ONLY — enforced by test_identity_v2):
        {device_id, uid, node_pub, device_pub, name, tags, owner,
         not_before, not_after, created_at, updated_at, sig}
    """

    def __init__(self, path: str, signer: ServerSigningKey):
        self.path = path
        self.signer = signer
        self.lock = threading.Lock()
        self.records: "dict[str, dict]" = {}
        self._by_uid: "dict[str, str]" = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    self.records = json.load(f)
            except Exception:
                self.records = {}
        for did, rec in self.records.items():
            uid = rec.get("uid")
            if uid:
                self._by_uid[uid] = did

    def _save(self):
        import shared
        shared.write_private_json(self.path, self.records)

    def _sign(self, record: dict):
        # sig covers the binding fields only (NOT uid/created_at churn)
        record["sig"] = self.signer.sign("device-record", {
            "device_id": record["device_id"],
            "node_pub": record["node_pub"],
            "device_pub": record["device_pub"],
            "name": record["name"],
            "tags": record.get("tags", []),
            "owner": record.get("owner", ""),
            "not_before": record.get("not_before", 0),
            "not_after": record.get("not_after", 0),
        })

    def bind(self, device_id, uid, device_pub, node_pub, name,
             tags=None, owner="", not_before=0, not_after=0):
        """Create or refresh the device record for (device_id)."""
        with self.lock:
            rec = self.records.get(device_id) or {}
            now = time.time()
            rec.update({
                "device_id": device_id,
                "uid": uid,
                "device_pub": device_pub,
                "node_pub": node_pub,
                "name": name,
                "tags": list(tags or []),
                "owner": owner,
                "not_before": not_before,
                "not_after": not_after,
                "created_at": rec.get("created_at", now),
                "updated_at": now,
            })
            self._sign(rec)
            self.records[device_id] = rec
            self._by_uid[uid] = device_id
            self._save()
            return dict(rec)

    def update_node_pub(self, device_id, node_pub):
        with self.lock:
            rec = self.records.get(device_id)
            if rec is None:
                return None
            rec["node_pub"] = node_pub
            rec["updated_at"] = time.time()
            self._sign(rec)
            self._save()
            return dict(rec)

    def set_lifecycle(self, device_id, key_expires_at=None,
                      expiry_disabled=False, last_rotation=0, grace_until=0):
        """Mirror the R2.5 key-lifecycle fields onto the device record.

        These are NON-BINDING metadata: the record signature covers the
        binding subset only (device_id/node_pub/device_pub/name/tags/
        owner/not_before/not_after), so lifecycle churn never invalidates
        the coordinator statement and never needs a re-bind.
        """
        with self.lock:
            rec = self.records.get(device_id)
            if rec is None:
                return None
            rec["key_expires_at"] = key_expires_at
            rec["expiry_disabled"] = bool(expiry_disabled)
            rec["last_rotation"] = last_rotation
            rec["grace_until"] = grace_until
            self._save()
            return dict(rec)

    def retire(self, device_id, old_node_pub):
        """Record a REPLACED public node key as stale (bounded history).

        Without this, an attacker who captured an old enroll message could
        replay it through the same-device recovery path and roll a peer
        back to a dead key. Public material only, so the record signature
        (binding fields) is unaffected.
        """
        with self.lock:
            rec = self.records.get(device_id)
            if rec is None or not old_node_pub:
                return None
            lst = rec.setdefault("retired_node_pubs", [])
            if old_node_pub not in lst:
                lst.append(old_node_pub)
                del lst[:-32]
                self._save()
            return dict(rec)

    def is_stale_pub(self, device_id, node_pub) -> bool:
        with self.lock:
            rec = self.records.get(device_id)
            if rec is None:
                return False
            if rec.get("node_pub") == node_pub:
                return True
            return node_pub in rec.get("retired_node_pubs", [])

    def get(self, device_id):
        with self.lock:
            rec = self.records.get(device_id)
            return dict(rec) if rec else None

    def all_records(self):
        """All signed device records (public material only).

        R2.8 Serve: the coordinator serves these to edge proxies via
        get_policy so the policy compiler can resolve tag/device subjects.
        """
        with self.lock:
            return [dict(rec) for rec in self.records.values()]

    def get_by_uid(self, uid):
        with self.lock:
            did = self._by_uid.get(uid)
            rec = self.records.get(did) if did else None
            return dict(rec) if rec else None

    def remove(self, device_id):
        with self.lock:
            rec = self.records.pop(device_id, None)
            if rec:
                self._by_uid.pop(rec.get("uid"), None)
                self._save()
            return rec is not None

    def verify_record(self, rec: dict) -> bool:
        """Server-self-check: the sig is over the binding fields."""
        return self.signer.verify("device-record", {
            "device_id": rec.get("device_id", ""),
            "node_pub": rec.get("node_pub", ""),
            "device_pub": rec.get("device_pub", ""),
            "name": rec.get("name", ""),
            "tags": rec.get("tags", []),
            "owner": rec.get("owner", ""),
            "not_before": rec.get("not_before", 0),
            "not_after": rec.get("not_after", 0),
        }, rec.get("sig", ""))
