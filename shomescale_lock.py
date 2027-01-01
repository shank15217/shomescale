"""shomescale lock — Tailnet-Lock analogue (R2.6): TLK / TKA / AUM.

GOAL (design §9): remove the coordination server from the trust path for
node-key distribution. A compromised coordinator can relay, withhold
(DoS — accepted, per the white paper's explicit limitation) but can never
INSERT a node: peers only accept a node key signed by a trusted Tailnet
Lock Key (TLK) at the current TKA head, and only TLK private keys — which
live on nodes, never on the server — can produce such signatures.

Objects (design §9.1, following the Tailscale white paper structurally):

    TLK    Ed25519 keypair per node, id ``tlpub:<base32>``; generated on
           first run EVEN WHEN THE LOCK IS DISABLED (state/tlk.key, 0600).
    AUM    Tailnet Key Authority Update: a canonical CBOR (CTAP2 profile)
           payload {v, kind, ts, nonce, prev?, add|remove|digest|secret|at},
           hashed with BLAKE2b-256 over the exact CBOR bytes, carried with
           an out-of-band ``sigs`` list [{tlpub, weight, sig}] (the white
           paper hashes the payload, not the signatures).
    TKA    the per-node key authority: {head, keys, digests, changelog}
           persisted at state/tka.json (0600); survives restart. Without
           local state (--no-state, like the white paper's memory-only
           caveat) every check re-fetches from the server — weaker.

Validation order is copied EXACTLY from the white paper (design §9.2):
signature check FIRST ("to preclude any security-relevant bugs in later
validation logic"), then parent-hash-known, remove-must-not-empty,
add-fully-specified-no-duplicate, genesis-≥1-key-≥1-digest.

Fork resolution (white paper, per-AUM greedy): 1. greatest sum of weights
of the keys that validly signed the AUM; 2. prefer AUMs describing the
REMOVAL of keys; 3. lower hash as an integer. Every resolved fork prints
a loud local warning (design §9.3: at home a fork means operator error).

Disablement: ``lock init`` generates 10 x 32-byte secrets, prints them
ONCE, stores only Argon2id digests in the TKA. ``lock disable --secret``
publishes the secret; every node re-derives and compares. Loss of all
secrets + loss of all signing nodes = unrecoverable tailnet (documented
in README/THREAT_MODEL, not a footnote).

Divergences from Tailscale (design §9.6), stated as choices:
  * CLI-only signing (no GUI signing links/QR);
  * node-key signatures cover {v, node_pub} in the repo's canonical-JSON
    signing format and are NOT bound to the lock head: signatures survive
    unrelated key-set changes; node-key ROTATION changes node_pub and so
    forces a fresh signature. (White paper is silent on the exact node-key
    signature coverage [unverified]; we do not claim parity.)
  * genesis AUM must additionally be signed by ≥1 of the keys it adds
    (possession proof; white paper silent);
  * weights default 1, operator-settable on add; >10 signing keys warns,
    >20 refuses to add (white paper caps signing nodes at 20);
  * hard caps: 1 MiB/AUM, 10k retained changelog entries.
  * disablement digests bind their Argon2id parameters (salt/t/m/p) so a
    node on any backend can re-verify; the pure-Python fallback uses
    reduced parameters (documented weakness when no native backend).

Argon2id is implemented in pure Python from RFC 9106 (H', G, P, indexing
also checked against the reference implementation's index_alpha,
phc-winner-argon2 core.c, CC0/Apache-2.0). The RFC 9106 §5.3 Argon2id
test vector is exercised in tests/test_lock.py. If a native backend is
importable (cryptography>=44 kdf.argon2 or argon2-cffi) it is used for
speed; the chosen parameters are recorded per digest either way.
"""

import base64
import hashlib
import json
import os
import secrets
import struct
import threading
import time

from shomescale_identity import (canonical_bytes, ed25519_pub_from_seed,
                                 ed25519_sign, ed25519_verify)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TLK_FILE = "tlk.key"            # client state dir: Ed25519 seed, 0600
TKA_FILE = "tka.json"           # client state dir: local TKA, 0600
LOCKED_OUT_FILE = "locked_out.json"   # daemon-written: peers we dropped
LOCK_RELAY_FILE = "lock.json"   # SERVER state: opaque AUM/sig relay, 0600

AUM_VERSION = 1
KINDS = ("genesis", "add_key", "remove_key", "disable", "fork")
MAX_AUM_BYTES = 1 << 20         # 1 MiB per AUM (design §9.6)
MAX_CHANGELOG = 10000           # retained AUM records per node
WARN_SIGNING_KEYS = 10
MAX_SIGNING_KEYS = 20
SECRETS_AT_INIT = 10
SECRET_BYTES = 32
NODEKEY_SIG_TYPE = "nodekey-sig-v1"   # repo canonical-JSON signing format

# Argon2id parameter sets, per backend (design §9.4; RFC 9106 §4 guidance
# is 64 MiB+ — unreachable in pure Python, so the fallback trades memory
# for honesty and SAYS SO at init time).
PARAMS_NATIVE = {"t": 3, "m": 65536, "p": 4}      # m in KiB (64 MiB)
PARAMS_PURE = {"t": 2, "m": 256, "p": 1}          # 256 KiB — reduced!

_B32_ALPHABET_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


class LockError(Exception):
    """Structured lock failure (mirrors shomescale_auth.AuthError)."""

    def __init__(self, code, msg):
        super().__init__(f"{code}: {msg}")
        self.code = code
        self.msg = msg


def _b64d(s):
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise LockError("bad_encoding", "not valid base64") from None


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode().rstrip("=")


def _b32d(text: str) -> bytes:
    body = text.upper().rstrip("=")
    if any(c not in _B32_ALPHABET_OK for c in body):
        raise LockError("bad_encoding", "not valid base32")
    return base64.b32decode(body + "=" * ((8 - len(body) % 8) % 8))


# ---------------------------------------------------------------------------
# Canonical CBOR, CTAP2 profile (deterministic encoding + STRICT decode)
# ---------------------------------------------------------------------------
#
# Profile: unsigned/negative ints (shortest form only), byte strings, text
# strings, definite arrays, definite maps with keys sorted by encoded bytes
# (strictly increasing => no duplicates), true/false/null. Indefinite
# lengths, tags, floats and "undefined" are rejected on decode: the AUM
# hash MUST have exactly one byte representation.

def cbor_encode(obj) -> bytes:
    out = bytearray()
    _cbor_enc(obj, out)
    return bytes(out)


def _cbor_head(out, major, n):
    if n < 24:
        out.append(major | n)
    elif n < 0x100:
        out += bytes((major | 24, n))
    elif n < 0x10000:
        out += bytes([major | 25]) + n.to_bytes(2, "big")
    elif n < 0x100000000:
        out += bytes([major | 26]) + n.to_bytes(4, "big")
    elif n < 0x10000000000000000:
        out += bytes([major | 27]) + n.to_bytes(8, "big")
    else:
        raise LockError("bad_cbor", "integer too large for CBOR")


def _cbor_enc(obj, out):
    if obj is None:
        out.append(0xF6)
        return
    if obj is True:
        out.append(0xF5)
        return
    if obj is False:
        out.append(0xF4)
        return
    if isinstance(obj, int) and not isinstance(obj, bool):
        if obj >= 0:
            _cbor_head(out, 0x00, obj)
        else:
            _cbor_head(out, 0x20, -1 - obj)
        return
    if isinstance(obj, (bytes, bytearray)):
        _cbor_head(out, 0x40, len(obj))
        out += bytes(obj)
        return
    if isinstance(obj, str):
        data = obj.encode("utf-8")
        _cbor_head(out, 0x60, len(data))
        out += data
        return
    if isinstance(obj, (list, tuple)):
        _cbor_head(out, 0x80, len(obj))
        for item in obj:
            _cbor_enc(item, out)
        return
    if isinstance(obj, dict):
        encoded = []
        for key, val in obj.items():
            buf = bytearray()
            _cbor_enc(key, buf)
            encoded.append((bytes(buf), key, val))
        encoded.sort(key=lambda kv: kv[0])   # CTAP2: by encoded key bytes
        _cbor_head(out, 0xA0, len(encoded))
        for kbytes, _k, val in encoded:
            out += kbytes
            _cbor_enc(val, out)
        return
    raise LockError("bad_cbor", f"unsupported type {type(obj).__name__}")


def cbor_decode(data: bytes):
    value, pos = _cbor_dec(data, 0, depth=0)
    if pos != len(data):
        raise LockError("bad_cbor", "trailing bytes after CBOR item")
    return value


def _cbor_head_dec(data, pos):
    if pos >= len(data):
        raise LockError("bad_cbor", "truncated CBOR head")
    ib = data[pos]
    major, ai = ib >> 5, ib & 0x1F
    pos += 1
    if ai < 24:
        return major, ai, pos
    if ai > 27:
        raise LockError("bad_cbor", "bad CBOR additional info")
    nbytes = 1 << (ai - 24)
    if pos + nbytes > len(data):
        raise LockError("bad_cbor", "truncated CBOR length")
    n = int.from_bytes(data[pos:pos + nbytes], "big")
    pos += nbytes
    # STRICT shortest-form (CTAP2 canonical): a shorter encoding must
    # have been used.
    if n < 24 or (ai == 24 and n < 24) or (ai == 25 and n < 0x100) \
            or (ai == 26 and n < 0x10000) \
            or (ai == 27 and n < 0x100000000):
        raise LockError("bad_cbor", "non-canonical CBOR length/int")
    return major, n, pos


def _cbor_dec(data, pos, depth):
    if depth > 16:
        raise LockError("bad_cbor", "CBOR nesting too deep")
    major, n, pos = _cbor_head_dec(data, pos)
    if major == 0x00:
        return n, pos
    if major == 0x01:
        return -1 - n, pos
    if major == 0x02:
        if pos + n > len(data):
            raise LockError("bad_cbor", "truncated byte string")
        return bytes(data[pos:pos + n]), pos + n
    if major == 0x03:
        if pos + n > len(data):
            raise LockError("bad_cbor", "truncated text string")
        try:
            return data[pos:pos + n].decode("utf-8"), pos + n
        except UnicodeDecodeError:
            raise LockError("bad_cbor", "invalid UTF-8 in text string") \
                from None
    if major == 0x04:
        items = []
        for _ in range(n):
            item, pos = _cbor_dec(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 0x05:
        result = {}
        prev_key = None
        for _ in range(n):
            key, pos = _cbor_dec(data, pos, depth + 1)
            if not isinstance(key, (bytes, str, int)) or isinstance(key, bool):
                raise LockError("bad_cbor", "unsupported map key type")
            kbuf = bytearray()
            _cbor_enc(key, kbuf)          # re-encode: canonical => stable
            kbytes = bytes(kbuf)
            if prev_key is not None and kbytes <= prev_key:
                raise LockError("bad_cbor", "map keys not strictly sorted")
            prev_key = kbytes
            result[key], pos = _cbor_dec(data, pos, depth + 1)
        return result, pos
    if major == 0x07:
        if n == 20:
            return False, pos
        if n == 21:
            return True, pos
        if n == 22:
            return None, pos
        raise LockError("bad_cbor", "unsupported simple/float value")
    raise LockError("bad_cbor", f"unsupported CBOR major type {major}")


# ---------------------------------------------------------------------------
# Argon2id (RFC 9106), pure Python; native backend used when importable
# ---------------------------------------------------------------------------

_M64 = 0xFFFFFFFFFFFFFFFF
_ARGON2_ZERO_BLOCK = [0] * 128


def _rotr64(x, n):
    return ((x >> n) | (x << (64 - n))) & _M64 if n else x


def _gb(v, a, b, c, d):
    def _mix(x, y):
        return (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & _M64

    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = _mix(va, vb)
    vd = _rotr64(vd ^ va, 32)
    vc = _mix(vc, vd)
    vb = _rotr64(vb ^ vc, 24)
    va = _mix(va, vb)
    vd = _rotr64(vd ^ va, 16)
    vc = _mix(vc, vd)
    vb = _rotr64(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _p16(v):
    """Argon2 permutation P over 16 words: ONE BLAKE2_ROUND_NOMSG
    (blamka-round-ref.h). NOT the blake2 compression function: no 12
    rounds, no sigma/message schedule — the 8 G() calls run exactly once."""
    _gb(v, 0, 4, 8, 12)
    _gb(v, 1, 5, 9, 13)
    _gb(v, 2, 6, 10, 14)
    _gb(v, 3, 7, 11, 15)
    _gb(v, 0, 5, 10, 15)
    _gb(v, 1, 6, 11, 12)
    _gb(v, 2, 7, 8, 13)
    _gb(v, 3, 4, 9, 14)
    return v


def _g(x, y):
    """Compression function G over two 128-word blocks, RFC §3.5."""
    r = [a ^ b for a, b in zip(x, y)]
    q = [0] * 128
    for i in range(8):                       # row pass
        q[i * 16:i * 16 + 16] = _p16(r[i * 16:i * 16 + 16])
    z = [0] * 128
    for c in range(8):                       # column pass (registers c+8k)
        col = []
        for k in range(8):
            reg = 2 * (c + 8 * k)
            col.append(q[reg])
            col.append(q[reg + 1])
        out = _p16(col)
        for k in range(8):
            reg = 2 * (c + 8 * k)
            z[reg] = out[2 * k]
            z[reg + 1] = out[2 * k + 1]
    return [z[i] ^ r[i] for i in range(128)]


def _blk_from_bytes(data: bytes):
    return list(struct.unpack("<128Q", data))


def _blk_to_bytes(words) -> bytes:
    return struct.pack("<128Q", *words)


def _blake2b(data: bytes, size: int) -> bytes:
    return hashlib.blake2b(data, digest_size=size).digest()


def _hprime(data: bytes, out_len: int) -> bytes:
    """Variable-length hash H' (RFC §3.3, Figure 8)."""
    if out_len <= 64:
        return _blake2b(struct.pack("<I", out_len) + data, out_len)
    r = -(-out_len // 32) - 2
    v = _blake2b(struct.pack("<I", out_len) + data, 64)
    out = bytearray(v[:32])
    for _ in range(2, r + 1):
        v = _blake2b(v, 64)
        out += v[:32]
    out += _blake2b(v, out_len - 32 * r)
    return bytes(out)


def _le32(n):
    return struct.pack("<I", n)


def _le64(n):
    return struct.pack("<Q", n)


def _argon2id_pure(password: bytes, salt: bytes, t: int, m: int, p: int,
                   tag_len: int, secret: bytes = b"", ad: bytes = b"",
                   version: int = 0x13) -> bytes:
    if m < 8 * p:
        raise LockError("bad_params", f"m={m} below 8*p ({8 * p})")
    m_prime = 4 * p * (m // (4 * p))
    q = m_prime // p                 # blocks per lane
    seg = q // 4                     # SL = 4 slices
    type_id = 2

    h0 = _blake2b(
        _le32(p) + _le32(tag_len) + _le32(m) + _le32(t)
        + _le32(version) + _le32(type_id)
        + _le32(len(password)) + password
        + _le32(len(salt)) + salt
        + _le32(len(secret)) + secret
        + _le32(len(ad)) + ad, 64)

    # B[i][0], B[i][1]  (RFC Fig. 3-4; H' inputs stay < 128 bytes)
    mem: list = [[None] * q for _ in range(p)]
    for lane in range(p):
        mem[lane][0] = _blk_from_bytes(
            _hprime(h0 + _le32(0) + _le32(lane), 1024))
        mem[lane][1] = _blk_from_bytes(
            _hprime(h0 + _le32(1) + _le32(lane), 1024))

    def iblock_words(pass_n, lane, slice_n, counter):
        inp = (_le64(pass_n) + _le64(lane) + _le64(slice_n)
               + _le64(m_prime) + _le64(t) + _le64(type_id)
               + _le64(counter))
        inp += b"\x00" * (1024 - len(inp))
        return _g(_ARGON2_ZERO_BLOCK, _g(_ARGON2_ZERO_BLOCK,
                                         _blk_from_bytes(inp)))

    for pass_n in range(t):
        for slice_n in range(4):
            # RFC §3.2 step 5: computation MUST proceed slicewise — every
            # lane of slice s finishes before slice s+1 begins.
            for lane in range(p):
                imode = (pass_n == 0 and slice_n < 2)
                addr: list = []   # always (re)assigned before use in imode
                addr_blk = -1
                for idx in range(seg):
                    j = slice_n * seg + idx
                    if pass_n == 0 and j < 2:
                        continue
                    # RFC §3.2 Figure 6: on further passes the "previous"
                    # block of j=0 is the LAST block of the lane (B[i][q-1]).
                    prev = mem[lane][j - 1] if j > 0 else mem[lane][q - 1]
                    # -- J1/J2 ----------------------------------------------
                    if imode:
                        blk_i = idx >> 7
                        if addr_blk != blk_i:
                            addr_blk = blk_i
                            addr = iblock_words(pass_n, lane, slice_n,
                                                blk_i + 1)
                        word = addr[idx & 127]
                        j1, j2 = word & 0xFFFFFFFF, word >> 32
                    else:
                        w0 = prev[0]
                        j1, j2 = w0 & 0xFFFFFFFF, w0 >> 32
                    lane_r = lane if (pass_n == 0 and slice_n == 0) \
                        else j2 % p
                    same = (lane_r == lane)
                    # -- index_alpha (reference core.c, verbatim) -----------
                    if pass_n == 0:
                        if slice_n == 0:
                            area = idx - 1
                        elif same:
                            area = slice_n * seg + idx - 1
                        else:
                            area = slice_n * seg + (0 if idx else -1)
                    else:
                        if same:
                            area = q - seg + idx - 1
                        else:
                            area = q - seg + (0 if idx else -1)
                    rel = j1 * j1 >> 32
                    rel = area - 1 - (area * rel >> 32)
                    start = 0
                    if pass_n != 0:
                        start = (0 if slice_n == 3
                                 else (slice_n + 1) * seg)
                    z = (start + rel) % q
                    ref = mem[lane_r][z]
                    new = _g(prev, ref)
                    if pass_n == 0:
                        mem[lane][j] = new
                    else:
                        mem[lane][j] = [a ^ b
                                        for a, b in zip(mem[lane][j], new)]

    c = mem[0][q - 1][:]
    for lane in range(1, p):
        c = [a ^ b for a, b in zip(c, mem[lane][q - 1])]
    return _hprime(_blk_to_bytes(c), tag_len)


def _load_argon_backend():
    """Return (name, callable) preferring native backends."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import (
            Argon2LowMemory)
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2Types

        def _crypto(password, salt, t, m, p, tag_len, secret=b"", ad=b""):
            kdf = Argon2LowMemory(Argon2Types.ID, time_cost=t,
                                  memory_cost=m, parallelism=p,
                                  hash_len=tag_len, salt=salt,
                                  secret=secret or None,
                                  associated_data=ad or None)
            return kdf.derive(password)

        return "cryptography", _crypto
    except Exception:  # noqa: S110 reason="optional-dependency probe: fall through to the next KDF backend"
        pass
    try:
        from argon2.low_level import Type, hash_secret_raw

        def _cffi(password, salt, t, m, p, tag_len, secret=b"", ad=b""):
            return hash_secret_raw(password, salt, t, m, p, tag_len,
                                   type=Type.ID, secret=secret or None,
                                   associated_data=ad or None)

        return "argon2-cffi", _cffi
    except Exception:  # noqa: S110 reason="optional-dependency probe: fall through to the pure-python KDF"
        pass
    return "pure-python", _argon2id_pure


ARGON_BACKEND, _argon2_impl = _load_argon_backend()


def argon2id(password: bytes, salt: bytes, t: int, m: int, p: int,
             tag_len: int = 32, secret: bytes = b"", ad: bytes = b"") -> bytes:
    """Argon2id v19 tag via the best available backend."""
    if len(password) < 8:
        raise LockError("bad_params", "password too short")
    if len(salt) < 8:
        raise LockError("bad_params", "salt too short")
    return _argon2_impl(password, salt, t, m, p, tag_len, secret, ad)


def lock_argon_params() -> dict:
    return dict(PARAMS_NATIVE if ARGON_BACKEND != "pure-python"
                else PARAMS_PURE)


# ---------------------------------------------------------------------------
# Disablement secrets
# ---------------------------------------------------------------------------

def new_disablement_secrets(n=SECRETS_AT_INIT):
    return [secrets.token_bytes(SECRET_BYTES) for _ in range(n)]


def secret_display(secret: bytes) -> str:
    return _b32(secret)          # 56 chars, operator-copyable


def parse_secret(text: str) -> bytes:
    raw = _b32d(text.strip())
    if len(raw) != SECRET_BYTES:
        raise LockError("bad_secret", "secret must be 32 bytes")
    return raw


def make_digest_entry(secret: bytes, params=None) -> dict:
    params = params or lock_argon_params()
    salt = secrets.token_bytes(16)
    tag = argon2id(secret, salt, params["t"], params["m"], params["p"], 32)
    return {"salt": _b64e(salt), "t": params["t"], "m": params["m"],
            "p": params["p"], "tag": _b64e(tag)}


def check_secret_entry(secret: bytes, entry: dict) -> bool:
    # Entries are b64 strings when JSON-persisted, raw bytes when read
    # straight out of a genesis payload: accept both representations.
    try:
        salt = entry["salt"]
        if isinstance(salt, str):
            salt = _b64d(salt)
        tag = entry["tag"]
        if isinstance(tag, str):
            tag = _b64d(tag)
        derived = argon2id(secret, salt, int(entry["t"]), int(entry["m"]),
                           int(entry["p"]), len(tag))
    except (LockError, KeyError, TypeError, ValueError):
        return False
    return derived == tag


def find_secret(secret: bytes, digests) -> int:
    for i, entry in enumerate(digests):
        if check_secret_entry(secret, entry):
            return i
    return -1


# ---------------------------------------------------------------------------
# TLK: per-node Ed25519 signing key
# ---------------------------------------------------------------------------

def tlpub_for_pub(pub_bytes: bytes) -> str:
    return "tlpub:" + _b32(pub_bytes)


def tlpub_bytes(tlpub: str) -> bytes:
    """tlpub id -> 32-byte Ed25519 public key (rejects foreign formats)."""
    if not isinstance(tlpub, str) or not tlpub.startswith("tlpub:"):
        raise LockError("bad_tlpub", "must look like tlpub:<base32>")
    raw = _b32d(tlpub[len("tlpub:"):])
    if len(raw) != 32:
        raise LockError("bad_tlpub", "tlpub must encode 32 bytes")
    return raw


def tlk_load_or_create(state_dir: str):
    """(tlpub, seed_b64); created 0600 on first run, lock or no lock.

    The white paper requires every node to hold a TLK from first startup
    even while the lock is off: enabling the lock then TRUSTS existing
    keys instead of minting cold ones (and `lock init` can self-sign the
    node's own key in the same step).
    """
    import shomescale_identity as ident
    os.makedirs(state_dir, exist_ok=True)
    path = os.path.join(state_dir, TLK_FILE)
    seed = ident._read_key_file(path)
    if seed is None:
        seed = _b64e(secrets.token_bytes(32))
        ident._write_key_file(path, seed + "\n")
    pub = ed25519_pub_from_seed(_b64d(seed))
    return tlpub_for_pub(pub), seed


# ---------------------------------------------------------------------------
# Node-key signatures
# ---------------------------------------------------------------------------

def nodekey_sig_message(node_pub_b64: str) -> bytes:
    """Canonical bytes a TLK signs to approve a node key.

    NOT bound to the lock head (see module docstring: rotation forces a
    fresh signature via node_pub churn; unrelated key-set changes must
    not invalidate existing approvals).
    """
    return canonical_bytes(NODEKEY_SIG_TYPE, {"v": 1,
                                              "node_pub": node_pub_b64})


def sign_node_key(tlk_seed_b64: str, node_pub_b64: str) -> str:
    return ed25519_sign(tlk_seed_b64, nodekey_sig_message(node_pub_b64))


def verify_node_key_sig(tlk_pub_b64: str, node_pub_b64: str,
                        sig_b64: str) -> bool:
    return ed25519_verify(tlk_pub_b64, nodekey_sig_message(node_pub_b64),
                          sig_b64 or "")


# ---------------------------------------------------------------------------
# AUM construction and validation
# ---------------------------------------------------------------------------

def aum_payload_bytes(payload: dict) -> bytes:
    return cbor_encode(payload)


def aum_hash(payload_bytes: bytes) -> str:
    return _b32(hashlib.blake2b(payload_bytes, digest_size=32).digest())


def _tlpub_key_entry(tlpub: str, weight=None) -> dict:
    pub = tlpub_bytes(tlpub)
    return {"tlpub": tlpub, "pub": pub,
            "weight": 1 if weight is None else weight}


def build_aum(payload: dict, signers) -> dict:
    """signers: [(tlpub, seed_b64)] — usually one (the local node)."""
    pbytes = aum_payload_bytes(payload)
    if len(pbytes) > MAX_AUM_BYTES:
        raise LockError("aum_too_large", "payload exceeds 1 MiB")
    sigs = []
    for tlpub, seed in signers:
        sigs.append({"tlpub": tlpub, "sig": ed25519_sign(seed, pbytes)})
    aum = {"p": _b64e(pbytes), "s": sigs}
    aum["h"] = aum_hash(pbytes)
    return aum


def decode_aum(aum, raw_bytes=None):
    """Return (hash, payload, sigs) verifying transport self-consistency.

    raw_bytes: optional exact wire bytes (a published AUM's hash MUST
    match its bytes, not just our re-encoded copy).
    """
    if raw_bytes is not None:
        aum = cbor_decode(raw_bytes)
    if not isinstance(aum, dict) or set(aum) - {"p", "s", "h"} or "p" not in aum \
            or "s" not in aum:
        raise LockError("bad_aum", "AUM must be {p, s[, h]}")
    pbytes = _b64d(aum["p"])
    if len(pbytes) > MAX_AUM_BYTES:
        raise LockError("aum_too_large", "AUM exceeds 1 MiB")
    payload = cbor_decode(pbytes)
    if cbor_encode(payload) != pbytes:
        raise LockError("bad_aum", "payload is not canonical CBOR")
    h = aum_hash(pbytes)
    if "h" in aum and aum["h"] != h:
        raise LockError("bad_aum", "AUM id does not match its bytes")
    sigs = aum["s"]
    if not isinstance(sigs, list) or not sigs or len(sigs) > 64:
        raise LockError("bad_aum", "sigs must be a 1..64 list")
    norm = []
    for s in sigs:
        if not isinstance(s, dict) or set(s) != {"tlpub", "sig"}:
            raise LockError("bad_aum", "sig must be {tlpub, sig}")
        tlpub_bytes(s["tlpub"])          # format-checked
        norm.append({"tlpub": s["tlpub"], "sig": s["sig"]})
    return h, payload, norm


def _validate_sig_first(payload, sigs, parent_keys):
    """White paper step 1: signatures before ANY structural logic.

    Returns (valid_signing_weights, code). parent_keys: key set of the
    PARENT state (for genesis: the keys the genesis itself adds).
    """
    weight = 0
    seen = set()
    for s in sigs:
        entry = parent_keys.get(s["tlpub"]) if parent_keys else None
        if entry is None or s["tlpub"] in seen:
            continue
        pub_b64 = _b64e(entry["pub"] if isinstance(entry["pub"], bytes)
                        else _b64d(entry["pub"]))
        if verify_node_signature(pub_b64, aum_payload_bytes(payload),
                                 s["sig"]):
            seen.add(s["tlpub"])
            weight += int(entry.get("weight", 1))
    if weight <= 0:
        return 0, "unsigned"
    return weight, ""


def verify_node_signature(pub_b64, msg, sig_b64):
    return ed25519_verify(pub_b64, msg, sig_b64)


def validate_aum(aum, parent_state=None, allow_genesis=True):
    """Validate one AUM against its parent TKA state.

    parent_state: {"keys": {tlpub: {"pub": bytes, "weight": int}},
                   "digests": [...], "disabled": bool} or None for a
    candidate genesis (no parent).
    Returns (ok, code, meta) with meta = {hash, payload, weight}.
    """
    try:
        h, payload, sigs = decode_aum(aum)
    except LockError as e:
        return False, e.code, {}
    meta = {"hash": h, "payload": payload}
    if not isinstance(payload, dict):
        return False, "bad_payload", meta
    if payload.get("v") != AUM_VERSION:
        return False, "bad_version", meta
    kind = payload.get("kind")
    if kind not in KINDS:
        return False, "bad_kind", meta
    if not isinstance(payload.get("ts"), int) or \
            not isinstance(payload.get("nonce"), bytes) or \
            len(payload["nonce"]) < 8:
        return False, "bad_payload", meta
    if parent_state is not None and parent_state.get("disabled"):
        return False, "disabled_chain", meta   # chain closed after disable

    # ---- STEP 1: signature check BEFORE structural validation ----------
    if kind == "genesis":
        if not allow_genesis:
            return False, "duplicate_genesis", meta
        selfkeys = {}
        try:
            for ent in payload.get("add") or []:
                selfkeys[ent["tlpub"]] = {"pub": ent["pub"],
                                          "weight": ent.get("weight", 1)}
        except (TypeError, KeyError, AttributeError):
            return False, "bad_add", meta
        weight, code = _validate_sig_first(payload, sigs, selfkeys)
    else:
        if parent_state is None:
            return False, "no_parent", meta
        weight, code = _validate_sig_first(
            payload, sigs, parent_state.get("keys", {}))
    if code:
        return False, code, meta
    meta["weight"] = weight

    # ---- STEP 2: parent hash known --------------------------------------
    if kind == "genesis":
        if "prev" in payload:
            return False, "genesis_prev", meta
    else:
        prev = payload.get("prev")
        if not isinstance(prev, bytes) or len(prev) != 32:
            return False, "bad_prev", meta
        if parent_state is None or \
                parent_state.get("hash") != _b32(prev):
            return False, "unknown_parent", meta

    # ---- STEP 3/4/5: structural rules ------------------------------------
    if kind == "remove_key":
        remove = payload.get("remove")
        if not isinstance(remove, list) or not remove:
            return False, "bad_remove", meta
        keys = dict(parent_state.get("keys", {}))
        for tl in remove:
            if not isinstance(tl, str):
                return False, "bad_remove", meta
            try:
                tlpub_bytes(tl)
            except LockError:
                return False, "bad_remove", meta
            if tl not in keys:
                return False, "remove_missing_key", meta
        for tl in remove:
            keys.pop(tl, None)
        if not keys:
            return False, "removes_all_keys", meta
        return True, "", meta

    if kind == "add_key":
        add = payload.get("add")
        if not isinstance(add, list) or not add:
            return False, "bad_add", meta
        keys = parent_state.get("keys", {})
        seen_new = set()
        for ent in add:
            if not isinstance(ent, dict) or \
                    set(ent) != {"tlpub", "pub", "weight"}:
                return False, "incomplete_add", meta
            try:
                pub = ent["pub"]
                if not isinstance(pub, bytes) or len(pub) != 32:
                    return False, "bad_add", meta
                tl = ent["tlpub"]
                if tlpub_bytes(tl) != pub:
                    return False, "tlpub_mismatch", meta
            except LockError:
                return False, "bad_add", meta
            if not isinstance(ent["weight"], int) or isinstance(
                    ent["weight"], bool) or ent["weight"] < 1:
                return False, "bad_weight", meta
            if tl in keys or tl in seen_new:
                return False, "duplicate_key", meta
            seen_new.add(tl)
        return True, "", meta

    if kind == "genesis":
        add = payload.get("add")
        digests = payload.get("digest")
        if not isinstance(add, list) or not add:
            return False, "genesis_no_keys", meta
        if not isinstance(digests, list) or not digests:
            return False, "genesis_no_digests", meta
        seen_tl = set()
        for ent in add:
            if not isinstance(ent, dict) or set(ent) != {"tlpub", "pub",
                                                         "weight"}:
                return False, "incomplete_add", meta
            try:
                if not isinstance(ent["pub"], bytes) or len(ent["pub"]) != 32:
                    return False, "bad_add", meta
                if tlpub_bytes(ent["tlpub"]) != ent["pub"]:
                    return False, "tlpub_mismatch", meta
            except LockError:
                return False, "bad_add", meta
            if not isinstance(ent["weight"], int) or ent["weight"] < 1:
                return False, "bad_weight", meta
            if ent["tlpub"] in seen_tl:
                return False, "duplicate_key", meta
            seen_tl.add(ent["tlpub"])
        for ent in digests:
            if not isinstance(ent, dict) or \
                    set(ent) != {"salt", "t", "m", "p", "tag"}:
                return False, "bad_digest", meta
            if not isinstance(ent["salt"], bytes) or len(ent["salt"]) < 8:
                return False, "bad_digest", meta
            if not isinstance(ent["tag"], bytes) or len(ent["tag"]) < 16:
                return False, "bad_digest", meta
            for k in ("t", "m", "p"):
                if not isinstance(ent[k], int) or ent[k] < 1:
                    return False, "bad_digest", meta
        return True, "", meta

    if kind == "disable":
        secret = payload.get("secret")
        if not isinstance(secret, bytes) or len(secret) != SECRET_BYTES:
            return False, "bad_secret", meta
        if find_secret(secret, parent_state.get("digests", [])) < 0:
            return False, "bad_secret", meta
        return True, "", meta

    if kind == "fork":
        at = payload.get("at")
        if not isinstance(at, bytes) or len(at) != 32:
            return False, "bad_fork_notice", meta
        return True, "", meta

    return False, "bad_kind", meta


def apply_aum_to_state(state, payload):
    """Advance a TKA state snapshot by an already-validated payload."""
    new = {"hash": state.get("hash"), "keys": dict(state.get("keys", {})),
           "digests": list(state.get("digests", [])),
           "disabled": state.get("disabled", False)}
    kind = payload["kind"]
    if kind in ("genesis", "add_key"):
        for ent in payload["add"]:
            new["keys"][ent["tlpub"]] = {"pub": ent["pub"],
                                         "weight": ent["weight"]}
        if kind == "genesis":
            new["digests"] = list(payload["digest"])
    elif kind == "remove_key":
        for tl in payload["remove"]:
            new["keys"].pop(tl, None)
    elif kind == "disable":
        new["disabled"] = True
    elif kind == "fork":
        pass
    return new


# ---------------------------------------------------------------------------
# Chain replay + fork resolution (pure; shared by client and relay)
# ---------------------------------------------------------------------------

def _b32_int(h: str) -> int:
    """RFC4648 base32 id -> int (int(h, 32) is WRONG: base32 uses A-Z,
    incl. I/O/W-Z, while int-base-32 digits stop at 'v')."""
    return int.from_bytes(_b32d(h), "big")


def _aum_sort_key(aum_rec):
    """White-paper fork order: weight, prefer remove_key, lower hash."""
    return (-aum_rec["weight"],
            0 if aum_rec["payload"].get("kind") == "remove_key" else 1,
            _b32_int(aum_rec["hash"]) if aum_rec["hash"] else 0)


def replay_chain(aums, anchor_head=None):
    """Replay a set of AUM objects; resolve forks; return authority state.

    aums: iterable of AUM transport dicts. Returns
      {"head", "keys", "digests", "disabled", "valid": {hash: aum},
       "invalid": [(hash|?, code)], "fork_events": [...],
       "applied": [hash...]}
    AUMs whose parent is unknown/invalid are left unapplied (NOT invalid:
    they may become applicable later when the parent shows up).
    """
    children = {}        # prev-hash-or-"ROOT" -> [aum rec]
    invalid = []
    decoded = []
    for aum in aums:
        try:
            h, payload, _sigs = decode_aum(aum)
        except LockError as e:
            invalid.append(("", e.code))
            continue
        decoded.append((h, payload, aum))

    # Pass 1: locate genesis(es) and apply signature+structural rules
    # in dependency order via BFS from roots.
    states = {}          # hash -> post-state snapshot
    fork_events = []
    roots = []
    for h, payload, aum in decoded:
        if payload.get("kind") == "genesis":
            roots.append((h, payload, aum))
        else:
            prev = payload.get("prev")
            key = _b32(prev) if isinstance(prev, bytes) and len(prev) == 32 \
                else None
            children.setdefault(key, []).append((h, payload, aum))

    # Genesis forks: multiple valid genesis AUMs resolve like any fork
    # (greedy: weights, then remove-preference is moot, then lower hash).
    genesis_recs = []
    for h, _payload, aum in roots:
        if h in states:
            continue
        ok, code, meta = validate_aum_genesis(aum)
        if ok:
            post = apply_aum_to_state({"keys": {}, "digests": [],
                                       "disabled": False},
                                      meta["payload"])
            post["hash"] = h
            genesis_recs.append({"hash": h, "weight": meta["weight"],
                                 "payload": meta["payload"], "state": post})
        else:
            invalid.append((h, code))
    if not genesis_recs:
        return {"head": None, "keys": {}, "digests": [], "disabled": False,
                "valid": {}, "invalid": invalid, "fork_events": fork_events,
                "applied": []}

    # Greedy descent, exactly the white-paper rule: at every divergence
    # the AUM with the greatest sum of valid signing weights wins; ties
    # prefer remove_key, then the lower hash as an integer. The LOSING
    # branch is abandoned (never applied) — only the chosen chain
    # continues — and every divergence records a loud fork event.
    if len(genesis_recs) > 1:
        chosen = sorted(genesis_recs, key=_aum_sort_key)[0]
        fork_events.append({"at": None, "kind": "genesis_fork",
                            "chosen": chosen["hash"],
                            "contenders": sorted(r["hash"]
                                                 for r in genesis_recs)})
    else:
        chosen = genesis_recs[0]
    states[chosen["hash"]] = chosen["state"]
    path = [chosen["hash"]]
    head = chosen["hash"]

    pending = [chosen["hash"]]
    guard = 0
    while pending:
        guard += 1
        if guard > 100000:
            break
        h = pending.pop(0)
        parent_state = states[h]
        recs = []
        for ch, cpayload, caum in children.get(h, []):
            if ch in states:
                continue
            ok, code, meta = validate_aum(caum, parent_state)
            if not ok:
                invalid.append((ch, code))
                continue
            post = apply_aum_to_state(parent_state, cpayload)
            post["hash"] = ch
            recs.append({"hash": ch, "weight": meta["weight"],
                         "payload": cpayload, "state": post})
        if not recs:
            continue
        if len(recs) > 1:
            chosen = sorted(recs, key=_aum_sort_key)[0]
            fork_events.append({"at": h, "kind": "fork",
                                "chosen": chosen["hash"],
                                "contenders": sorted(r["hash"]
                                                     for r in recs)})
        else:
            chosen = recs[0]
        states[chosen["hash"]] = chosen["state"]
        path.append(chosen["hash"])
        head = chosen["hash"]
        pending.append(chosen["hash"])

    final = states[head]
    return {"head": head, "keys": final["keys"],
            "digests": final["digests"], "disabled": final["disabled"],
            "valid": dict(states),
            "invalid": invalid, "fork_events": fork_events,
            "applied": path}


def _prev_of(h, decoded):
    for dh, payload, _aum in decoded:
        if dh == h:
            prev = payload.get("prev")
            return _b32(prev) if isinstance(prev, bytes) and len(prev) == 32 \
                else None
    return None


def validate_aum_genesis(aum):
    """Validate a genesis candidate against nothing (root of the forest)."""
    try:
        h, payload, sigs = decode_aum(aum)
    except LockError as e:
        return False, e.code, {}
    meta = {"hash": h, "payload": payload}
    if not isinstance(payload, dict) or payload.get("v") != AUM_VERSION:
        return False, "bad_version", meta
    if payload.get("kind") != "genesis":
        return False, "not_genesis", meta
    # genesis signatures are verified against the keys the genesis
    # itself adds: a possession proof for at least one trusted key.
    selfkeys = {}
    for ent in payload.get("add") or []:
        if isinstance(ent, dict) and isinstance(ent.get("pub"), bytes):
            selfkeys[ent["tlpub"]] = {"pub": ent["pub"],
                                      "weight": ent.get("weight", 1)}
    weight, code = _validate_sig_first(payload, sigs, selfkeys)
    if code:
        return False, code, meta
    meta["weight"] = weight
    ok, code2, meta2 = _genesis_structure(payload)
    if not ok:
        return False, code2, meta
    meta.update(meta2)
    return True, "", meta


def _genesis_structure(payload):
    meta = {}
    add = payload.get("add")
    digests = payload.get("digest")
    if "prev" in payload:
        return False, "genesis_prev", meta
    if not isinstance(add, list) or not add:
        return False, "genesis_no_keys", meta
    if not isinstance(digests, list) or not digests:
        return False, "genesis_no_digests", meta
    seen_tl = set()
    for ent in add:
        if not isinstance(ent, dict) or set(ent) != {"tlpub", "pub", "weight"}:
            return False, "incomplete_add", meta
        try:
            if not isinstance(ent["pub"], bytes) or len(ent["pub"]) != 32:
                return False, "bad_add", meta
            if tlpub_bytes(ent["tlpub"]) != ent["pub"]:
                return False, "tlpub_mismatch", meta
        except LockError:
            return False, "bad_add", meta
        if not isinstance(ent["weight"], int) or isinstance(ent["weight"], bool) \
                or ent["weight"] < 1:
            return False, "bad_weight", meta
        if ent["tlpub"] in seen_tl:
            return False, "duplicate_key", meta
        seen_tl.add(ent["tlpub"])
    for ent in digests:
        if not isinstance(ent, dict) or set(ent) != {"salt", "t", "m", "p",
                                                     "tag"}:
            return False, "bad_digest", meta
        if not isinstance(ent["salt"], bytes) or len(ent["salt"]) < 8:
            return False, "bad_digest", meta
        if not isinstance(ent["tag"], bytes) or len(ent["tag"]) < 16:
            return False, "bad_digest", meta
        for k in ("t", "m", "p"):
            if not isinstance(ent[k], int) or ent[k] < 1:
                return False, "bad_digest", meta
    return True, "", meta


# ---------------------------------------------------------------------------
# AUM builders (client-side)
# ---------------------------------------------------------------------------

def _base_payload(kind, prev=None):
    payload = {"v": AUM_VERSION, "kind": kind, "ts": int(time.time()),
               "nonce": secrets.token_bytes(16)}
    if prev:
        payload["prev"] = _b32d(prev)
    return payload


def encode_add_entries(trust):
    """trust: list of (tlpub, weight) -> CBOR add entries."""
    out = []
    for tlpub, weight in trust:
        ent = _tlpub_key_entry(tlpub, weight)
        out.append({"tlpub": ent["tlpub"], "pub": ent["pub"],
                    "weight": int(ent["weight"])})
    return out


def build_genesis(trust, digest_entries, signers):
    payload = _base_payload("genesis")
    payload["add"] = encode_add_entries(trust)
    payload["digest"] = [{"salt": _b64d(d["salt"]), "t": d["t"], "m": d["m"],
                          "p": d["p"], "tag": _b64d(d["tag"])}
                         for d in digest_entries]
    return build_aum(payload, signers)


def build_add_key(head, tlpub, weight, signers):
    payload = _base_payload("add_key", head)
    payload["add"] = encode_add_entries([(tlpub, weight)])
    return build_aum(payload, signers)


def build_remove_key(head, tlpub, signers):
    payload = _base_payload("remove_key", head)
    payload["remove"] = [tlpub]
    return build_aum(payload, signers)


def build_disable(head, secret, signers):
    payload = _base_payload("disable", head)
    payload["secret"] = secret
    return build_aum(payload, signers)


def build_fork_notice(head, at_hash, signers):
    payload = _base_payload("fork", head)
    payload["at"] = _b32d(at_hash)
    return build_aum(payload, signers)


# ---------------------------------------------------------------------------
# LockEngine: one node's local TKA + TLK + policy decisions
# ---------------------------------------------------------------------------

class LockEngine:
    """Node-side lock authority. state_dir holds tlk.key + tka.json.

    no_state=True mirrors the white paper's memory-only mode: nothing is
    persisted; the chain must be re-fetched from the coordinator on every
    check, and there is NO TOFU anchor (documented as weaker).
    """

    def __init__(self, state_dir, no_state=False):
        self.state_dir = state_dir
        self.no_state = no_state
        self.lock = threading.RLock()  # reentrant: init_lock -> _apply_local
        self.path = os.path.join(state_dir, TKA_FILE)
        self.tlpub, self.tlk_seed = tlk_load_or_create(state_dir)
        self.st = self._load()

    # -- persistence ------------------------------------------------------
    def _blank(self):
        return {"head": None, "keys": {}, "digests": [], "changelog": [],
                "aums": [], "disabled": False, "local_disabled": False,
                "fork_warnings": [], "expected_head": None}

    def _load(self):
        if self.no_state:
            return self._blank()
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    st = json.load(f)
            except (OSError, ValueError):
                return self._blank()
            base = self._blank()
            base.update(st)
            return base
        return self._blank()

    def _save(self):
        if self.no_state:
            return
        import shared
        shared.write_private_json(self.path, self.st)

    # -- status ------------------------------------------------------------
    @property
    def enabled(self):
        return bool(self.st["head"]) and not self.st.get("disabled")

    @property
    def enforcing(self):
        return self.enabled and not self.st.get("local_disabled")

    def head(self):
        return self.st["head"]

    def key_count(self):
        return len(self.st["keys"])

    def can_sign(self):
        return self.tlpub in self.st["keys"]

    def status(self):
        keys = {tl: {"weight": k.get("weight", 1)}
                for tl, k in self.st["keys"].items()}
        return {
            "tlpub": self.tlpub,
            "head": self.st["head"],
            "enabled": self.st["head"] is not None,
            "enforcing": self.enforcing,
            "disabled": self.st.get("disabled", False),
            "local_disabled": self.st.get("local_disabled", False),
            "can_sign": self.can_sign(),
            "keys": keys,
            "n_keys": len(keys),
            "n_digests": len(self.st["digests"]),
            "changelog_len": len(self.st["changelog"]),
            "fork_warnings": list(self.st.get("fork_warnings", []))[-8:],
            "expected_head": self.st.get("expected_head"),
            "argon_backend": ARGON_BACKEND,
        }

    def set_expected_head(self, head_b32):
        with self.lock:
            self.st["expected_head"] = head_b32
            self._save()

    # -- lock lifecycle ----------------------------------------------------
    def init_lock(self, trust_tlpubs=(), n_secrets=SECRETS_AT_INIT,
                  params=None):
        """Create the genesis AUM. Returns (aum, secrets, genesis_payload).

        trust_tlpubs: list of tlpub strings or (tlpub, weight) tuples;
        the local node's TLK is always trusted at weight 1.
        """
        with self.lock:
            if self.st["head"]:
                raise LockError("already_initialized",
                                "lock already enabled on this node")
            own = (self.tlpub, 1)
            entries = [own]
            for item in trust_tlpubs:
                if isinstance(item, (tuple, list)):
                    tl, w = item
                else:
                    tl, w = item, 1
                tlpub_bytes(tl)
                if tl == self.tlpub:
                    continue
                entries.append((tl, w))
            if len(entries) > MAX_SIGNING_KEYS:
                raise LockError("too_many_keys",
                                f"max {MAX_SIGNING_KEYS} signing keys")
            secrets_list = new_disablement_secrets(n_secrets)
            digests = [make_digest_entry(s, params) for s in secrets_list]
            aum = build_genesis(entries, digests,
                                [(self.tlpub, self.tlk_seed)])
            ok, code, meta = validate_aum_genesis(aum)
            if not ok:
                raise LockError("genesis_rejected", code)
            self._apply_local([aum])
            disp = [secret_display(s) for s in secrets_list]
            return aum, disp, meta["payload"]

    # -- chain ops ----------------------------------------------------------
    def _aum_objs(self):
        return [cbor_decode(_b64d(b)) for b in self.st["aums"]]

    def _apply_local(self, new_aums):
        """Merge AUMs, replay, persist; returns replay result.

        Every decodable AUM is retained (unknown-parent ones may become
        applicable when their parent arrives). Retention is capped: the
        genesis plus the newest MAX_CHANGELOG entries (design §9.6 —
        bounded local state; re-fetch from the relay covers the rest).
        """
        with self.lock:
            aums = self._aum_objs()
            known = {a.get("h") for a in aums}
            for aum in new_aums:
                try:
                    h, _p, _s = decode_aum(aum)
                except LockError:
                    continue
                if h not in known:
                    aum = dict(aum)
                    aum["h"] = h
                    aums.append(aum)
                    known.add(h)
            if len(aums) > MAX_CHANGELOG:
                aums = [aums[0]] + aums[-(MAX_CHANGELOG - 1):]
            result = replay_chain(aums)
            self.st["head"] = result["head"]
            self.st["keys"] = {tl: {"pub": _b64e(k["pub"]),
                                    "weight": k["weight"]}
                               for tl, k in result["keys"].items()}
            self.st["digests"] = [{"salt": _b64e(d["salt"]), "t": d["t"],
                                   "m": d["m"], "p": d["p"],
                                   "tag": _b64e(d["tag"])}
                                  for d in result["digests"]]
            self.st["disabled"] = result["disabled"]
            self.st["aums"] = [_b64e(cbor_encode(a)) for a in aums]
            self.st["changelog"] = [a.get("h", "") for a in aums]
            for ev in result["fork_events"]:
                self.st.setdefault("fork_warnings", []).append(
                    {"ts": int(time.time()), **ev})
                del self.st["fork_warnings"][:-64]
            self._save()
            return result

    def ingest(self, aums):
        """Apply chain updates fetched from the coordinator (opaque relay).

        Accepts decoded AUMs OR the base64 wire form the coordinator's
        lock_aum_since returns (base64 of the canonical CBOR bytes —
        the daemon ingests that form verbatim). Entries that do not
        decode are dropped as untrusted carrier bytes: the chain simply
        does not advance on them; nothing here ever trusts the relay.

        Loud warning on fork resolution (design §9.3). Returns the replay
        result (head, disabled, fork_events...)."""
        norm = []
        for aum in aums:
            if isinstance(aum, (str, bytes, bytearray)):
                try:
                    aum = cbor_decode(_b64d(aum))
                except LockError:
                    continue
            norm.append(aum)
        result = self._apply_local(norm)
        return result

    # -- operations producing AUMs -----------------------------------------
    def _require_signer(self):
        if not self.enabled:
            raise LockError("lock_disabled",
                            "lock is not enabled on this node")
        if not self.can_sign():
            raise LockError("not_trusted",
                            f"local TLK {self.tlpub} is not trusted at the "
                            "current head; run these commands on a node "
                            "whose TLK is in the key set")

    def add_key(self, tlpub, weight=1):
        self._require_signer()
        tlpub_bytes(tlpub)
        if int(weight) < 1:
            raise LockError("bad_weight", "weight must be >= 1")
        with self.lock:
            if tlpub in self.st["keys"]:
                raise LockError("duplicate_key", "TLK already trusted")
            if len(self.st["keys"]) >= MAX_SIGNING_KEYS:
                raise LockError("too_many_keys",
                                f"max {MAX_SIGNING_KEYS} signing keys")
        aum = build_add_key(self.st["head"], tlpub, int(weight),
                            [(self.tlpub, self.tlk_seed)])
        self._apply_local([aum])
        if len(self.st["keys"]) > WARN_SIGNING_KEYS:
            aum["_warning"] = (f"{len(self.st['keys'])} signing keys: "
                               f"white-paper guidance caps at "
                               f"{MAX_SIGNING_KEYS}")
        return aum

    def remove_key(self, tlpub):
        self._require_signer()
        with self.lock:
            if tlpub not in self.st["keys"]:
                raise LockError("remove_missing_key",
                                "TLK not in the key set")
            if len(self.st["keys"]) <= 1:
                raise LockError("removes_all_keys",
                                "removing it would empty the key set")
        aum = build_remove_key(self.st["head"], tlpub,
                               [(self.tlpub, self.tlk_seed)])
        self._apply_local([aum])
        return aum

    def disable(self, secret_text):
        """Publish the tailnet-wide disable. The secret is verified LOCALLY
        against the TKA digests BEFORE anything is sent."""
        if not self.enabled:
            raise LockError("lock_disabled", "lock is not enabled")
        secret = parse_secret(secret_text)
        if find_secret(secret, self._digests_binary()) < 0:
            raise LockError("bad_secret",
                            "secret matches none of the stored digests")
        signers = [(self.tlpub, self.tlk_seed)] if self.can_sign() else []
        # A disable AUM still needs a valid TLK signature (white paper:
        # all AUMs are signed); with all signing nodes lost there is no
        # path — that is the documented unrecoverable case.
        if not signers:
            raise LockError("not_trusted",
                            "no trusted local TLK to sign the disable")
        aum = build_disable(self.st["head"], secret, signers)
        self._apply_local([aum])
        return aum

    def local_disable(self):
        """Per-node 'give up': stop enforcing HERE only. Audited loudly;
        the tailnet-wide disable is `lock disable --secret`."""
        with self.lock:
            self.st["local_disabled"] = True
            self._save()
        return {"local_disabled": True,
                "note": "this node no longer enforces the lock; other "
                        "nodes still do. Tailnet-wide disable requires "
                        "`lock disable --secret`."}

    def local_enable(self):
        with self.lock:
            self.st["local_disabled"] = False
            self._save()
        return {"local_disabled": False}

    def _digests_binary(self):
        return self.st["digests"]

    # -- node-key signing/verification -------------------------------------
    def sign_peer_node_key(self, node_pub_b64):
        self._require_signer()
        return {"tlpub": self.tlpub,
                "sig": sign_node_key(self.tlk_seed, node_pub_b64),
                "node_pub": node_pub_b64}

    def verify_peer(self, peer):
        """Accept a netmap peer only if its node key carries a signature
        from a TLK trusted at the CURRENT head, covering exactly the
        pubkey we are about to install on wg0."""
        if not self.enforcing:
            return True
        sig = peer.get("node_key_sig") or {}
        node_pub = peer.get("pubkey", "")
        tlpub = sig.get("tlpub")
        sigval = sig.get("sig")
        if not tlpub or not sigval or not node_pub:
            return False
        try:
            key = self.st["keys"].get(tlpub)
            if key is None:
                return False
            pub_b64 = key["pub"]
            if isinstance(pub_b64, bytes):
                pub_b64 = _b64e(pub_b64)
        except Exception:
            return False
        return verify_node_key_sig(pub_b64, node_pub, sigval)

    def sign_own_node_key(self, node_pub_b64):
        """Self-approval on (re)registration/rotation; None if we cannot
        sign (lock on, TLK not trusted) — the daemon warns loudly."""
        if not self.enabled or not self.can_sign():
            return None
        return self.sign_peer_node_key(node_pub_b64)

    # -- divergence check (TOFU mirror of `tailscale lock status`) ----------
    def verify_against(self, server_aums, server_head, server_disabled):
        """Compare local state vs what the coordinator advertises NOW.

        Returns {"consistent": bool, "warnings": [...], "applied_here": bool}
        A coordinator advertising a head our local chain cannot reach is
        either outdated (harmless — we will apply) or forking (loud)."""
        warnings = []
        before = self.st["head"]
        result = self._apply_local(server_aums) if server_aums else None
        now = self.st["head"]
        if server_head and now and server_head != now:
            if result and server_head in (result["valid"] or {}):
                warnings.append(
                    f"coordinator head {server_head[:12]}… is a chain "
                    f"we resolved differently than ours ({now[:12]}…)")
            else:
                warnings.append(
                    f"coordinator advertises unknown head "
                    f"{server_head[:12]}… (TOFU check failed; run "
                    f"`lock verify` again and compare out-of-band)")
        if result and result["fork_events"]:
            warnings.append(f"fork resolution occurred: "
                            f"{len(result['fork_events'])} event(s); "
                            f"check `lock status`")
        pinned = self.st.get("expected_head")
        if pinned and now != pinned:
            warnings.append(f"pinned expected_head {pinned[:12]}… != "
                            f"local head {str(now)[:12]}…")
        return {"consistent": not warnings, "warnings": warnings,
                "head_before": before, "head_now": now,
                "server_disabled": server_disabled}


# ---------------------------------------------------------------------------
# LockRelay: the coordinator's OPAQUE store/forward (never a trust root)
# ---------------------------------------------------------------------------

class LockRelay:
    """Server-side sidecar. The coordinator cannot forge AUMs or node-key
    signatures (no TLK private key exists here) and cannot unilaterally
    roll a node back below the head that node holds locally (nodes keep
    their own TKA and reject unknown-parent chains). It CAN withhold —
    DoS is the documented, accepted limitation.

    The relay stores opaque bytes; the only validation it performs is
    what a dumb carrier needs (size cap, parsable). It computes a HEAD
    for advertisement by public replay, but no node trusts that number —
    they re-derive it from AUM bytes.
    """

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data: "dict" = {"aums": [],  # R11-Q5 mixed JSON document
                          "nodekey_sigs": {}}
        self._head_cache = None
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    self.data["aums"] = list(data.get("aums", []))
                    self.data["nodekey_sigs"] = dict(
                        data.get("nodekey_sigs", {}))
            except (OSError, ValueError):
                pass

    def _save(self):
        import shared
        shared.write_private_json(self.path, self.data)

    # -- AUMs ---------------------------------------------------------------
    def publish_aum(self, aum_b64):
        raw = _b64d(aum_b64)
        if len(raw) > MAX_AUM_BYTES:
            raise LockError("aum_too_large", "AUM exceeds 1 MiB")
        try:
            aum = cbor_decode(raw)
            h, payload, _s = decode_aum(aum, raw_bytes=raw)
        except LockError as e:
            raise LockError("bad_aum", e.msg) from e
        with self.lock:
            existing = self._hashes_locked()
            if h in existing:
                return {"status": "ok", "duplicate": True, "h": h}
            self.data["aums"].append(aum_b64)
            if len(self.data["aums"]) > MAX_CHANGELOG:
                self.data["aums"] = (
                    [self.data["aums"][0]]
                    + self.data["aums"][-(MAX_CHANGELOG - 1):])
            self._head_cache = None
            self._save()
        return {"status": "ok", "h": h}

    def _hashes_locked(self):
        out = set()
        for b64 in self.data["aums"]:
            try:
                h, _p, _s = decode_aum(cbor_decode(_b64d(b64)))
            except LockError:
                continue
            out.add(h)
        return out

    def raw_aums(self):
        """The stored AUMs as opaque base64 strings (wire transport).

        Deliberately raw: the carrier forwards EXACTLY the bytes it was
        given — forgeries included — so nothing on the server side ever
        re-encodes (and thereby mutates) a signed payload.
        """
        with self.lock:
            return list(self.data["aums"])

    def chain(self):
        with self.lock:
            out = []
            for b64 in self.data["aums"]:
                try:
                    out.append(cbor_decode(_b64d(b64)))
                except LockError:
                    continue
            return out

    def head_and_disabled(self):
        with self.lock:
            if self._head_cache is not None:
                return self._head_cache
            aums = []
            for b64 in self.data["aums"]:
                try:
                    aums.append(cbor_decode(_b64d(b64)))
                except LockError:
                    continue
            result = replay_chain(aums) if aums else None
            head = result["head"] if result else None
            disabled = bool(result and result["disabled"])
            self._head_cache = (head, disabled)
            return head, disabled

    # -- node-key signatures --------------------------------------------------
    def publish_sig(self, node_pub, tlpub, sig):
        """Store opaquely; attribution is the NODE KEY (subject), so any
        trusted signer can deliver the approval for a peer, even while the
        subject node itself is locked out of the data path."""
        tlpub_bytes(tlpub)   # format only — we cannot and do not verify
        if not isinstance(node_pub, str) or not node_pub:
            raise LockError("bad_key", "node_pub required")
        with self.lock:
            self.data["nodekey_sigs"][node_pub] = {"tlpub": tlpub,
                                                   "sig": sig,
                                                   "ts": time.time()}
            # bounded: keep freshest 4096
            sigs = self.data["nodekey_sigs"]
            if len(sigs) > 4096:
                keep = sorted(sigs.items(), key=lambda kv: -kv[1]["ts"])[:4096]
                self.data["nodekey_sigs"] = dict(keep)
            self._save()
        return {"status": "ok"}

    def sig_for(self, node_pub):
        with self.lock:
            entry = self.data["nodekey_sigs"].get(node_pub)
            return dict(entry) if entry else None

    def drop_sigs_for(self, node_pubs):
        with self.lock:
            changed = False
            for np in node_pubs:
                if self.data["nodekey_sigs"].pop(np, None) is not None:
                    changed = True
            if changed:
                self._save()
