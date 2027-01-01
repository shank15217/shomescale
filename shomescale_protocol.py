"""shomescale protocol: length-prefixed JSON framing over TCP.

Both server and client use this same module for encoding/decoding.

Also carries the one binary UDP message type the coordination JSON never
sees: the D8 birthday-spray hole-punch probe (``PUNCH_PING``/``PUNCH_PONG``).
It lives HERE (not in a client module) because it is a wire format both
peers must agree on, exactly like the JSON framing above.
"""

import base64
import hashlib
import hmac
import json
import socket


class ReadTimeoutError(ConnectionError, TimeoutError):
    """A socket read exceeded the socket's configured timeout.

    Raised by recv_json when a recv() stalls past the deadline set via
    socket.settimeout() (the server applies
    shared.SOCKET_READ_TIMEOUT_SECONDS right after accept). It subclasses
    BOTH historical contracts: ConnectionError so handlers that treat
    "peer went away" as a clean close keep working unchanged, and
    TimeoutError (== socket.timeout on 3.10+) so code that pinned the old
    bare-TimeoutError propagation (test_hardening's recv_json contract)
    stays satisfied. Log/metrics code can still single out a stalled
    slowloris-style client from a plain disconnect.
    """


def send_json(sock, obj):
    """Send a JSON object with 4-byte big-endian length-prefixed framing."""
    payload = json.dumps(obj).encode("utf-8")
    header = len(payload).to_bytes(4, byteorder="big", signed=False)
    sock.sendall(header + payload)


def _recv_chunk(sock, size, what):
    """One bounded read of up to `size` bytes; never raises bare OSError types.

    Raises ConnectionError on clean peer close and ReadTimeoutError when a
    single recv stalls past the socket's timeout. A timeout is NOT retried
    here: the deadline is per-recv, and it is the caller's (handler's)
    decision to close the connection and return the thread to the pool.
    """
    try:
        chunk = sock.recv(size)
    except socket.timeout as e:
        # socket.timeout is TimeoutError on 3.10+; catching it via the
        # socket module keeps this correct on 3.9 too.
        raise ReadTimeoutError(
            f"Read timeout while waiting for {what}") from e
    if not chunk:
        raise ConnectionError(f"Connection closed while reading {what}")
    return chunk


def recv_json(sock, timeout=None):
    """Read a complete JSON message from the socket.

    Protocol: 4-byte big-endian length prefix + UTF-8 JSON body.

    Every recv is bounded by the socket's current timeout: a stalled
    client raises ReadTimeoutError (a ConnectionError) instead of pinning
    the caller forever, and a short read (peer closed mid-frame) raises
    ConnectionError. The handler must close the socket and return; the
    deadline therefore reclaims the thread without killing established
    sessions that keep making read progress.

    If timeout is given (seconds), it is applied to the socket before
    reading; a stalled read then raises ReadTimeoutError instead of
    blocking forever. The timeout stays set on the socket afterwards (it
    also bounds subsequent sends), which is the intended hardening
    behavior.
    """
    if timeout is not None:
        sock.settimeout(timeout)
    header = b""
    while len(header) < 4:
        header += _recv_chunk(sock, 4 - len(header), "length prefix")

    body_length = int.from_bytes(header, byteorder="big", signed=False)
    if body_length > 10 * 1024 * 1024:  # 10 MB limit
        raise ValueError(f"Message too large: {body_length} bytes")

    body = b""
    while len(body) < body_length:
        chunk = _recv_chunk(sock, min(body_length - len(body), 4096),
                            "message body")
        body += chunk

    return json.loads(body.decode("utf-8"))


# ---------------------------------------------------------------------------
# D8 hole-punch probe: the one BINARY UDP message type (PUNCH_PING / PONG)
# ---------------------------------------------------------------------------
#
# Wire format (fixed 69-byte datagram, no framing needed on UDP):
#
#     magic   4B   b"SHP1"
#     kind    1B   0x01 = PUNCH_PING, 0x02 = PUNCH_PONG
#     sender 32B   sender's WireGuard public key (raw, as on the mesh)
#     nonce  16B   per-probe nonce; a PONG echoes the PING's nonce
#     tag    16B   HMAC-SHA256(secret, everything above)[:16]
#
# Peer-authenticated: the MAC key is an ECDH secret derived from the two
# peers' WireGuard keys (same trust model as Tailscale's disco shared
# secret, and why both sides can derive it with zero coordination). An
# unknown message kind, an unknown sender key, or any tag mismatch is a
# hard reject (PunchAuthError) — spray sockets answer NOTHING to un-
# authenticated traffic (slowloris-suite pattern: reject before state).

PUNCH_PING = "PUNCH_PING"
PUNCH_PONG = "PUNCH_PONG"
PUNCH_TYPES = (PUNCH_PING, PUNCH_PONG)

_PUNCH_MAGIC = b"SHP1"
_PUNCH_KINDS = {PUNCH_PING: 0x01, PUNCH_PONG: 0x02}
_PUNCH_BY_KIND = {v: k for k, v in _PUNCH_KINDS.items()}
_PUNCH_NONCE_LEN = 16
_PUNCH_TAG_LEN = 16
_PUNCH_LEN = 4 + 1 + 32 + _PUNCH_NONCE_LEN + _PUNCH_TAG_LEN      # 69
_PUNCH_KDF_LABEL = b"shomescale-punch-v1"


class PunchAuthError(ValueError):
    """Reject reason for a punch datagram: unknown kind, unknown peer, or
    failed authentication. Never carries packet content."""

    def __init__(self, reason, msg=""):
        self.reason = reason
        super().__init__(msg or reason)


def _b64_key(value, what):
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        raise PunchAuthError("bad_key", "malformed base64 %s" % what) from None
    if len(raw) != 32:
        raise PunchAuthError("bad_key", "%s must decode to 32 bytes" % what)
    return raw


def punch_secret(my_wg_privkey_b64, peer_wg_pubkey_b64):
    """Per-pair MAC key for punch traffic: ECDH over the WG keys, then a
    domain-separated HMAC-SHA256 KDF. Symmetric by construction: both peers
    calling with (own priv, other pub) derive the same key.

    WG private keys ARE X25519 scalars and WG public keys ARE the u-coords,
    so no key translation happens: the mesh identity IS the punch identity.
    """
    # Late import: shomescale_auth imports THIS module for JSON framing.
    from shomescale_auth import x25519
    priv = _b64_key(my_wg_privkey_b64, "private key")
    pub = _b64_key(peer_wg_pubkey_b64, "public key")
    shared = x25519(priv, pub)
    return hmac.new(shared, _PUNCH_KDF_LABEL, hashlib.sha256).digest()


def _punch_tag(secret, body):
    return hmac.new(secret, body, hashlib.sha256).digest()[:_PUNCH_TAG_LEN]


def encode_punch(kind, sender_pubkey_b64, nonce, secret):
    """Serialize a PUNCH_PING/PONG datagram."""
    try:
        kind_byte = _PUNCH_KINDS[kind]
    except KeyError:
        raise PunchAuthError("unknown_type", "not a punch message type: %r" % (kind,)) from None
    nonce = bytes(nonce)
    if len(nonce) != _PUNCH_NONCE_LEN:
        raise PunchAuthError("bad_nonce", "nonce must be %d bytes" % _PUNCH_NONCE_LEN)
    body = _PUNCH_MAGIC + bytes([kind_byte]) + _b64_key(sender_pubkey_b64, "public key") + nonce
    return body + _punch_tag(secret, body)


def parse_punch(data, secret_lookup):
    """Authenticate and decode one punch datagram.

    ``secret_lookup`` maps the sender's raw 32-byte public key to the pair
    secret, or None when the sender is not a known peer. Raises
    PunchAuthError for anything not fully authenticated (short frame, wrong
    magic, unknown kind byte, unknown peer, tag mismatch — constant-time
    compared). Returns {"kind", "sender" (b64 str), "nonce" (bytes)}.
    """
    data = bytes(data)
    if len(data) != _PUNCH_LEN:
        raise PunchAuthError("short", "punch datagram must be %d bytes" % _PUNCH_LEN)
    if data[:4] != _PUNCH_MAGIC:
        raise PunchAuthError("bad_magic", "not a shomescale punch datagram")
    kind_byte = data[4]
    kind = _PUNCH_BY_KIND.get(kind_byte)
    if kind is None:
        raise PunchAuthError("unknown_type", "unknown punch message kind")
    sender = data[5:37]
    nonce = data[37:37 + _PUNCH_NONCE_LEN]
    tag = data[37 + _PUNCH_NONCE_LEN:]
    secret = secret_lookup(sender)
    if secret is None:
        raise PunchAuthError("unknown_peer", "punch from unauthenticated sender")
    if not hmac.compare_digest(tag, _punch_tag(secret, data[:5 + 32 + _PUNCH_NONCE_LEN])):
        raise PunchAuthError("bad_tag", "punch authentication failed")
    return {"kind": kind,
            "sender": base64.b64encode(sender).decode(),
            "nonce": nonce}
