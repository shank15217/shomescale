"""shomescale_ca — internal certificate authority for Serve (R2.8).

Design (kanban t_b31943e6b §11.1/§11.2, R2.8 card t_b654dff2):

* Ed25519 root CA, created by ``ca init`` (or lazily on first issuance).
  The CA private key lives ONLY on the cert-issuing node (the coordinator
  in the lab initial state) at 0600. Design §11.2 accepts that placement
  and names offline issuance as a later hardening step, not a prerequisite.
* Per-node TLS certificates: SAN ``<name>.<tailnet>.shomescale`` plus the
  short ``<name>.shomescale`` name, 30-day lifetime, auto-issued at
  enrollment (the registering client generates its OWN TLS keypair and
  sends only the public half — the server never sees a TLS private key)
  and auto-renewed by the client daemon at 2/3 lifetime.
* Cert pinning: clients trust the CA certificate (installed into their
  state dir at ``shomescale up`` time, TOFU-pinned), never individual node
  certs. Node cert rotation therefore needs no client-side trust churn.

Two trust anchors from day one (drift item D3, longtermlarry comment):
the OpenSSH user-certificate CA of R5.1 is a SEPARATE ``CertAuthority``
instance with its own key and files (``kind="ssh"``). TLS node certs and
SSH user certs have different lifetimes, principals and revocation
mechanics (a KRL is not a CRL); sharing one key would couple R5.1
revocation to mesh TLS. This card builds and wires only ``kind="tls"``;
``kind="ssh"`` is exercised by R5.1 (t_6fc75154).

Runtime is stdlib-only: a minimal DER/X.509 encoder below, signing via
shomescale_identity's Ed25519 (``cryptography`` backend when present,
RFC 8032 pure-Python fallback otherwise). OpenSSL >= 1.1.1 (any
CPython 3.10+ ssl module) verifies Ed25519 chains natively.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Optional, Tuple

import shared
from shomescale_identity import ed25519_pub_from_seed, ed25519_sign

CA_KIND_TLS = "tls"
CA_KIND_SSH = "ssh"
CA_KINDS = (CA_KIND_TLS, CA_KIND_SSH)

TAILNET_DEFAULT = "home"
NODE_CERT_DAYS = 30
CA_CERT_DAYS = 3650
# Renew when elapsed lifetime exceeds this fraction (Tailscale-style
# auto-renewal window; R2.8 card item 1).
RENEW_FRACTION = 2.0 / 3.0

_OID_ED25519 = (1, 3, 101, 112)
_OID_CN = (2, 5, 4, 3)
_OID_SAN = (2, 5, 29, 17)
_OID_BC = (2, 5, 29, 19)
_OID_KU = (2, 5, 29, 15)
_OID_SKI = (2, 5, 29, 14)
_OID_AKI = (2, 5, 29, 35)


# ---------------------------------------------------------------------------
# Minimal DER encoder (enough for X.509 v3 signing; parse is targeted)
# ---------------------------------------------------------------------------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _len(len(payload)) + payload


def der_seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def der_int(value: int) -> bytes:
    if value == 0:
        return _tlv(0x02, b"\x00")
    b = value.to_bytes((value.bit_length() + 8) // 8, "big")  # pad -> positive
    return _tlv(0x02, b)


def der_bool(v: bool) -> bytes:
    return _tlv(0x01, b"\xff" if v else b"\x00")


def der_null() -> bytes:
    return b"\x05\x00"


def der_octet(data: bytes) -> bytes:
    return _tlv(0x04, data)


def der_bitstring(data: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + data)


def _bitstring(bits: int, nbits: int) -> bytes:
    """BIT STRING with significant bits counted from the MSB."""
    nbytes = (nbits + 7) // 8
    unused = nbytes * 8 - nbits
    payload = bits.to_bytes(nbytes, "big")
    return _tlv(0x03, bytes([unused]) + payload)


def der_oid(parts) -> bytes:
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = []
        chunk.append(p & 0x7F)
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out.extend(reversed(chunk))
    return _tlv(0x06, bytes(out))


def der_utf8(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def der_ctx(num: int, payload: bytes, constructed: bool = True) -> bytes:
    return _tlv((0xA0 if constructed else 0x80) | num, payload)


def der_time(epoch: float) -> bytes:
    """UTCTime (<2050) / GeneralizedTime per RFC 5280 4.1.2.5.1."""
    tm = time.gmtime(epoch)
    if tm.tm_year < 2050:
        return _tlv(0x17, time.strftime("%y%m%d%H%M%SZ", tm).encode("ascii"))
    return _tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", tm).encode("ascii"))


def der_name(common_name: str) -> bytes:
    atv = der_seq(der_oid(_OID_CN), der_utf8(common_name))
    return der_seq(der_set(atv))


def _ext(oid, critical: bool, value: bytes) -> bytes:
    parts = [der_oid(oid)]
    if critical:
        parts.append(der_bool(True))
    parts.append(der_octet(value))
    return der_seq(*parts)


def _spki_ed25519(pub32: bytes) -> bytes:
    return der_seq(der_seq(der_oid(_OID_ED25519)), der_bitstring(pub32))


_ALG_ED25519 = der_seq(der_oid(_OID_ED25519))


def _sign_ca(ca_seed_b64: str, tbs: bytes) -> bytes:
    return base64.b64decode(ed25519_sign(ca_seed_b64, tbs))


def _build_cert(ca_seed_b64: str, subject_cn: str, pub32: bytes,
                issuer_cn: str, not_before: float, not_after: float,
                serial: int, ca: bool, sans_dns=()) -> bytes:
    validity = der_seq(der_time(not_before), der_time(not_after))
    # RFC 5280 4.2.1.1/4.2.1.2: SKI/AKI keyIdentifier is *defined* as
    # SHA-1 over the subjectPublicKeyInfo BIT STRING — not a security
    # digest, so usedforsecurity=False (R11-Q7 S324 triage).
    ski = der_octet(hashlib.sha1(der_bitstring(pub32),
                                 usedforsecurity=False).digest())
    # authorityKeyIdentifier (RFC 5280 4.2.1.1): keyIdentifier = SHA-1 of the
    # CA public-key BIT STRING — identical in shape to the SKI computation
    # above. OpenSSL 3.2+ REJECTS a cert chain where an issued cert lacks AKI
    # and the issuer has a SKI ("Missing Authority Key Identifier"), so every
    # cert we issue carries it; the self-signed CA cert carries it too (its
    # keyIdentifier is its own SKI, consistent per RFC 5280 4.2.1.1 note).
    ca_pub32 = ed25519_pub_from_seed(base64.b64decode(ca_seed_b64))
    key_id = hashlib.sha1(der_bitstring(ca_pub32),
                          usedforsecurity=False).digest()
    aki = der_seq(der_ctx(0, key_id, constructed=False))
    exts = [_ext(_OID_SKI, False, ski), _ext(_OID_AKI, False, aki)]
    if ca:
        # basicConstraints: CA:true, no pathLen constraint on purpose:
        # OpenSSL treats pathLen:0 + any intermediate as invalid; we never
        # issue intermediates anyway (only leaf certs from this root).
        exts.append(_ext(_OID_BC, True, der_seq(der_bool(True))))
        # bit order MSB-first: digitalSignature(0x80) keyCertSign(0x04)
        # cRLSign(0x02)
        ku = 0x80 | 0x04 | 0x02
        exts.append(_ext(_OID_KU, True, _bitstring(ku, 8)))
    else:
        exts.append(_ext(_OID_BC, True, der_seq()))
        ku = 0x80  # digitalSignature
        exts.append(_ext(_OID_KU, True, _bitstring(ku, 8)))
        if sans_dns:
            # GeneralName dNSName = context [2] PRIMITIVE (DER forbids the
            # constructed form for IA5String names; OpenSSL shows raw bytes
            # and later flags the extension invalid).
            names = b"".join(der_ctx(2, d.encode("ascii"), constructed=False)
                             for d in sans_dns)
            exts.append(_ext(_OID_SAN, False, der_seq(names)))
    tbs = der_seq(
        der_ctx(0, der_int(2)),          # version v3
        der_int(serial),
        _ALG_ED25519,                    # signature algorithm in TBS
        der_name(issuer_cn if ca_seed_b64 is not None else subject_cn),
        validity,
        der_name(subject_cn),
        _spki_ed25519(pub32),
        der_ctx(3, der_seq(*exts)),
    )
    sig = _sign_ca(ca_seed_b64, tbs)
    return der_seq(tbs, _ALG_ED25519, der_bitstring(sig))


def _parse_len(buf: bytes, i: int) -> Tuple[int, int]:
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    n = first & 0x7F
    total = int.from_bytes(buf[i:i + n], "big")
    return total, i + n


def _parse_tlv(buf: bytes, i: int) -> Tuple[int, int, int]:
    tag = buf[i]
    ln, j = _parse_len(buf, i + 1)
    return tag, j, ln


def parse_validity(cert_der: bytes) -> Tuple[float, float]:
    """Extract (notBefore, notAfter) epoch floats from a cert we issued.

    Targeted parser (cert SEQ -> child 0 = TBS SEQ -> element 4 = Validity);
    only our own encoder's output is ever fed here.
    """
    import calendar

    def children_of(buf, val, ln):
        out, i = [], val
        while i < val + ln:
            tag, v, l = _parse_tlv(buf, i)
            out.append((tag, v, l))
            i = v + l
        return out

    _ct, c_i, c_ln = _parse_tlv(cert_der, 0)          # certificate SEQ
    _tt, tbs_i, tbs_ln = children_of(cert_der, c_i, c_ln)[0]  # TBS
    validity_tag, v_i, v_ln = children_of(cert_der, tbs_i, tbs_ln)[4]
    assert validity_tag == 0x30
    out = []
    for ttag, tval, tln in children_of(cert_der, v_i, v_ln):
        raw = cert_der[tval:tval + tln].decode("ascii")
        fmt = "%y%m%d%H%M%SZ" if ttag == 0x17 else "%Y%m%d%H%M%SZ"
        out.append(calendar.timegm(time.strptime(raw, fmt)))
    assert len(out) == 2
    return out[0], out[1]


# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------

def pem_encode(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (
        label, "\n".join(lines), label)


def pem_decode(text: str, label: str) -> bytes:
    marker = "-----BEGIN %s-----" % label
    if marker not in text:
        raise ValueError("no %s PEM block" % label)
    body = text.split(marker, 1)[1].split("-----END", 1)[0]
    return base64.b64decode("".join(body.split()))


def pkcs8_ed25519_key_pem(seed: bytes) -> str:
    """PKCS#8 PrivateKeyInfo for Ed25519 (what ssl.load_privatekey expects)."""
    inner = der_octet(_tlv(0x04, seed))
    return pem_encode("PRIVATE KEY",
                      der_seq(der_int(0), der_seq(der_oid(_OID_ED25519)), inner))


# ---------------------------------------------------------------------------
# CertAuthority
# ---------------------------------------------------------------------------

def _files(kind: str) -> Tuple[str, str]:
    if kind == CA_KIND_TLS:
        return "ca.key.json", "ca.crt"
    if kind == CA_KIND_SSH:
        return "ca_ssh.key.json", "ca_ssh.crt"
    raise ValueError("unknown CA kind %r" % (kind,))


def node_subject(name: str, tailnet: str) -> str:
    return "%s.%s.shomescale" % (name, tailnet)


class CertAuthority:
    """One trust anchor (kind='tls' or 'ssh'); two-key policy by design.

    Key file (0600): {"seed": b64, "created_at": epoch, "tailnet": str}.
    Cert file: PEM, world-readable — it is public material installed on
    every node (the thing clients pin).
    """

    def __init__(self, base_dir: str, tailnet: str = TAILNET_DEFAULT,
                 kind: str = CA_KIND_TLS):
        if kind not in CA_KINDS:
            raise ValueError("unknown CA kind %r" % (kind,))
        self.kind = kind
        self.tailnet = tailnet or TAILNET_DEFAULT
        key_name, crt_name = _files(kind)
        self.key_file = os.path.join(base_dir, key_name)
        self.cert_file = os.path.join(base_dir, crt_name)
        self._seed: Optional[str] = None
        # R8-P0A: per-instance lock closing the first-issuance race. Two
        # concurrent ca_issue/registration paths on a fresh coordinator
        # could both pass the `initialized` check, generate two seeds and
        # interleave writes: key file holds seed B while the cert (and the
        # returned PEM / client pin) came from seed A - a CA whose key
        # and certificate mismatch. init() is now serialized per instance
        # (server._ca_for caches one instance per (dir, kind)) with a
        # double-check, and the cert file lands atomically.
        self._init_lock = threading.Lock()
        if os.path.exists(self.key_file):
            with open(self.key_file) as f:
                self._seed = json.load(f).get("seed")

    # -- lifecycle ----------------------------------------------------------

    @property
    def initialized(self) -> bool:
        return bool(self._seed) and os.path.exists(self.cert_file)

    def init(self) -> str:
        """Create the CA (idempotent, thread-safe). Returns the CA cert PEM."""
        if self.initialized:
            return self.ca_cert_pem()
        with self._init_lock:
            # Double-check under the lock: a sibling issuance path may have
            # completed the init while we waited (R8-P0A first-issuance race
            # - without this, two seeds are generated and key/cert mismatch).
            if self.initialized:
                return self.ca_cert_pem()
            os.makedirs(os.path.dirname(self.key_file) or ".", exist_ok=True)
            seed = secrets.token_bytes(32)
            seed_b64 = base64.b64encode(seed).decode()
            pub = ed25519_pub_from_seed(seed)
            cn = "Shomescale %s CA (%s)" % (self.kind, self.tailnet)
            now = time.time()
            der = _build_cert(seed_b64, cn, pub, cn, now - 60,
                              now + CA_CERT_DAYS * 86400,
                              serial=secrets.randbits(63) | 1, ca=True)
            shared.write_private_json(self.key_file,
                                      {"seed": seed_b64, "created_at": now,
                                       "tailnet": self.tailnet})
            pem = pem_encode("CERTIFICATE", der)
            # Atomic cert publish (temp + replace): a reader racing init()
            # sees either no cert or the COMPLETE cert matching the key
            # file written above - never a truncated PEM.
            tmp = self.cert_file + ".tmp"
            with open(tmp, "w") as f:
                f.write(pem)
            os.replace(tmp, self.cert_file)
            os.chmod(self.cert_file, 0o644)
            self._seed = seed_b64
            return pem

    def ensure_init(self) -> None:
        if not self.initialized:
            self.init()

    def ca_cert_pem(self) -> str:
        with open(self.cert_file) as f:
            return f.read()

    # -- issuance -------------------------------------------------------------

    def issue(self, name: str, tls_pub_b64: str,
              days: int = NODE_CERT_DAYS) -> dict:
        """Sign a node TLS cert for SAN <name>.<tailnet>.shomescale.

        ``tls_pub_b64`` is the NODE's Ed25519 public key (32 raw bytes,
        standard base64) — the node generated the private half itself; the
        CA never sees it.
        """
        if not self.initialized or self._seed is None:
            raise RuntimeError("CA not initialized; run ca init")
        pub = base64.b64decode(tls_pub_b64)
        if len(pub) != 32:
            raise ValueError("tls_pub must decode to 32 bytes")
        subject = node_subject(name, self.tailnet)
        now = time.time()
        der = _build_cert(self._seed, subject, pub,
                          "Shomescale %s CA (%s)" % (self.kind, self.tailnet),
                          now - 60, now + days * 86400,
                          serial=secrets.randbits(63) | 1, ca=False,
                          sans_dns=[subject, "%s.shomescale" % name])
        return {
            "cert_pem": pem_encode("CERTIFICATE", der),
            "subject": subject,
            "not_before": now - 60,
            "not_after": now + days * 86400,
            "ca_fingerprint": hashlib.sha256(
                pem_decode(self.ca_cert_pem(), "CERTIFICATE")).hexdigest(),
        }

    @staticmethod
    def needs_renewal(not_before: float, not_after: float,
                      now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        total = not_after - not_before
        if total <= 0:
            return True
        return (now - not_before) / total >= RENEW_FRACTION


# ---------------------------------------------------------------------------
# SshCaAuthority — R5.1 OpenSSH user-certificate authority
# ---------------------------------------------------------------------------

SSH_CA_ACTIVE = "ca_ssh_active"
SSH_CA_STANDBY = "ca_ssh_standby"
# source-address = the WHOLE mesh CIDR, not the requester IP: under S2 SNAT
# / S3 exit-node forwarding sshd sees the ROUTER's address (R5 D3); the
# identity binding is the R2.2 device signature, not the source IP.
# R10-M1: SSH source-address pin covers the ALLOCATION range the store can
# hand out (shared.MESH_ALLOCATION_CIDR), not the full security space.
SSH_MESH_CIDR = shared.MESH_ALLOCATION_CIDR
SSH_CERT_DEFAULT_TTL = 300      # 5 minutes (R5 card D6)
SSH_CERT_WIRE_MAX_TTL = 3600    # wire-level sanity bound; rule maxTTL is tighter


class SshCaError(RuntimeError):
    """ssh-keygen invocation failed or input material was rejected."""


class SshCaAuthority:
    """OpenSSH user-certificate CA: two ed25519 keys, monotonic serials.

    Deliberately NOT a CertAuthority instance: that class is the hand-rolled
    X.509 root (R2.8). This one shells out to ssh-keygen — the only
    implementation of the OpenSSH certificate wire format worth trusting —
    and keeps its keys fully separate (D1: a KRL is not a CRL; SSH
    revocation churn must never touch mesh TLS).

    Layout (base_dir = coordinator state dir; private keys 0600):
      ca_ssh_active[.pub]    the signing key
      ca_ssh_standby[.pub]   rotation-overlap key: trusted by every host
                             from day one, signs nothing until activated
                             by a rotation (Q2 owns the cutover)
      ssh_serial.json        flock'd monotonic serial counter (never 0)

    The certificate profile is FIXED by the R5 card and is asserted by
    tests field-by-field — do not "improve" the option list.
    """

    def __init__(self, base_dir: str, tailnet: str = TAILNET_DEFAULT):
        self.base_dir = base_dir
        self.tailnet = tailnet or TAILNET_DEFAULT
        self.active_key = os.path.join(base_dir, SSH_CA_ACTIVE)
        self.standby_key = os.path.join(base_dir, SSH_CA_STANDBY)
        self.serial_file = os.path.join(base_dir, "ssh_serial.json")

    # -- lifecycle ----------------------------------------------------------

    @property
    def initialized(self) -> bool:
        return (os.path.exists(self.active_key)
                and os.path.exists(self.active_key + ".pub"))

    def init(self) -> dict:
        """Create BOTH CA keys (idempotent, never overwrites). Returns the
        two authorized_keys-format public lines hosts must trust."""
        os.makedirs(self.base_dir, exist_ok=True)
        for path in (self.active_key, self.standby_key):
            if os.path.exists(path):
                continue
            proc = shared.run_tool(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path,
                 "-C", "shomescale-ssh-ca@%s" % self.tailnet],
                timeout=shared.TOOL_TIMEOUT_DEFAULT,
                stdin=subprocess.DEVNULL, capture_output=True, text=True)
            if proc.returncode != 0:
                raise SshCaError("ssh-keygen keygen failed: %s"
                                 % proc.stderr.strip())
            os.chmod(path, 0o600)
            os.chmod(path + ".pub", 0o644)
        return {"active_pub": self.pub_line(self.active_key),
                "standby_pub": self.pub_line(self.standby_key)}

    def ensure_init(self) -> None:
        if not self.initialized:
            self.init()

    @staticmethod
    def pub_line(key_path: str) -> str:
        with open(key_path + ".pub") as f:
            return f.read().strip()

    def pub_lines(self) -> list:
        """Public lines hosts install (TrustedUserCAKeys covers both)."""
        return [self.pub_line(self.active_key),
                self.pub_line(self.standby_key)]

    # -- serials --------------------------------------------------------------

    def _next_serial(self) -> int:
        """flock-serialised monotonic counter. Serial 0 means 'no serial'
        in OpenSSH certs (revocation would fall back to key-ID), so the
        counter starts at 1 and never returns 0."""
        fd = os.open(self.serial_file, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            raw = b""
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                raw += chunk
            state = {}
            if raw.strip():
                try:
                    state = json.loads(raw)
                except ValueError:
                    state = {}
            serial = int(state.get("serial", 0)) + 1
            if serial < 1:
                serial = 1
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps({"serial": serial}).encode())
            os.fsync(fd)
            return serial
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # -- signing ---------------------------------------------------------------

    @staticmethod
    def _fmt_v_time(epoch: float) -> str:
        # Absolute UTC stamps, never relative: the ssh-keygen process and
        # the audit record must state the SAME validity window regardless
        # of sub-second drift between the two (the audit is written BEFORE
        # signing; a relative -V would let them disagree).
        return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(epoch))

    @staticmethod
    def validate_user_pub(user_pub_line: str) -> str:
        """Accept exactly one ssh-ed25519 public key line (optional
        comment). Rejects certificates (no cert-chaining through the CA)
        and every other key type (Ed25519 only, R5 D1)."""
        parts = (user_pub_line or "").split()
        if len(parts) < 2 or parts[0] != "ssh-ed25519":
            raise SshCaError("user_pub must be a plain ssh-ed25519 public "
                             "key line")
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except Exception:
            raise SshCaError("user_pub base64 is invalid") from None
        # wire format: string "ssh-ed25519" + string 32-byte key, where a
        # "string" is a 4-byte length followed by its bytes (total 51).
        want = (len("ssh-ed25519").to_bytes(4, "big") + b"ssh-ed25519"
                + (32).to_bytes(4, "big"))
        if not blob.startswith(want) or len(blob) != len(want) + 32:
            raise SshCaError("user_pub key blob is not a bare ed25519 key")
        return " ".join(parts[:2])

    def sign_user_cert(self, device_id: str, principal: str,
                       user_pub_line: str, ttl_s: int,
                       not_before_s: int = 60,
                       now: Optional[float] = None) -> dict:
        """Mint the R5 certificate. This is the ONLY signing entry point;
        the issuance path (shomescale_sshcert) is its only caller."""
        if not self.initialized:
            raise SshCaError("SSH CA not initialized; run `server ca "
                             "ssh-init`")
        pub = self.validate_user_pub(user_pub_line)
        if not device_id or any(c in device_id for c in ("\n", "\r", " ",
                                                         '"', "\\")):
            raise SshCaError("device_id is not safe for a certificate key-id")
        if not ttl_s or int(ttl_s) <= 0 or int(ttl_s) > SSH_CERT_WIRE_MAX_TTL:
            raise SshCaError("ttl_s must be in 1..%d (rule caps are tighter)"
                             % SSH_CERT_WIRE_MAX_TTL)
        now = time.time() if now is None else now
        not_before = now - not_before_s
        not_after = now + int(ttl_s)
        serial = self._next_serial()
        key_id = "dev_%s" % device_id
        v_window = "%s:%s" % (self._fmt_v_time(not_before),
                              self._fmt_v_time(not_after))
        tmp = tempfile.mkdtemp(prefix="shome-sshcert-")
        try:
            pub_path = os.path.join(tmp, "user.pub")
            with open(pub_path, "w") as f:
                f.write(pub + "\n")
            os.chmod(pub_path, 0o600)
            proc = shared.run_tool(
                ["ssh-keygen", "-q", "-s", self.active_key,
                 "-I", key_id, "-n", principal,
                 "-V", v_window, "-z", str(serial),
                 "-O", "clear", "-O", "permit-pty",
                 "-O", "no-agent-forwarding", "-O", "no-port-forwarding",
                 "-O", "no-x11-forwarding", "-O", "no-user-rc",
                 "-O", "source-address=" + SSH_MESH_CIDR,
                 pub_path],
                timeout=shared.TOOL_TIMEOUT_DEFAULT,
                stdin=subprocess.DEVNULL, capture_output=True, text=True)
            if proc.returncode != 0:
                raise SshCaError("ssh-keygen signing failed: %s"
                                 % proc.stderr.strip())
            with open(pub_path.replace(".pub", "-cert.pub")) as f:
                cert = f.read().strip()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return {"cert": cert, "key_id": key_id, "serial": serial,
                "not_before": not_before, "not_after": not_after}
