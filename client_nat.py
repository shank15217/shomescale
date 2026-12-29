"""shomescale client: NAT classification + observer-beacon definitions (S4).

Two jobs, and *only* two (design §4.4):

1. **STUN for classification, never for endpoint discovery.** RFC 5389
   binding requests from one ephemeral socket to >= 2 independent
   responders. Same mapped ``ip:port`` from both => endpoint-independent
   mapping (EIM, traversal viable); different => endpoint-dependent (EDM,
   go to relay). This socket is *not* the tunnel socket — kernel WireGuard
   owns its UDP socket and exposes nothing to userspace, so a mapping
   learned here describes a different mapping than the tunnel's. That is
   fine because we only use it to *label the NAT*, not to punch.

2. **The observer-beacon peer definition.** The actual public tuple of the
   tunnel socket is discovered by the relay listening passively on
   :3478 while WireGuard itself emits handshake initiations at a fixed
   beacon public key whose private half nobody holds (``BEACON_PUBKEY``).
   Those initiation datagrams come out of the *tunnel socket*, so the
   source tuple the relay sees IS the tunnel's NAT mapping (design §4.4.2).

No third-party dependencies; message encode/parse implemented here.
"""

import base64
import hashlib
import logging
import os
import re
import socket
import struct

import shared

logger = logging.getLogger("shomescale-nat")

# ---------------------------------------------------------------------------
# Observer beacon (design §4.4.2 — inherited decision, do not re-decide)
# ---------------------------------------------------------------------------

# Fixed beacon public key. Deterministic derivation, no private half held by
# anyone: base64(sha256("shomescale-observer-beacon-v1")). The relay never
# replies to the beacon, so no handshake can complete regardless.
BEACON_SEED = "shomescale-observer-beacon-v1"
BEACON_PUBKEY = base64.b64encode(hashlib.sha256(BEACON_SEED.encode()).digest()).decode()

BEACON_MESH_IP = "100.64.0.254"        # reserved; never allocated (see store)
BEACON_ALLOWED_IPS = "100.64.0.254/32"
BEACON_PORT = 3478                      # RFC 5389's port, reused for the beacon
BEACON_KEEPALIVE = 25                   # seconds; NAT UDP idle ~30 s

# How long after the last observed beacon initiation the tuple is trusted.
# 25 s keepalive => .254/32 beacons every 25 s; 4x interval + margin.
OBSERVED_TTL = 100.0


def beacon_endpoint_for(server_host, port=BEACON_PORT):
    """Render the beacon Endpoint value for a client config."""
    return "%s:%d" % (server_host, port)


# Beacon Endpoint accepts IPv4:port OR a strict hostname:port (wg-quick
# resolves hostnames, and relays are commonly named). Nothing else: any
# character that could forge an extra wg-quick line (CR/LF/NUL, quotes,
# spaces, shell metacharacters) is refused.
_BEACON_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


def canonical_beacon_endpoint(value):
    """Canonicalise a beacon Endpoint, or None if it cannot be safe.

    IPv4:port goes through shared.canonical_ipv4_endpoint (same strict
    parse as every other endpoint field); hostname:port is accepted only
    in the strict charset above. Used at BOTH the config trust boundary
    (client_daemon) and conf emission (client_wireguard.beacon_conf).
    """
    canon = shared.canonical_ipv4_endpoint(value)
    if canon is not None:
        return canon
    if isinstance(value, str):
        host, sep, port_text = value.rpartition(":")
        port = shared.validate_port(port_text) if sep else None
        if port is not None and _BEACON_HOSTNAME_RE.match(host):
            return "%s:%d" % (host, port)
    return None


# ---------------------------------------------------------------------------
# NAT type labels (distributed to peers as ``nat_type``)
# ---------------------------------------------------------------------------

NAT_EIM = "eim"          # endpoint-independent mapping — traversal viable
NAT_EDM = "edm"          # endpoint-dependent — relay instead
NAT_NONE = "no_nat"      # mapped address == our own address (direct, hairpin)
NAT_UNKNOWN = "unknown"  # not enough responders answered — treat as NOT eim

NAT_TYPES = (NAT_EIM, NAT_EDM, NAT_NONE, NAT_UNKNOWN)


# ---------------------------------------------------------------------------
# RFC 5389 binding request / response
# ---------------------------------------------------------------------------

STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020

_ADDR_FAMILIES = {0x01: socket.AF_INET, 0x02: socket.AF_INET6}


def build_binding_request(transaction_id=None):
    """Return ``(bytes, transaction_id)`` for a STUN Binding Request.

    Layout: 20-byte header (type, length=0, magic cookie, 96-bit tid).
    No credentials — classification only, unauthenticated by design.
    """
    if transaction_id is None:
        transaction_id = os.urandom(12)  # 96-bit RFC 5389 transaction id
    header = struct.pack("!HHI", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE)
    return header + transaction_id, transaction_id


def _monotonic():
    import time
    return time.monotonic()


def parse_mapped_address(data):
    """Parse a full STUN message; return ``"ip:port"`` or None.

    Accepts ``XOR-MAPPED-ADDRESS`` (RFC 5389, preferred) and legacy
    ``MAPPED-ADDRESS`` (RFC 3489, no cookie xor). Validates the message
    type, magic cookie, and length; anything malformed yields None so a
    classifier never mislabels a NAT because a responder was weird.
    """
    try:
        if len(data) < 20:
            return None
        msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
        if msg_type != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE:
            return None
        if len(data) < 20 + msg_len:
            return None
        tid = data[8:20]
        result = None
        pos = 20
        end = 20 + msg_len
        while pos + 4 <= end:
            attr_type, attr_len = struct.unpack("!HH", data[pos:pos + 4])
            value = data[pos + 4:pos + 4 + attr_len]
            if attr_type == ATTR_XOR_MAPPED_ADDRESS and len(value) >= 8:
                fam = value[1]
                raw_port, = struct.unpack("!H", value[2:4])
                port = raw_port ^ STUN_MAGIC_COOKIE >> 16
                if fam == 0x01 and attr_len >= 8:
                    raw_ip = struct.unpack("!I", value[4:8])[0]
                    ip = socket.inet_ntoa(struct.pack("!I", raw_ip ^ STUN_MAGIC_COOKIE))
                    return "%s:%d" % (ip, port)
                if fam == 0x02 and attr_len >= 20:
                    # XOR key = magic cookie || transaction id (§15.2)
                    raw = bytearray(value[4:20])
                    key = struct.pack("!I", STUN_MAGIC_COOKIE) + tid
                    for i in range(16):
                        raw[i] ^= key[i]
                    ip = socket.inet_ntop(socket.AF_INET6, bytes(raw))
                    return "[%s]:%d" % (ip, port)
                return None
            if attr_type == ATTR_MAPPED_ADDRESS and result is None and len(value) >= 8:
                fam = value[1]
                raw_port, = struct.unpack("!H", value[2:4])
                if fam == 0x01 and attr_len >= 8:
                    ip = socket.inet_ntoa(value[4:8])
                    result = "%s:%d" % (ip, raw_port)
            pos += 4 + attr_len + (attr_len % 4)
        return result
    except (struct.error, IndexError, ValueError, OSError):
        return None


def stun_query(host, port=BEACON_PORT, timeout=2.0, sock=None):
    """One binding query; return the mapped ``"ip:port"`` the responder saw,
    or None. If ``sock`` is given it is reused (classification must use ONE
    ephemeral socket across responders — per-socket mappings differ)."""
    own = sock is None
    if own:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
    try:
        for _attempt in range(2):  # one retransmit, STUN-style
            packet, _tid = build_binding_request()
            sock.sendto(packet, (host, port))
            deadline = _monotonic() + timeout
            while True:
                remaining = deadline - _monotonic()
                if remaining <= 0:
                    break
                try:
                    sock.settimeout(remaining)
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    break
                mapped = parse_mapped_address(data)
                if mapped is not None:
                    return mapped
                # ignore non-STUN cruft on the socket, keep draining
        return None
    except OSError:
        return None
    finally:
        if own:
            sock.close()


def _split_target(target, default_port):
    """``"host"`` | ``"host:port"`` | ``("host", port)`` -> (host, port)."""
    if isinstance(target, (tuple, list)):
        return target[0], int(target[1])
    host, sep, pstr = str(target).rpartition(":")
    if sep and pstr.isdigit():
        return host, int(pstr)
    return str(target), int(default_port)


def classify_nat(responders, port=BEACON_PORT, timeout=2.0,
                 local_ip=None, sock=None):
    """Classify the NAT in front of this socket against ``responders``.

    Returns ``(nat_type, evidence)`` where evidence records the mapped
    address each responder saw. Rules (design §4.4.3):

    - mapped address == our own source address (``local_ip`` or the socket's
      chosen source)  => ``no_nat``
    - every responder sees the same mapped ``ip:port`` and >= 2 answered
      => ``eim``
    - any two responders see different mapped addresses               => ``edm``
    - fewer than 2 responders answered                                => ``unknown``
      (deliberately NOT treated as eim — observed-direct requires eim)
    """
    answers = {}
    own = sock is None
    if own:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for target in (responders or [])[:4]:
            host, prt = _split_target(target, port)
            mapped = stun_query(host, prt, timeout=timeout, sock=sock)
            if mapped:
                answers[str(target)] = mapped
        source_ip = local_ip
        if source_ip is None:
            try:
                source_ip = sock.getsockname()[0]
            except OSError:
                source_ip = None
    finally:
        if own:
            sock.close()

    evidence = {"responded": answers, "source_ip": source_ip}

    if not answers:
        evidence["reason"] = "no responder answered"
        return NAT_UNKNOWN, evidence

    mapped_ips = {a.rsplit(":", 1)[0] for a in answers.values()}

    if source_ip and mapped_ips == {source_ip}:
        evidence["reason"] = "mapped address equals source address (no NAT in path)"
        return NAT_NONE, evidence

    if len(answers) < 2:
        evidence["reason"] = "only %d responder answered; cannot distinguish EIM from EDM" % len(answers)
        return NAT_UNKNOWN, evidence

    if len(set(answers.values())) == 1:
        evidence["reason"] = "same mapped address from %d independent responders" % len(answers)
        return NAT_EIM, evidence

    evidence["reason"] = "responders saw different mapped addresses: %s" % sorted(answers.values())
    return NAT_EDM, evidence


# ---------------------------------------------------------------------------
# netcheck-equivalent report (S4c / R1 D6) — façade
# ---------------------------------------------------------------------------

def netcheck(**kwargs):
    """netcheck-shaped report over this module's classifier.

    The struct and probes live in ``shomescale_netcheck`` (kept out of
    this hot module); imported lazily to avoid an import cycle. The
    report is a DIAGNOSTIC SELF-REPORT: recorded by the control plane,
    never consumed by path selection (R1 D6).
    """
    import shomescale_netcheck
    return shomescale_netcheck.netcheck(**kwargs)
