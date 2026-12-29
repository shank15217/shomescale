"""shomescale shared constants.

Used by both server and client modules.
"""

import ipaddress as _ipaddress
import os
import re as _re

# ---------------------------------------------------------------------------
# Release identity (P9: shomescale --version, update downgrade guard)
# ---------------------------------------------------------------------------
VERSION = "0.1.0"

# Lowest release that ships `shomescale update` itself. A downgrade target
# below this can never run update afterwards, so the guard must refuse it.
UPDATE_MIN_VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
INTERNAL_NETWORK = "100.64.0.0"
INTERNAL_NETMASK = 24

# ---------------------------------------------------------------------------
# Reserved mesh addresses (ADR-0014)
# ---------------------------------------------------------------------------
# Allocator-owned register: the IP allocator (JSON store + Postgres
# ip_leases) must NEVER hand out an address listed here. The exclusion is
# unconditional and the register is DATA — adding a reserved address means
# appending an entry, never special-casing it inside the allocation code.
#   100.64.0.100 — device-local stub resolver placed by P4 on every
#                  node; handing it out would collide with the resolver
#                  on every device that runs P4.
RESERVED_MESH_IPS = (
    "100.64.0.100",
)

# The device-local stub surface (P4): stub resolver + settings UI served
# by EVERY node at the register's first address. The address is placed
# /32 on loopback — it is deliberately NOT the node's mesh address and
# is never programmed as a route off-host (docs/QUAD100-STUB.md).
STUB_ADDRESS = RESERVED_MESH_IPS[0]
STUB_UI_PORT = 41555         # per-device settings UI (device-local only)

# ---------------------------------------------------------------------------
# Server ports
# ---------------------------------------------------------------------------
DEFAULT_PORT = 10000       # TCP coordination
DEFAULT_DNS_PORT = 53      # DNS (requires setcap or root)
DEFAULT_WEB_HOST = "127.0.0.1"  # Dashboard binds loopback by default
DEFAULT_WEB_PORT = 8080    # Web dashboard
WEB_TOKEN_ENV_VAR = "SHOMESCALE_WEB_TOKEN"  # Dashboard access token (public binds)

# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------
HEARTBEAT_INTERVAL = 30         # seconds between heartbeats
PEER_CHECK_INTERVAL = 60        # seconds between peer list checks
RECONNECT_BASE_DELAY = 5        # seconds, base for exponential backoff
RECONNECT_MAX_DELAY = 120       # seconds, max reconnect delay
HEARTBEAT_TIMEOUT = 60          # server: seconds before peer considered offline
CHECK_INTERVAL = 30             # server: seconds between timeout checks
# R2.4 ephemeral nodes (S6): auto-removed this long after their LAST hello.
# Tailscale's band is 30-60 minutes; 45 min sits mid-band.
EPHEMERAL_TTL_SECONDS = 2700
SOCKET_TIMEOUT = 15             # server: per-connection read/write deadline (seconds)
MAX_CONCURRENT_CLIENTS = 64     # server: hard cap on simultaneously handled connections

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
DNS_DOMAIN = "shomescale"       # .shomescale TLD
DNS_TTL = 300                   # TTL (s) for positive A/AAAA answers
DNS_NEGATIVE_TTL = 30           # SOA minimum: how long resolvers may negative-cache
DNS_RECORD_RETENTION = 86400    # keep records for known peers this long after last_seen
DNS_MAX_UDP_SIZE = 1232         # EDNS0 UDP buffer advertised by the server

# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------
WG_INTERFACE = "wg0"
WG_CONF_MODE = 0o600

# ---------------------------------------------------------------------------
# Admin authorization
# ---------------------------------------------------------------------------
# Admin auth is scoped credentials (AdminEngine, `server admin create`).
# The legacy SHOMESCALE_ADMIN_TOKEN shared-secret path was REMOVED during the
# security-train integration (P0-3); only the id/secret env hints below are
# used by the revoke/unrevoke CLI.
ADMIN_ID_ENV = "SHOMESCALE_ADMIN_ID"
ADMIN_SECRET_ENV = "SHOMESCALE_ADMIN_SECRET"

# ---------------------------------------------------------------------------
# TLS server identity (R2.1)
# ---------------------------------------------------------------------------
# sha256 fingerprint pin of the coordination-plane server certificate.
# Clients persist it in config.json at register time (TOFU-on-first-
# register); admin CLIs can supply it through this env var.
SERVER_FINGERPRINT_ENV = "SHOMESCALE_SERVER_FINGERPRINT"

# ---------------------------------------------------------------------------
# Files (overwritten in main() with absolute paths)
# ---------------------------------------------------------------------------
SCRIPT_DIR = "./"

# ---------------------------------------------------------------------------
# Input validation (P0-B: register/hello wg0.conf injection defence)
#
# Pure, exception-free validators. A peer-controlled string must pass ONE of
# these before it may be stored or emitted into a WireGuard config. The
# regexes are ``\\Z``-anchored (not ``$``!) so a trailing newline can never
# split a wg-quick directive line (PreUp/PreDown run as root).
# ---------------------------------------------------------------------------
PEER_NAME_MAX_LEN = 64
# First character must be alphanumeric: blocks dot-leading names ("..hidden")
# that would produce broken DNS labels, and leading '-' that could be
# misread as a CLI flag by shell tooling.
_PEER_NAME_RE = _re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,%d}\Z"
                            % (PEER_NAME_MAX_LEN - 1))
_PORT_RE = _re.compile(r"[0-9]{1,5}\Z")
_IPV4_RE = _re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}\Z")


def validate_port(port):
    """Strictly parse a peer-reported port. Returns int or None.

    Accepts an int (not bool) or an all-digits string. Rejects floats,
    signs/whitespace/newlines, 0 and >65535.
    """
    if isinstance(port, bool):
        return None
    if isinstance(port, int):
        value = port
    elif isinstance(port, str) and _PORT_RE.match(port):
        value = int(port)
    else:
        return None
    if 1 <= value <= 65535:
        return value
    return None


def validate_peer_name(name):
    """Return the name unchanged if valid, else None.

    Charset [A-Za-z0-9._-], length 1..64, first character alphanumeric.
    """
    if isinstance(name, str) and _PEER_NAME_RE.match(name):
        return name
    return None


def canonical_ipv4_endpoint(value):
    """Strictly parse an ``IPv4:port`` endpoint string.

    Returns the canonical ``a.b.c.d:port`` or None. Rejects hostnames,
    IPv6, CIDR suffixes, whitespace and CR/LF — anything that could forge
    an extra wg-quick directive line downstream.
    """
    if not isinstance(value, str):
        return None
    host, sep, port_text = value.rpartition(":")
    if not sep:
        return None
    port = validate_port(port_text)
    if port is None or not _IPV4_RE.match(host):
        return None
    try:
        addr = _ipaddress.IPv4Address(host)
    except ValueError:
        return None
    return "%s:%d" % (addr, port)


# ---------------------------------------------------------------------------
# Secret-file persistence helper
# ---------------------------------------------------------------------------
def write_private_json(path, data):
    """Atomically persist `data` as JSON at `path`, owner-readable only.

    The temp file is created with O_CREAT|O_WRONLY|O_EXCL and mode 0600,
    so it is NEVER momentarily world-readable: the classic
    "write(open(path,'w')) then chmod" pattern exposes the secret for the
    whole write window (and to any reader racing the chmod). Because the
    fd is opened 0600 from the start, the renamed file is 0600 with no
    chmod needed at all.

    O_EXCL also refuses to follow a pre-planted symlink or clobber an
    attacker-created .tmp (classic TOCTOU on predictable temp names); a
    stale .tmp from a crashed run is removed and retried once.
    """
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
    try:
        with os.fdopen(fd, "w") as f:
            import json as _json  # local: shared.py stays stdlib-lean
            _json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

