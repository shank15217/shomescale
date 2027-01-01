"""shomescale shared constants.

Used by both server and client modules.
"""

import ipaddress as _ipaddress
import math
import os
import re as _re
import tempfile as _tempfile

# ---------------------------------------------------------------------------
# Release identity (P9: shomescale --version, update downgrade guard)
# ---------------------------------------------------------------------------
VERSION = "1.0.0"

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
# THE atomic writer (R11-Q4) — single implementation for every durable,
# secret-safe file write in the codebase.
#
# Before R11-Q4 four divergent implementations existed (audit t_5afb1831
# §3.4): two fsynced the containing directory and two did not; the
# credential store used O_TRUNC on a predictable ".tmp" with no fsync at
# all. New code MUST go through this helper; tests/test_atomic_write_policy.py
# gates delegation and crash-proof semantics on it (G7 authoritative).
#
# Guarantees:
#   * temp file is created by tempfile.mkstemp — unpredictable name,
#     O_EXCL semantics, 0600 from the first byte (never momentarily
#     world-readable, never follows a pre-planted symlink or clobbers an
#     attacker-created predictable ".tmp");
#   * contents are fsynced BEFORE the publish;
#   * the mode is applied to the temp BEFORE the rename (never after);
#   * the rename is a single os.replace (destination is never truncated);
#   * with fsync_dir=True the containing directory is fsynced after the
#     rename, so the rename itself survives a power cut;
#   * with rotate=N the previous file is chained to .bak1..bakN first
#     (shomescale_state rotation semantics);
#   * on any failure the temp is removed and the exception re-raised —
#     the destination is left holding the previous good content.
# ---------------------------------------------------------------------------
def _fsync_dirname(dirname):
    """fsync a directory so renames/creations inside it are durable."""
    try:
        fd = os.open(dirname, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _rotate_backups(path, keep):
    """path->.bak1, .bak{i}->.bak{i+1}; anything beyond ``keep`` dies.

    No-op when ``path`` does not exist (never shift an existing chain for
    a first write — shomescale_state semantics).
    """
    if not os.path.exists(path):
        return
    newest = path + ".bak%d" % keep
    if os.path.exists(newest):
        try:
            os.remove(newest)
        except OSError:
            pass
    for i in range(keep - 1, 0, -1):
        src = path + ".bak%d" % i
        if os.path.exists(src):
            os.replace(src, path + ".bak%d" % (i + 1))
    if os.path.exists(path):
        os.replace(path, path + ".bak1")


def atomic_write(path, data, mode=0o600, fsync_dir=True, rotate=None):
    """Atomically and durably write ``data`` (str or bytes) to ``path``.

    See the block comment above for the full guarantee list. ``mode``
    defaults to 0600 (owner-only) and is applied before the rename;
    ``fsync_dir=True`` (default) also fsyncs the containing directory;
    ``rotate=N`` keeps N ``.bak`` generations before publishing.
    """
    if isinstance(data, str):
        payload = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        payload = bytes(data)
    else:
        raise TypeError("atomic_write needs str/bytes, got %s"
                        % type(data).__name__)
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = _tempfile.mkstemp(dir=d,
                                prefix=".tmp-" + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if rotate:
            _rotate_backups(path, rotate)
        os.replace(tmp, path)
        if fsync_dir:
            _fsync_dirname(d)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(path, obj, mode=0o600, fsync_dir=True, rotate=None,
                      indent=2, sort_keys=False):
    """JSON convenience over :func:`atomic_write` (same guarantees)."""
    import json as _json  # local: shared.py stays stdlib-lean
    atomic_write(path, _json.dumps(obj, indent=indent, sort_keys=sort_keys),
                 mode=mode, fsync_dir=fsync_dir, rotate=rotate)


# ---------------------------------------------------------------------------
# Secret-file persistence helper
# ---------------------------------------------------------------------------
def write_private_json(path, data):
    """Atomically persist `data` as JSON at `path`, owner-readable only.

    R11-Q4: this is now a thin alias for :func:`atomic_write_json` — the
    single shared writer. Same discipline as before (0600 from the first
    byte, unpredictable temp name, fsync before publish) plus the
    directory fsync the old copy was missing, so peer/identity state files
    are as crash-proof as state.json.
    """
    atomic_write_json(path, data)


# ---------------------------------------------------------------------------
# R7-T4: telemetry self-report schema (optional `telemetry` in `hello`)
# ---------------------------------------------------------------------------
#
# A client MAY attach a diagnostic self-report to its authenticated hello.
# The payload is UNTRUSTED client output (same security class as the S4c
# netcheck self-report): it is whitelist-sanitized at the server boundary
# BEFORE any store write, so it can never become a log-injection channel
# (CR/LF are dropped with the field) or a store-growth channel (every
# container and string is size-bounded). Unknown fields are dropped; an
# absent telemetry or an unknown TELEMETRY_VERSION means "no telemetry"
# (backwards/forwards compatible: old clients keep working unchanged).
#
# Telemetry is DIAGNOSIS ONLY. It never enters get_peers()/the netmap and
# never bumps netmap_seq — it must never steer path selection or be
# echoed to other peers.

TELEMETRY_VERSION = 1

# Whitelist of accepted v1 fields; anything else is DROPPED at the gate.
TELEMETRY_STR_FIELDS = ("client_version", "commit", "platform",
                        "active_coordinator")
TELEMETRY_INT_FIELDS = ("uptime_s", "applied_netmap_seq", "policy_epoch",
                        "last_control_ok_ts", "reconnect_count")

TELEMETRY_STR_MAX = 64        # netcheck-class bound for every free string
TELEMETRY_CAPS_MAX = 16       # capabilities list length cap
TELEMETRY_CAP_MAX = 32        # single capability token length cap
TELEMETRY_COUNTERS_MAX = 16   # counters map key cap
TELEMETRY_KEY_MAX = 32        # counter name bound
TELEMETRY_ERRORS_MAX = 8      # last_errors list length cap
TELEMETRY_ERR_CODE_MAX = 48   # error code bound
TELEMETRY_ERR_MSG_MAX = 128   # R7-T7: short_msg bound (producer truncates)
TELEMETRY_TS_MAX = 1e12       # plausibility bound for epoch timestamps


def telemetry_sanitize_str(value, max_len: int = TELEMETRY_STR_MAX):
    """Bounded single-line string, or None when the value fails the rule.

    Same netcheck-class rule (R1 D6): <= max_len chars, no CR/LF —
    untrusted client text must never become a log-injection channel.
    """
    if (isinstance(value, str) and 0 < len(value) <= max_len
            and "\n" not in value and "\r" not in value):
        return value
    return None


def _telemetry_num(value, *, min_val: int = 0,
                   max_val: float = TELEMETRY_TS_MAX):
    """Finite non-negative number (bool excluded — it is an int subclass),
    or None. NaN must be rejected explicitly: json.loads accepts the bare
    NaN/Infinity literals on the wire, and NaN compares False against BOTH
    range bounds, so the range check alone never rejects it."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value):
        return None
    if value < min_val or value > max_val:
        return None
    return value


def telemetry_sanitize(raw):
    """Whitelist-sanitize a hello `telemetry` object to a bounded v1 dict.

    Returns None when there is NOTHING recordable: telemetry absent, not
    a dict, an unknown `version`, or every field invalid. A payload with
    some bad fields returns the valid subset (drop invalid fields, never
    reject the whole hello). The result contains only scalars and small
    flat containers from the whitelist — bounded in size, CR/LF-free.

    counters: {name<=32: non-negative number}, <=16 entries.
    last_errors: [{code<=48, msg<=128?, count?, ts?}, ...], <=8 entries,
      non-dict entries dropped (sanitized scalar code/msg/count/ts
      quadruples; R7-T7 populates the producer side). `msg` is the same
      single-line rule as every free string: over-length or CR/LF-bearing
      values are DROPPED, so an over-long or newline-bearing message can
      never become a log-injection or store-growth channel.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("version") != TELEMETRY_VERSION:
        return None  # absent or unknown version -> ignore, never error
    clean: dict = {"version": TELEMETRY_VERSION}
    for key in TELEMETRY_STR_FIELDS:
        value = telemetry_sanitize_str(raw.get(key))
        if value is not None:
            clean[key] = value
    for key in TELEMETRY_INT_FIELDS:
        if key not in raw:
            continue  # only fields the client actually sent
        value = _telemetry_num(raw[key])
        if value is not None:
            clean[key] = value
    caps = raw.get("capabilities")
    if isinstance(caps, list):
        items = []
        for item in caps[:TELEMETRY_CAPS_MAX]:
            value = telemetry_sanitize_str(item, TELEMETRY_CAP_MAX)
            if value is not None:
                items.append(value)
        clean["capabilities"] = items
    counters = raw.get("counters")
    if isinstance(counters, dict):
        out: dict = {}
        for key, value in list(counters.items())[:TELEMETRY_COUNTERS_MAX]:
            name = telemetry_sanitize_str(key, TELEMETRY_KEY_MAX)
            if name is None:
                continue
            number = _telemetry_num(value)
            if number is not None:
                out[name] = number
        clean["counters"] = out
    errors = raw.get("last_errors")
    if isinstance(errors, list):
        out_errs = []
        for item in errors[:TELEMETRY_ERRORS_MAX]:
            if not isinstance(item, dict):
                continue
            entry: dict = {}
            code = telemetry_sanitize_str(item.get("code"),
                                          TELEMETRY_ERR_CODE_MAX)
            if code is not None:
                entry["code"] = code
            msg = telemetry_sanitize_str(item.get("msg"),
                                         TELEMETRY_ERR_MSG_MAX)
            if msg is not None:
                entry["msg"] = msg
            count = _telemetry_num(item.get("count"))
            if count is not None:
                entry["count"] = count
            ts = _telemetry_num(item.get("ts"))
            if ts is not None:
                entry["ts"] = ts
            if entry:
                out_errs.append(entry)
        clean["last_errors"] = out_errs
    if len(clean) <= 1:  # version only: nothing the client actually said
        return None
    return clean

