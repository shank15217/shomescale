"""shomescale shared constants.

Used by both server and client modules.
"""

import ipaddress as _ipaddress
import math
import os
import re as _re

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


# ---------------------------------------------------------------------------
# Subprocess policy (R11-Q1): every one-shot CLI tool call is bounded.
#
# A hung tool call is not just "that command", it is the loop that called
# it: the ladder's probe runner wedged on `wg show` silently stops endpoint
# failover (R10 audit 3.1, reproduced under py-spy). The only sanctioned
# way to run a one-shot tool is run_tool()/tool_runner() below, and
# tests/test_subprocess_timeout_policy.py enforces the rule with an AST
# walk (allowlist = documented long-lived helpers with explicit teardown).
# ---------------------------------------------------------------------------
import logging as _logging
import subprocess as _subprocess

#: Queries (`--version`, `show`, state reads). A healthy one returns <1 s.
TOOL_TIMEOUT_QUICK = 5.0
#: One-shot config/keygen commands (`ip`, `sysctl`, `ssh-keygen`).
TOOL_TIMEOUT_DEFAULT = 10.0
#: The ladder's probe runner. Must stay below the probe tick budget
#: (PROBE_INTERVAL) so one wedged probe can never eat a whole tick.
TOOL_TIMEOUT_PROBE = 8.0
#: Interface bring-up (`wg syncconf`, `wg-quick up/down` — runs script hooks).
TOOL_TIMEOUT_WG_APPLY = 15.0
#: Crypto over potentially large manifests (ssh-keygen KRL, `openssl req`).
TOOL_TIMEOUT_CERT = 30.0
#: Admin-triggered package installs (apt/dnf network fetches). Long by
#: design; still bounded so a dead mirror cannot wedge `ensure`.
TOOL_TIMEOUT_INSTALL = 600.0

#: rc the runner facade returns for a timed-out tool (GNU timeout(1)
#: convention; 127 is already the "binary missing" rc in this codebase).
TOOL_TIMEOUT_RC = 124


class ToolTimeout(RuntimeError):
    """A CLI tool exceeded its wall-clock budget and was killed."""

    def __init__(self, argv, timeout):
        self.argv = list(argv)
        self.timeout = float(timeout)
        RuntimeError.__init__(
            self, "tool timed out after %.1fs: %s"
                  % (self.timeout, " ".join(self.argv)))


def run_tool(argv, *, timeout, **kwargs):
    """Bounded ``subprocess.run`` for one-shot CLI tools.

    ``timeout`` is a REQUIRED keyword — a call site cannot silently opt
    out. The child is killed on expiry and ``ToolTimeout`` (typed,
    catchable) is raised; every other ``subprocess.run`` semantic passes
    through unchanged (``check=True`` -> CalledProcessError, missing
    binary -> OSError).

    Caveat inherited from subprocess.run: a child that spawns a grandchild
    holding the pipe can stall the post-kill reap. This policy is for
    argv-form leaf tools (wg, ip, sysctl, ssh-keygen) that do not
    daemonize; long-lived helpers belong in an allowlisted ``Popen`` site
    with explicit teardown, not in run_tool.
    """
    if (isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not (0 < float(timeout) <= 3600)):
        raise ValueError("run_tool: timeout must be a number in (0, 3600], "
                         "got %r" % (timeout,))
    argv = [str(a) for a in argv]
    try:
        return _subprocess.run(argv, timeout=float(timeout), **kwargs)
    except _subprocess.TimeoutExpired as e:
        raise ToolTimeout(argv, timeout) from e


def tool_runner(argv, *, timeout=TOOL_TIMEOUT_DEFAULT, stderr="on_error",
                missing_as_error=True, timeout_rc=TOOL_TIMEOUT_RC,
                logger=None):
    """The single iproute2/wg runner facade (was five ``default_runner`` copies).

    Returns ``(rc, text)`` and NEVER raises on timeout or a non-zero rc,
    so daemon loops keep ticking: a timed-out tool comes back as
    ``(timeout_rc, "<message>")`` and is logged at warning level — a
    visible, bounded failure the caller's own error path already handles,
    never a wedged thread.

    stderr:  "on_error" appends stderr only when rc != 0 (route/router
             semantics), "always" appends it unconditionally (stub
             semantics), "ignore" drops it (ladder-probe semantics).
    missing_as_error: True -> OSError (binary missing) becomes (127, str(e));
             False -> it propagates (callers that gate on is_installed()).
    """
    argv = [str(a) for a in argv]
    log = (logger if logger is not None
           else _logging.getLogger("shomescale-tool"))
    try:
        proc = run_tool(argv, timeout=timeout, capture_output=True,
                        text=True)
    except ToolTimeout as e:
        log.warning("subprocess timeout: %s", e)
        return timeout_rc, str(e)
    except OSError as e:
        if not missing_as_error:
            raise
        return 127, str(e)
    out = proc.stdout or ""
    if stderr == "always":
        return proc.returncode, out + (proc.stderr or "")
    if stderr == "ignore":
        return proc.returncode, out
    if proc.returncode != 0 and proc.stderr:
        out = (out + "\n" if out else "") + proc.stderr
    return proc.returncode, out
