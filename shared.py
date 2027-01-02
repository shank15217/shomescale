"""shomescale shared constants.

Used by both server and client modules.
"""

import ipaddress as _ipaddress
import logging as _logging
import math
import os
import re as _re
import subprocess as _subprocess
import tempfile as _tempfile
import time as _time

# ---------------------------------------------------------------------------
# Release identity (P9: shomescale --version, update downgrade guard)
# ---------------------------------------------------------------------------
VERSION = "1.1.0"

# Lowest release that ships `shomescale update` itself. A downgrade target
# below this can never run update afterwards, so the guard must refuse it.
UPDATE_MIN_VERSION = "0.1.0"

# R11-Q10: deprecation bookkeeping for the plaintext coordination hatch
# (--allow-plaintext server side, --insecure-plaintext client side). The
# vague single-release announcement of v1.0.0 survived all of v1.1.0 — a
# promise CI could not falsify. This constant is
# the single source of truth for when it disappears; every deprecation
# comment names THIS CONSTANT, never a hardcoded release, so the promise
# can move exactly once (here). tests/test_plaintext_hatch_deprecation.py
# FAILS the build the moment shared.VERSION reaches this release: the
# train must then either remove the hatch (client.py, server.py,
# shomescale_transport.py, shomescale_auth.py plaintext paths) or
# consciously rewrite this constant with an operator-approved reason.
# Target v1.2.0 per docs/V1.2-PLAN.md V12-04.
PLAINTEXT_HATCH_REMOVAL = "1.2.0"

# ---------------------------------------------------------------------------
# R11-Q8 clock contract (R10-AUDIT-CODE §3.8)
# ---------------------------------------------------------------------------


class Clock:
    """The single timekeeping contract: monotonic for DEADLINES, wall only
    for timestamps.

    ``now()`` — deadline/cadence arithmetic. Monotonic: an NTP step (Pi
    boxes without RTC step BACKWARD routinely) can neither stall a cadence
    until wall time catches up nor storm one on a forward jump.

    ``wall()`` — ONLY for timestamps that are persisted to disk, sent on
    the wire, or logged, where cross-host/reboot comparability matters and
    a deadline decision must never be derived from the value.

    Modules read the default ``CLOCK`` (or take a Clock parameter); tests
    inject a fake clock object instead of patching the stdlib ``time``
    module. ``tests/test_clock_discipline.py`` gates the migrated modules:
    no deadline variable may be fed by ``time.time()`` again.
    """

    def now(self) -> float:
        return _time.monotonic()

    def wall(self) -> float:
        return _time.time()


CLOCK = Clock()

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
INTERNAL_NETWORK = "100.64.0.0"
INTERNAL_NETMASK = 24

# Single-source mesh CIDRs (R10-M1, audit t_1122cfc9). Two DISTINCT scopes
# live here and must never be conflated again:
#   MESH_ALLOCATION_CIDR — the pool the IP allocator hands out. Capacity
#     is deliberately capped at the /24 (~253 peers: hosts minus
#     RESERVED_MESH_IPS minus the STUN beacon address) for home scale.
#     Growth = raise INTERNAL_NETMASK here AND re-audit every consumer;
#     do not edit the derived constants at the consumer sites.
#   MESH_SECURITY_CIDR — every security boundary (policy compile, metrics
#     G4 filter, route admission, CGNAT classification) treats the mesh as
#     the FULL RFC 6598 range, deliberately superseting allocation so a
#     future capacity bump can never half-cover a ruleset.
MESH_ALLOCATION_CIDR = "%s/%d" % (INTERNAL_NETWORK, INTERNAL_NETMASK)
MESH_SECURITY_CIDR = "100.64.0.0/10"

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
WEB_TOKEN_ENV_VAR = "SHOMESCALE_WEB_TOKEN"  # Dashboard access token (public binds)  # noqa: S105 reason="name of an environment variable, not a secret value"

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
# Slowloris hardening (t_7ff6ab5e): deadline for any SINGLE recv() on an
# accepted coordination connection, applied in server.accept_loop() the
# moment the socket exists and re-asserted in handle_client(). Semantics
# (documented decision, card acceptance #3): this is a PER-RECV deadline,
# not an idle-session kill — every partial read that makes progress resets
# it, so an established, talking peer is never dropped for being slow, and
# the long-lived authenticated watch_netmap streams (send-only after the
# initial request; see _serve_netmap_stream) are unaffected on the read
# path. It also bounds each blocking send of that socket (settimeout covers
# both directions), which is how a silently-dead stream peer is reclaimed.
# A client that dribbles bytes just under the deadline can hold ONE of the
# MAX_CONCURRENT_CLIENTS handler slots while it dribbles; the ConnLimiter
# cap is the accepted containment for that, per the card's "timeout on the
# read path, not a hard idle kill" directive.
SOCKET_READ_TIMEOUT_SECONDS = 10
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
ADMIN_SECRET_ENV = "SHOMESCALE_ADMIN_SECRET"  # noqa: S105 reason="name of an environment variable, not a secret value"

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
# R10 (v1.1.0): advertised local-endpoint candidate lists
# ---------------------------------------------------------------------------
# Additive hello field: a peer advertises every physical RFC1918 address it
# listens on ("ip:port" strings) so peers on OTHER routed-local subnets can
# still build a LAN_DIRECT candidate. The single legacy `local_endpoint`
# stays the primary for older servers/clients. The server FAIL-SOFT filters
# this list at the trust boundary: an invalid entry is dropped, never a
# rejected hello (a stale or hostile extra address must not cut a node off
# from the mesh). Path selection is never an authorization channel, so the
# filter is strict: RFC1918 IPv4 ONLY (loopback, link-local, CGNAT/mesh
# 100.64/10, multicast and public addresses are all refused).
MAX_LOCAL_ENDPOINTS = 8

# RFC1918 definition set (protocol fact, not a deployment default — the
# AST gate tests/test_hardcoded_ip_literals_gate.py allowlists these two
# literals for exactly that reason). Built from a CIDR table so the G8
# grep tripwire (value-position heuristic) does not flag a definition.
_RFC1918_CIDRS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
_RFC1918 = tuple(_ipaddress.ip_network(c) for c in _RFC1918_CIDRS)


def is_rfc1918(ip_str):
    """True for an IPv4 dotted-quad inside 10/8, 172.16/12 or 192.168/16."""
    try:
        addr = _ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _RFC1918)


def sanitize_local_endpoints(entries):
    """Filter a client-advertised local_endpoints list.

    Returns (clean_list, dropped_count). Rules (R10 decision D2):
      * input must be a list of "ip:port" strings; anything else -> ([], n)
      * each entry strictly canonical IPv4:port (canonical_ipv4_endpoint)
      * address must be RFC1918 — this rejects loopback, link-local,
        CGNAT/mesh 100.64/10, multicast and every public address
      * duplicates removed, order preserved, capped at MAX_LOCAL_ENDPOINTS
    Invalid/dropped entries are counted, never fatal.
    """
    if entries is None:
        return [], 0
    if not isinstance(entries, (list, tuple)):
        return [], 1
    clean = []
    dropped = 0
    for raw in entries:
        canon = canonical_ipv4_endpoint(raw)
        if canon is not None and is_rfc1918(canon.rpartition(":")[0]):
            if canon not in clean:
                clean.append(canon)
            else:
                dropped += 1  # duplicate: not a second candidate
            continue
        dropped += 1
    if len(clean) > MAX_LOCAL_ENDPOINTS:
        dropped += len(clean) - MAX_LOCAL_ENDPOINTS
        clean = clean[:MAX_LOCAL_ENDPOINTS]
    return clean, dropped


# ---------------------------------------------------------------------------
# Secret-file persistence helper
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


# ---------------------------------------------------------------------------
# R10-DIAG: report_path metadata sanitizer (t_c204551a)
# ---------------------------------------------------------------------------
#
# report_path / path diagnostics are METADATA ONLY: rung names, sub
# labels, timings, reasons. The sanitizer enforces that bound on BOTH
# ends — the daemon sanitizes before sending, the coordinator re-
# sanitizes before storing (the client is untrusted input, same rule as
# record_netcheck). Anything outside the whitelist (payload-ish blobs,
# DNS names, key material, nested state) is DROPPED, never truncated
# into the store. Strings follow the netcheck rule: single line, bounded.

PATH_REPORT_PEERS_MAX = 64        # peers per report_path message
PATH_REPORT_TRANSITIONS_MAX = 8   # transition entries kept per peer
PATH_REPORT_LADDER_MAX = 10       # ladder rung names per peer
PATH_REPORT_NAME_MAX = 64         # peer name
PATH_REPORT_STR_MAX = 120         # rung/label/reason/endpoint tokens

#: Per-peer scalar fields a report may carry (everything else dropped).
PATH_REPORT_SCALARS = (
    "state", "aim", "sub_label", "blocked_reason", "relayed", "fails",
    "cooldown", "handshake_age_s", "rx_bytes", "tx_bytes",
    "transfer_age_s", "evidence_age_s", "reason")

#: evidence sub-whitelist (kernel-observed scalars + endpoint only).
PATH_REPORT_EVIDENCE_KEYS = (
    "tier", "sub_label", "last_handshake_age", "rx_bytes", "tx_bytes",
    "consecutive_failures", "assumed", "endpoint")


def _path_report_scalar(value):
    """Metadata scalar: bool / bounded non-negative number / bounded
    single-line string / None. Anything else -> MISSING sentinel via
    the caller's key-presence check."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return telemetry_sanitize_str(value, PATH_REPORT_STR_MAX)
    return _telemetry_num(value)


def _path_report_transition(t):
    """Compact {kind, from, to, ts} from a transition entry, or None."""
    if not isinstance(t, dict):
        return None
    out = {}
    for key in ("kind", "from", "to"):
        value = telemetry_sanitize_str(t.get(key), PATH_REPORT_STR_MAX)
        if value is None:
            return None
        out[key] = value
    ts = _telemetry_num(t.get("ts"))
    if ts is not None:
        out["ts"] = ts
    return out


def sanitize_path_report(paths):
    """Whitelist + bound a {peer: snapshot} path report to metadata only.

    Guarantees (acceptance-bound for R10 privacy): the result contains
    ONLY rung names/sub-labels, bounded non-negative numbers, booleans,
    single-line bounded strings, the ladder list, compact transitions
    ({kind, from, to, ts}) and the evidence whitelist above. No payloads,
    no DNS, no secrets — keys outside the whitelist (private_key, psk,
    token, spray internals, netcheck blobs, nested dicts) are dropped.
    Untrusted on both ends: safe to call on client-claimed input.
    """
    if not isinstance(paths, dict):
        return {}
    out = {}
    for raw_name in sorted(paths, key=str)[:PATH_REPORT_PEERS_MAX]:
        name = telemetry_sanitize_str(raw_name, PATH_REPORT_NAME_MAX)
        snap = paths[raw_name]
        if name is None or not isinstance(snap, dict):
            continue
        entry = {}
        for key in PATH_REPORT_SCALARS:
            if key in snap:
                value = _path_report_scalar(snap[key])
                if value is not None:
                    entry[key] = value
                elif snap[key] is None:
                    entry[key] = None
        ladder = snap.get("ladder")
        if isinstance(ladder, list):
            rungs = []
            for rung in ladder[:PATH_REPORT_LADDER_MAX]:
                clean = telemetry_sanitize_str(rung, PATH_REPORT_STR_MAX)
                if clean is not None:
                    rungs.append(clean)
            entry["ladder"] = rungs
        transitions = snap.get("transitions")
        if isinstance(transitions, list):
            entry["transitions"] = [t for t in
                                    (_path_report_transition(x)
                                     for x in transitions
                                     [:PATH_REPORT_TRANSITIONS_MAX])
                                    if t]
        lt = _path_report_transition(snap.get("last_transition"))
        if lt is not None:
            entry["last_transition"] = lt
        evidence = snap.get("evidence")
        if isinstance(evidence, dict):
            ev = {}
            for key in PATH_REPORT_EVIDENCE_KEYS:
                if key in evidence:
                    value = _path_report_scalar(evidence[key])
                    if value is not None:
                        ev[key] = value
                    elif evidence[key] is None:
                        ev[key] = None
            if ev:
                entry["evidence"] = ev
        out[name] = entry
    return out


def sanitize_path_transitions(changed):
    """Bound a report_path ``changed`` list to compact transitions."""
    if not isinstance(changed, list):
        return []
    return [t for t in (_path_report_transition(x) for x in
                        changed[:PATH_REPORT_TRANSITIONS_MAX * 4])
            if t]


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
