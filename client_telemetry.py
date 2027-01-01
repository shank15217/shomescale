"""R7-T5: client-side heartbeat telemetry builder (v1 schema).

Producer side of the ``telemetry`` object carried on the authenticated
hello. The consumer/gate is ``shared.telemetry_sanitize`` (R7-T4): the
server whitelists and bounds every field before any store write, so the
client-side rule is simpler — only ever BUILD whitelisted scalars.

Hard guarantees (card invariants):

  * NO SECRETS BY CONSTRUCTION: a snapshot is assembled from an explicit
    list of scalar state values (version strings, counters, epochs, the
    coordinator endpoint). Config values — private keys, tokens, PSKs,
    gateway hosts, peer lists, DNS queries — are never an input to any
    field; capabilities carry feature NAMES only, never their config.
  * TELEMETRY NEVER GATES CONNECTIVITY: ``attach_telemetry`` swallows
    every failure (the hello then simply carries no telemetry key, which
    is byte-for-byte the pre-T5 wire format), and every snapshot field
    is collected defensively.
  * OLD SERVERS UNTOUCHED: unknown/ignored ``telemetry`` keys keep the
    hello semantics exactly as before (proven R7-T4); when our own
    builder has nothing to say we send NOTHING.

Semantics of the applied-state fields (client-observed truth):

  * ``applied_netmap_seq`` — the wire ``epoch`` of the LAST GUARD-ACCEPTED
    peers payload that actually reached wg0/DNS (the netmap seq/epoch the
    client runs on; rejected payloads never update it).
  * ``policy_epoch`` — epoch of the last DNS policy document that was
    actually APPLIED locally (P2 policy plane). Omitted until one is.
  * ``last_control_ok_ts`` — wall clock of the last successful hello.
  * ``active_coordinator`` — ``host:port`` of the coordinator serving the
    current heartbeat (the HA failover target, not a DNS name).
  * ``reconnect_count`` — successful hellos that followed at least one
    failed exchange (a recovery = one reconnect), since daemon start.
"""

import math
import os
import sys
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import shared


# ---------------------------------------------------------------------------
# R7-T7: bounded diagnostic counters + last-errors ring
# ---------------------------------------------------------------------------
#
# The counter NAMES are a CLOSED set: a fixed whitelist, so the counter
# map can never grow past the schema's 16-entry cap through a coding
# mistake (bump() on an unknown name is a silent no-op, never a new key),
# and the P7 metrics family can keep its label values a closed set too.
# reconnect_count mirrors the T5 top-level field of the same name (same
# event, one source of truth: ClientTelemetry.note_reconnect drives both).

DIAG_COUNTER_NAMES = (
    "route_apply_failures",      # router apply/refused + route-HA reconcile
    "dns_apply_failures",        # policy refused to apply or raised
    "control_request_failures",  # heartbeat/report_path exchange failures
    "peer_fetch_failures",       # refused/stale peer payloads
    "path_failures",             # ladder fell to BLOCKED
    "relay_fallbacks",           # ladder fell to PEER/DERP_RELAY
    "reconnect_count",           # successful hellos after a failed one
)

DIAG_RING_DEFAULT = 5   # last N errors kept in the ring (schema cap is 8)
DIAG_RING_MAX = shared.TELEMETRY_ERRORS_MAX


def sanitize_short_msg(value: Any,
                       max_len: int = shared.TELEMETRY_ERR_MSG_MAX) -> str:
    """One-line, control-char-free, <=max_len message ("" when nothing left).

    Deliberately LOSSY rather than drop-everything like the wire gate:
    locally a mangled-but-truncated message still diagnoses, while the
    strict ``shared.telemetry_sanitize_str`` gate on the wire keeps the
    final say (a value we still failed to bound would be dropped there).
    CR/LF and every other control character become single spaces — a
    captured exception can never forge a log line (never log-inject).
    """
    try:
        text = value if isinstance(value, str) else (
            "" if value is None else str(value))
    except Exception:
        return ""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    while "  " in cleaned:
        cleaned = cleaned.replace("  ", " ")
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max(max_len - 1, 1)] + "\u2026"  # ellipsis marker
    return cleaned


class ClientDiagnostics:
    """Bounded diagnostic counters + a last-N error ring for one daemon run.

    All methods are TOTAL: a diagnostics call must never raise into the
    caller's failure handler (diagnostics report the failure path; they
    may never become it). Memory is bounded by construction — a closed
    counter-name whitelist and a ``deque(maxlen=N)`` ring, so no error
    storm can grow either structure.

    Ring entries are sanitized at WRITE time (never store-then-sanitize):
      * ``code``  — short single-line label (<=48, from the codebase,
        never from peer/server text); falls back to ``"error"``.
      * ``msg``   — ``sanitize_short_msg``: one line, no control chars,
        <=128 chars. Callers pass THEIR OWN context strings/exception
        class names, never config values, tokens, keys or payloads.
      * ``ts``    — finite epoch seconds (omitted when not finite).
    """

    def __init__(self, ring_size: int = DIAG_RING_DEFAULT) -> None:
        try:
            size = int(ring_size)
        except (TypeError, ValueError):
            size = DIAG_RING_DEFAULT
        size = max(1, min(DIAG_RING_MAX, size))
        self._counters: Dict[str, int] = {
            name: 0 for name in DIAG_COUNTER_NAMES}
        self._ring: Deque[Dict[str, Any]] = deque(maxlen=size)

    # -- counters -----------------------------------------------------------

    def bump(self, name: str, n: int = 1) -> None:
        """Add ``n`` to a whitelisted counter. Unknown names are no-ops
        (closed set — the map size is fixed at construction). Values
        saturate at the schema ceiling instead of wrapping or growing."""
        try:
            if name not in self._counters:
                return
            step = int(n)
            if step <= 0:
                return
            cur = self._counters[name]
            ceiling = int(shared.TELEMETRY_TS_MAX)
            self._counters[name] = min(ceiling, cur + step)
        except Exception:  # noqa: S110 reason="telemetry counters must never propagate into a failure handler"
            pass  # never propagate into a failure handler

    # -- error ring -----------------------------------------------------------

    def record_error(self, code: Any, msg: Any = None,
                     now: Optional[float] = None) -> None:
        """Append one sanitized {code, ts, msg?} entry (oldest evicted)."""
        try:
            clean_code = shared.telemetry_sanitize_str(
                code if isinstance(code, str) else str(code),
                shared.TELEMETRY_ERR_CODE_MAX) \
                if code is not None else None
            entry: Dict[str, Any] = {"code": clean_code or "error"}
            ts = time.time() if now is None else now
            try:
                ts_f = float(ts)
                if math.isfinite(ts_f) and 0 <= ts_f <= \
                        shared.TELEMETRY_TS_MAX:
                    entry["ts"] = ts_f
            except (TypeError, ValueError):
                pass
            short = sanitize_short_msg(msg)
            if short:
                entry["msg"] = short
            self._ring.append(entry)
        except Exception:  # noqa: S110 reason="error-ring append must never propagate into a failure handler"
            pass  # never propagate into a failure handler

    def reset(self) -> None:
        """Zero every counter and empty the ring (test/ops hygiene)."""
        for name in self._counters:
            self._counters[name] = 0
        self._ring.clear()

    # -- rendering -----------------------------------------------------------

    def counters_snapshot(self) -> Dict[str, int]:
        """Copy of the counter map (all whitelisted names, always present)."""
        return dict(self._counters)

    def errors_snapshot(self) -> List[Dict[str, Any]]:
        """Ring as a plain list, oldest first; entries are copies."""
        return [dict(e) for e in self._ring]

    def to_payload(self) -> Dict[str, Any]:
        """The {counters, last_errors} telemetry fragment, JSON-safe.

        ``last_errors`` is omitted while the ring is empty (send what we
        know, not noise). Size is bounded regardless of history.
        """
        out: Dict[str, Any] = {"counters": self.counters_snapshot()}
        errs = self.errors_snapshot()
        if errs:
            out["last_errors"] = errs
        return out


def diagnostics_from_payload(payload: Any) -> Optional[Dict[str, Any]]:
    """Parse a persisted diagnostics snapshot file; None when unusable.

    Shared by ``shomescale diag`` and the metrics bridge: tolerant of an
    absent/corrupt file (diagnostics never crash a read-only CLI), and
    re-runs every string through the wire sanitizer so a hand-edited
    state file cannot smuggle a multi-line/over-long value into the
    terminal.
    """
    if not isinstance(payload, dict):
        return None
    counters = payload.get("counters")
    errors = payload.get("last_errors")
    out: Dict[str, Any] = {"counters": {}, "last_errors": []}
    if isinstance(counters, dict):
        for key, value in list(counters.items())[:shared.TELEMETRY_COUNTERS_MAX]:
            name = shared.telemetry_sanitize_str(key, shared.TELEMETRY_KEY_MAX)
            if name is None:
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if not math.isfinite(value):
                continue  # a hand-edited/store file may carry bare NaN
            if value < 0 or value > shared.TELEMETRY_TS_MAX:
                continue
            out["counters"][name] = value
    if isinstance(errors, list):
        for item in errors[:shared.TELEMETRY_ERRORS_MAX]:
            if not isinstance(item, dict):
                continue
            entry: Dict[str, Any] = {}
            code = shared.telemetry_sanitize_str(item.get("code"),
                                                 shared.TELEMETRY_ERR_CODE_MAX)
            if code is not None:
                entry["code"] = code
            msg = shared.telemetry_sanitize_str(item.get("msg"),
                                                shared.TELEMETRY_ERR_MSG_MAX)
            if msg is not None:
                entry["msg"] = msg
            ts = item.get("ts")
            if (isinstance(ts, (int, float)) and not isinstance(ts, bool)
                    and math.isfinite(ts)
                    and 0 <= ts <= shared.TELEMETRY_TS_MAX):
                entry["ts"] = ts
            if entry:
                out["last_errors"].append(entry)
    if not out["counters"] and not out["last_errors"]:
        return None
    return out


def detect_commit() -> Optional[str]:
    """Build-time commit stamp, or None when unavailable.

    Order: ``SHOMESCALE_COMMIT`` env (source checkouts), then a single-line
    ``COMMIT`` file shipped next to the module by the package build. Never a
    runtime ``git`` call: diagnostics must not shell out or touch a repo.
    """
    env = os.environ.get("SHOMESCALE_COMMIT", "").strip()
    if env:
        return shared.telemetry_sanitize_str(env)
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "COMMIT")
        if os.path.exists(path):
            with open(path) as f:
                first = f.readline().strip()
            return shared.telemetry_sanitize_str(first) if first else None
    except OSError:
        return None
    return None


def platform_tag() -> str:
    """Single-line ``<sysplatform>-<machine>`` tag, bounded and sanitized."""
    try:
        import platform as _platform
        tag = "%s-%s" % (sys.platform, _platform.machine())
    except Exception:
        tag = sys.platform
    return shared.telemetry_sanitize_str(tag) or "unknown"


def capabilities_from_features(features: Optional[dict]) -> List[str]:
    """Enabled feature NAMES as capability tokens, bounded to the v1 schema.

    Names only — a feature's config values (gateway host, allow_peers,
    kill_switch...) are config state, not capability state, and must never
    ride telemetry. ``telemetry_v1`` marks clients that emit this object.
    """
    caps: List[str] = []
    for name, value in sorted((features or {}).items()):
        if value is True:
            caps.append(str(name))
        elif isinstance(value, dict) and value.get("enabled") is True:
            caps.append(str(name))
    caps.append("telemetry_v1")
    out: List[str] = []
    for cap in sorted(set(caps)):
        token = shared.telemetry_sanitize_str(cap, shared.TELEMETRY_CAP_MAX)
        if token is not None:
            out.append(token)
    return out[:shared.TELEMETRY_CAPS_MAX]


class ClientTelemetry:
    """Mutable heartbeat telemetry state for one daemon run.

    Event hooks (``note_*``) record applied-state facts; ``snapshot``
    renders the current v1 payload. All methods are total: a broken
    collector drops that FIELD, never the snapshot, never the hello.
    """

    def __init__(self,
                 features: Optional[dict] = None,
                 now: Optional[float] = None,
                 commit: Optional[str] = None,
                 client_version: Optional[str] = None,
                 diagnostics: Optional[ClientDiagnostics] = None) -> None:
        self._start = time.time() if now is None else float(now)
        self._client_version = shared.telemetry_sanitize_str(
            client_version if client_version is not None
            else getattr(shared, "VERSION", "0.0.0"))
        self._commit = shared.telemetry_sanitize_str(
            commit if commit is not None else detect_commit())
        self._platform = platform_tag()
        self._capabilities = capabilities_from_features(features)
        # Applied-state facts; None means "never happened yet" -> omitted.
        self.applied_netmap_seq: Optional[int] = None
        self.policy_epoch: Optional[int] = None
        self.last_control_ok_ts: Optional[float] = None
        self.reconnect_count = 0
        # R7-T7: bounded counters + error ring. Owned here so the hello
        # emits them; the daemon also keeps the reference for local
        # diag/metrics when telemetry construction itself failed.
        self.diag = diagnostics if diagnostics is not None \
            else ClientDiagnostics()

    # -- event hooks --------------------------------------------------------

    def note_control_ok(self, ts: Optional[float] = None) -> None:
        """A hello through the active coordinator succeeded."""
        self.last_control_ok_ts = time.time() if ts is None else float(ts)

    def note_reconnect(self) -> None:
        """A successful hello followed a failed exchange (HA failover,
        connection reset, or a refused heartbeat). Monotonic, bounded by
        the schema's numeric ceiling on the server gate. R7-T7: one event
        drives BOTH the top-level field and the counters map (no fork)."""
        self.reconnect_count += 1
        self.diag.bump("reconnect_count")

    def note_netmap(self, epoch: Any) -> None:
        """A guard-ACCEPTED peers payload was applied at this wire epoch."""
        seq = self._as_int(epoch)
        if seq is not None:
            self.applied_netmap_seq = seq

    def note_policy(self, epoch: Any) -> None:
        """A DNS policy document at this epoch was actually applied."""
        ep = self._as_int(epoch)
        if ep is not None:
            self.policy_epoch = ep

    @staticmethod
    def _as_int(value: Any) -> Optional[int]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        if value < 0 or value > shared.TELEMETRY_TS_MAX:
            return None
        return int(value)

    # -- rendering -----------------------------------------------------------

    def snapshot(self,
                 now: Optional[float] = None,
                 coordinator: Optional[Tuple[Any, Any]] = None,
                 ) -> Optional[Dict[str, Any]]:
        """Current v1 telemetry payload, or None when there is nothing to say.

        Output is designed to pass ``shared.telemetry_sanitize``
        UNCHANGED (schema-compliant at the trust boundary). Any internal
        failure yields None — the caller omits the key entirely.
        """
        try:
            out: Dict[str, Any] = {"version": shared.TELEMETRY_VERSION}
            for key, value in (("client_version", self._client_version),
                               ("commit", self._commit),
                               ("platform", self._platform)):
                clean = shared.telemetry_sanitize_str(value)
                if clean is not None:
                    out[key] = clean
            now_ts = time.time() if now is None else float(now)
            uptime = int(now_ts - self._start)
            if uptime < 0:
                uptime = 0
            out["uptime_s"] = uptime
            caps = [c for c in self._capabilities
                    if shared.telemetry_sanitize_str(c,
                                                     shared.TELEMETRY_CAP_MAX)
                    is not None][:shared.TELEMETRY_CAPS_MAX]
            if caps:
                out["capabilities"] = caps
            for key, value in (
                    ("applied_netmap_seq", self.applied_netmap_seq),
                    ("policy_epoch", self.policy_epoch),
                    ("last_control_ok_ts", self.last_control_ok_ts),
                    ("reconnect_count", self.reconnect_count)):
                if value is None:
                    continue
                if value > shared.TELEMETRY_TS_MAX:
                    continue  # out of schema range: omit, never clamp lies
                out[key] = value
            if coordinator is not None and coordinator[0]:
                endpoint = "%s:%s" % (coordinator[0], coordinator[1])
                clean_ep = shared.telemetry_sanitize_str(endpoint)
                if clean_ep is not None:
                    out["active_coordinator"] = clean_ep
            # R7-T7: counters + bounded error ring. Collected defensively:
            # a broken diagnostics fragment drops THAT fragment only.
            try:
                frag = self.diag.to_payload()
            except Exception:
                frag = {}
            counters = frag.get("counters")
            if isinstance(counters, dict):
                clean_counters: Dict[str, Any] = {}
                for name, value in list(counters.items())[:
                        shared.TELEMETRY_COUNTERS_MAX]:
                    cname = shared.telemetry_sanitize_str(
                        name, shared.TELEMETRY_KEY_MAX)
                    if cname is not None and isinstance(value, int) \
                            and 0 <= value <= shared.TELEMETRY_TS_MAX:
                        clean_counters[cname] = value
                if clean_counters:
                    out["counters"] = clean_counters
            errors = frag.get("last_errors")
            if isinstance(errors, list) and errors:
                clean_errors: List[Dict[str, Any]] = []
                for err in errors[:shared.TELEMETRY_ERRORS_MAX]:
                    if not isinstance(err, dict):
                        continue
                    ce: Dict[str, Any] = {}
                    code = shared.telemetry_sanitize_str(
                        err.get("code"), shared.TELEMETRY_ERR_CODE_MAX)
                    if code is not None:
                        ce["code"] = code
                    msg = shared.telemetry_sanitize_str(
                        err.get("msg"), shared.TELEMETRY_ERR_MSG_MAX)
                    if msg is not None:
                        ce["msg"] = msg
                    ts = err.get("ts")
                    if isinstance(ts, (int, float)) \
                            and not isinstance(ts, bool) \
                            and 0 <= ts <= shared.TELEMETRY_TS_MAX:
                        ce["ts"] = ts
                    if ce:
                        clean_errors.append(ce)
                if clean_errors:
                    out["last_errors"] = clean_errors
            if len(out) <= 1:  # version only: nothing worth sending
                return None
            return out
        except Exception:
            # Telemetry must never affect connectivity or heartbeats.
            return None


def attach_telemetry(req: Dict[str, Any],
                     telemetry: Optional[ClientTelemetry],
                     now: Optional[float] = None,
                     coordinator: Optional[Tuple[Any, Any]] = None,
                     ) -> Optional[Dict[str, Any]]:
    """Add the v1 ``telemetry`` key to a hello request when available.

    NEVER raises and adds NOTHING when telemetry is unavailable: the wire
    format is then byte-for-byte the pre-T5 hello (old-server behaviour
    preserved). Returns the payload it attached (or None) for tests.
    """
    payload: Optional[Dict[str, Any]] = None
    try:
        if telemetry is not None:
            payload = telemetry.snapshot(now=now, coordinator=coordinator)
        # Truthiness evaluated INSIDE the guard: a snapshot() returning an
        # object whose __bool__ raises must still never reach the hello
        # (telemetry never gates the control path — FINDING-R7-A probe 1).
        if payload:
            req["telemetry"] = payload
            return payload
    except Exception:
        req.pop("telemetry", None)
    return None
