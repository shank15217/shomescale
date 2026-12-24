"""shomescale P7: the health object — typed messages, no orphan codes.

Model (vendor-shaped, R4 parity O6): the daemon keeps a small
:meth:`HealthRegistry` of active health messages. Every message:

  * ``code``     — MUST come from :data:`HEALTH_CODES` (closed registry;
                   unknown codes raise — acceptance "no orphan codes")
  * ``severity`` — info | warning | error (default from the registry)
  * ``since``    — epoch seconds of first observation
  * ``ids``      — structured context (peer/node ids), never free text

The registry is the single source for BOTH surfaces:

  * the Prometheus gauge ``shomescaled_health_messages{type}`` (per code)
  * the ``health`` array in ``shomescale status --json``

so the L1 invariant "gauge == number of messages, every message visible
in status --json" holds by construction, and tests assert it.

Persistence across daemon restarts is a snapshot file
(``health.json``) written atomically via shomescale_metrics.write_textfile
— a crash can never corrupt the live file.
"""

import threading
import time
from typing import Any, Dict, List, Optional

# code -> (default severity, title). Closed set: the daemon, the CLI and
# the gauge can only ever speak these codes. Add deliberately.
HEALTH_CODES: Dict[str, Dict[str, str]] = {
    "coordination_unreachable": {
        "severity": "warning",
        "title": "Cannot reach the coordination server",
    },
    "store_unavailable": {
        "severity": "error",
        "title": "Coordination store is unavailable (degraded mode)",
    },
    "interface_down": {
        "severity": "error",
        "title": "WireGuard interface is not up",
    },
    "not_registered": {
        "severity": "error",
        "title": "Node has no identity (register first)",
    },
    "daemon_stopped": {
        "severity": "warning",
        "title": "Daemon is not running",
    },
    "peer_path_relay": {
        "severity": "info",
        "title": "A peer is communicating via relay path",
    },
    "peer_path_blocked": {
        "severity": "warning",
        "title": "A peer has no working path",
    },
    "dns_apply_failed": {
        "severity": "error",
        "title": "DNS configuration could not be applied",
    },
    "route_apply_failed": {
        "severity": "error",
        "title": "Routes could not be applied to the dataplane",
    },
    "acl_denied_traffic": {
        "severity": "info",
        "title": "ACLs are denying observed traffic",
    },
    "state_write_failed": {
        "severity": "error",
        "title": "Persisting local state failed",
    },
    # --- R6.10a: coordinator-surface codes ---------------------------------
    "audit_chain_invalid": {
        "severity": "error",
        "title": "Audit hash chain failed verification",
    },
    "writer_standby": {
        "severity": "info",
        "title": "Coordinator is standby (does not hold the writer lease)",
    },
    "key_expiry_soon": {
        "severity": "warning",
        "title": "A node key expires within 24 hours",
    },
}

SEVERITIES = ("info", "warning", "error")

MAX_MESSAGES = 64  # bounded: a churning mesh cannot grow this unbounded


class HealthError(ValueError):
    """Raised when a message would create an orphan code."""


class HealthRegistry:
    """Thread-safe set of active health messages keyed by (code, ids-key)."""

    def __init__(self, clock=time.time, max_messages: int = MAX_MESSAGES):
        self._lock = threading.Lock()
        self._clock = clock
        self._max = max_messages
        # key -> message dict {code, severity, title, since, ids}
        self._messages: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _key(code: str, ids: Optional[Dict[str, str]]) -> str:
        if not ids:
            return code
        return code + "|" + ",".join(f"{k}={v}"
                                     for k, v in sorted(ids.items()))

    def add(self, code: str, ids: Optional[Dict[str, str]] = None,
            severity: Optional[str] = None,
            fields: Optional[Dict[str, object]] = None) -> Dict[str, object]:
        """Record (or refresh) one health message. Raises on orphan codes."""
        meta = HEALTH_CODES.get(code)
        if meta is None:
            raise HealthError(
                f"health code {code!r} is not registered; add it to "
                "HEALTH_CODES with severity and title first")
        sev = severity or meta["severity"]
        if sev not in SEVERITIES:
            raise HealthError(f"unknown severity: {sev}")
        key = self._key(code, ids)
        with self._lock:
            existing = self._messages.get(key)
            msg: Dict[str, object] = {
                "code": code,
                "severity": sev,
                "title": meta["title"],
                "since": existing["since"] if existing else self._clock(),
                "ids": dict(ids or {}),
            }
            if fields:
                msg["fields"] = dict(fields)
            self._messages[key] = msg
            self._evict_locked()
            return dict(msg)

    def remove(self, code: str,
               ids: Optional[Dict[str, str]] = None) -> bool:
        """Clear one message. True if it existed."""
        with self._lock:
            return self._messages.pop(self._key(code, ids), None) is not None

    def clear_code(self, code: str) -> int:
        """Clear every message with this code (any ids). Returns count."""
        with self._lock:
            keys = [k for k, m in self._messages.items() if m["code"] == code]
            for k in keys:
                del self._messages[k]
            return len(keys)

    def messages(self) -> List[Dict[str, object]]:
        """All active messages, sorted (code, since) — stable output."""
        with self._lock:
            return sorted(
                (dict(m) for m in self._messages.values()),
                key=lambda m: (str(m["code"]), float(m["since"])))

    def count_by_type(self) -> Dict[str, int]:
        """Gauge values: code -> number of active messages for it."""
        out: Dict[str, int] = {}
        for msg in self.messages():
            out[str(msg["code"])] = out.get(str(msg["code"]), 0) + 1
        return out

    def total(self) -> int:
        return len(self.messages())

    def publish_to(self, registry) -> None:
        """Sync the shomescaled_health_messages gauge to this registry.

        Codes with zero active messages still render (explicit zeros)
        so `up`-style alerts on missing series do not misfire.
        """
        counts = self.count_by_type()
        for code in HEALTH_CODES:
            registry.set("shomescaled_health_messages",
                         counts.get(code, 0), {"type": code})

    # -- persistence ---------------------------------------------------------

    def save(self, path: str) -> None:
        import json
        from shomescale_metrics import write_textfile
        write_textfile(path, json.dumps({"messages": self.messages()},
                                        indent=2, sort_keys=True))

    def load(self, path: str) -> int:
        """Best-effort restore from a snapshot file. Returns loaded count."""
        import json
        import os
        if not os.path.exists(path):
            return 0
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return 0
        loaded = 0
        for msg in data.get("messages", []):
            code = msg.get("code")
            if code not in HEALTH_CODES:
                continue  # stale snapshot codes cannot orphan us
            try:
                self.add(code, ids=msg.get("ids") or None,
                         severity=msg.get("severity"),
                         fields=msg.get("fields"))
                loaded += 1
            except HealthError:
                continue
        return loaded

    # -- internals -----------------------------------------------------------

    def _evict_locked(self) -> None:
        # oldest-first eviction at the cap; ids of the evicted stay in
        # logs, not here. Bounded by contract, tested.
        while len(self._messages) > self._max:
            oldest = min(self._messages.items(),
                         key=lambda kv: float(kv[1]["since"]))
            del self._messages[oldest[0]]
