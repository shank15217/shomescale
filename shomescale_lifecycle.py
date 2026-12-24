"""shomescale key lifecycle (R2.5): expiry policy + audit events.

Expiry model (Tailscale S7/S5, design §7.5):

* A node key lives ``key_expiry_days`` (default 180, allowed 1..180)
  from the moment it is minted or rotated.
* Tagged devices (service identity, R2.4) get expiry DISABLED by
  default — long-lived infrastructure must not silently drop off the
  mesh; an explicit ``key_expiry_days`` overrides the default.
* Expiry is evaluated server-side with a +/-300 s clock-skew tolerance:
  a key counts as expired only once the injected clock passes
  ``expires_at + CLOCK_SKEW_TOLERANCE_SECONDS``.
* An expired node key still authenticates (TLS + proof-of-possession)
  but only ``get_keys``/``rotate``-class actions are served until the
  client re-authenticates by driving a client-driven rotation. Its
  netmap is empty and peers drop it — revocation-by-expiry.
* Admin rescue on a stranded/expired device: ``extend`` by N minutes
  (default 30), or disable expiry permanently.

Entry fields live on the KeyEngine pubkeys entry:
``expires_at`` (epoch float | None), ``expiry_disabled`` (bool),
``expiry_days`` (the per-device policy for the NEXT rotation). Entries
that predate R2.5 have no ``expires_at`` and NEVER expire until their
next rotation stamps a policy in (no retroactive surprise for the 10
already-enrolled Pis).

Audit events (R2.7 will replace this JSONL seed with the hash-chained
log; keep the surface small: emit/events): ``node_key_expired``,
``node_key_extended``, ``expiry_disabled``, ``node_key_rotated``,
``peer_revoked``, ``peer_unrevoked``.
"""

import json
import os
import threading
import time
from collections import deque
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# Policy constants
# ---------------------------------------------------------------------------

KEY_EXPIRY_DEFAULT_DAYS = 180
KEY_EXPIRY_MIN_DAYS = 1
KEY_EXPIRY_MAX_DAYS = 180
DAY_SECONDS = 86400

# Admin rescue window (Tailscale "Temporarily extend key").
EXTEND_DEFAULT_MINUTES = 30

# Expiry only fires once the clock passes expires_at + tolerance, so a
# device whose clock lags the coordinator's by a few minutes is never
# cut off mid-rotation.
CLOCK_SKEW_TOLERANCE_SECONDS = 300

# MERGE-GAP (R2.5 lifecycle x R2.7 chain): the lifecycle trail is a RAW
# event stream (no seq/hash) and must NOT share a file with the R2.7
# hash-chain audit log — AuditLog.head() would read non-chain tail lines
# and refuse appends. The chain owns audit.jsonl; lifecycle lives in its
# own sidecar (same rule as the PolicyManager's policy-events.jsonl).
# Routing these events INTO the chain is the integrator follow-up.
AUDIT_FILE = "lifecycle-events.jsonl"

# Required lifecycle events (card t_2e23ad0f item 5).
EVENT_EXPIRED = "node_key_expired"
EVENT_EXTENDED = "node_key_extended"
EVENT_EXPIRY_DISABLED = "expiry_disabled"
EVENT_ROTATED = "node_key_rotated"


def validate_expiry_days(days) -> int:
    """Coerce/validate a key_expiry_days value: integer 1..180.

    Raises ValueError (NOT AuthError — callers map it to a protocol
    bad_request) for out-of-range or non-integer values.
    """
    if isinstance(days, bool) or not isinstance(days, int):
        # accept digit-only strings from JSON clients
        if isinstance(days, str) and days.isdigit():
            days = int(days)
        else:
            raise ValueError("key_expiry_days must be an integer")
    if not (KEY_EXPIRY_MIN_DAYS <= days <= KEY_EXPIRY_MAX_DAYS):
        raise ValueError(
            "key_expiry_days must be between %d and %d"
            % (KEY_EXPIRY_MIN_DAYS, KEY_EXPIRY_MAX_DAYS))
    return days


def resolve_expiry(days, tagged: bool, now: float):
    """(expires_at|None, expiry_disabled, expiry_days) for a NEW key.

    - explicit ``days`` (1..180) always wins;
    - tagged devices with no explicit value: expiry DISABLED;
    - everyone else: the 180-day default.
    """
    if days is not None:
        days = validate_expiry_days(days)
        return now + days * DAY_SECONDS, False, days
    if tagged:
        return None, True, None
    return (now + KEY_EXPIRY_DEFAULT_DAYS * DAY_SECONDS, False,
            KEY_EXPIRY_DEFAULT_DAYS)


def entry_expired(entry: Optional[dict], now: float) -> bool:
    """Expiry verdict for a pubkeys entry (absent/None/never entries are
    NOT expired; only a real timestamp past now + tolerance is)."""
    if not entry:
        return False
    expires_at = entry.get("expires_at")
    if expires_at is None:
        return False
    return now > expires_at + CLOCK_SKEW_TOLERANCE_SECONDS


def is_valid_extend_minutes(minutes) -> int:
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        if isinstance(minutes, str) and minutes.isdigit():
            minutes = int(minutes)
        else:
            raise ValueError("minutes must be an integer")
    if not (1 <= minutes <= 24 * 60):
        raise ValueError("minutes must be between 1 and 1440")
    return minutes


# ---------------------------------------------------------------------------
# Audit log (JSONL seed for R2.7's hash-chained log)
# ---------------------------------------------------------------------------

class AuditLog:
    """Append-only JSONL audit events + bounded in-memory mirror.

    One JSON object per line: {"ts": float, "event": str, ...fields}.
    Written owner-only (0600) via the shared private-file helper. R2.7
    upgrades this file to a hash-chained, netflow-correlated log; the
    emit()/events() surface must stay source-compatible.
    """

    def __init__(self, path: str, clock: Optional[Callable[[], float]] = None,
                 buffer_size: int = 1000):
        self.path = path
        self._clock = clock or time.time
        self.lock = threading.Lock()
        self.buffer: deque[dict] = deque(maxlen=buffer_size)
        if os.path.exists(path):
            try:
                with open(path) as f:
                    for line in f:
                        try:
                            self.buffer.append(json.loads(line))
                        except ValueError:
                            continue  # torn tail line from a crash
            except OSError:
                pass

    def emit(self, event: str, **fields):
        record = {"ts": self._clock(), "event": event}
        record.update(fields)
        with self.lock:
            self.buffer.append(record)
            try:
                exists = os.path.exists(self.path)
                flags = os.O_WRONLY | os.O_CREAT | (0 if exists else os.O_EXCL)
                fd = os.open(self.path, flags, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(json.dumps(record, sort_keys=True) + "\n")
                if not exists:
                    os.chmod(self.path, 0o600)
            except OSError:
                pass  # audit must never break the serving path
        return record

    def events(self, event: Optional[str] = None):
        with self.lock:
            items = list(self.buffer)
        if event is None:
            return items
        return [e for e in items if e.get("event") == event]

    def count(self, event: str) -> int:
        return len(self.events(event))
