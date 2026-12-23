"""shomescale audit chain: append-only hash-chained mutation log (P5).

One record per API mutation (and any other audited control-plane event),
each chaining the previous record's hash so tampering or truncation of the
history is detectable with :meth:`AuditChain.verify`.

Landing note (coordination with R2.7 / t_44f8f284): P5 must emit audit
records NOW (acceptance G8 — one record per mutating endpoint, enumerated
from the router table), and R2.7 owns the canonical audit-log evolution
(netflow, read-only audit queries, retention). This module is therefore
the P5 *seam*: a deliberately small, self-contained chain writer with the
record vocabulary R2.7 should adopt (``seq/ts/event_id/actor/action/
target/result/detail/prev/hash``). When R2.7 lands, its module replaces
this one and the API layer switches imports; nothing above this file
knows about the storage details.

Format: JSONL, one object per line, 0600 (private-chain integrity file).
hash = sha256( prev_hash + "|" + canonical_json(record minus hash) ),
hex. Genesis uses prev_hash = "0"*64.
"""

import hashlib
import json
import os
import secrets
import threading
import time
from typing import List, Optional, Tuple

AUDIT_FILENAME = "audit.jsonl"

GENESIS_PREV = "0" * 64


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)


def record_hash(prev: str, record: dict) -> str:
    body = {k: v for k, v in record.items()
            if k not in ("hash", "prev")}
    return hashlib.sha256(
        (prev + "|" + _canonical(body)).encode("utf-8")).hexdigest()


def _action_forms(action: str):
    """Matchable spellings of a recorded audit action: the raw string and
    dotted event vocabularies, so the console can filter with
    'policy.put' and find 'PUT /policy'."""
    raw = str(action).strip()
    out = {raw.lower()}
    parts = raw.split(" ", 1)
    if len(parts) == 2 and parts[1].startswith("/"):
        method = parts[0].lower()
        segs = [s for s in parts[1].strip("/").split("/") if s]
        if segs:
            dotted = ".".join(segs).lower()
            out |= {dotted, dotted + "." + method, method + "." + dotted}
    return out


def _action_matches(record_action, needle) -> bool:
    """Case-insensitive substring match against any accepted spelling."""
    a = str(needle).strip().lower()
    if not a:
        return True
    return any(a in form for form in _action_forms(str(record_action)))


class AuditChain:
    """Thread-safe append-only hash-chained log (JSONL on disk)."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS_PREV
        self._load_tail()

    # -- persistence ------------------------------------------------------
    def _load_tail(self):
        """Recover seq + head hash by streaming the file (never trusts
        a sidecar counter; the file IS the chain)."""
        if not os.path.exists(self.path):
            return
        last: Optional[dict] = None
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = json.loads(line)
                except ValueError:
                    last = None
        if isinstance(last, dict):
            self._seq = int(last.get("seq", 0))
            self._prev = str(last.get("hash", GENESIS_PREV))

    # -- write ------------------------------------------------------------
    def append(self, event: dict) -> dict:
        """Append one audited event. ``event`` keys: actor, action,
        target, result, detail (all optional except action). Returns the
        persisted record. Exactly one call == exactly one record."""
        with self.lock:
            record = {
                "seq": self._seq + 1,
                "ts": round(time.time(), 3),
                "event_id": "evt_" + secrets.token_hex(12),
                "actor": event.get("actor"),
                "action": event.get("action", ""),
                "target": event.get("target", ""),
                "result": event.get("result", "ok"),
                "detail": event.get("detail"),
            }
            record["prev"] = self._prev
            record["hash"] = record_hash(self._prev, record)
            line = json.dumps(record, sort_keys=True,
                              separators=(",", ":"), ensure_ascii=False)
            # Append + fsync: an audited mutation must survive a crash.
            new = not os.path.exists(self.path)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
            if new:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
            self._seq = record["seq"]
            self._prev = record["hash"]
            return record

    # -- read -------------------------------------------------------------
    def tail(self, n: int = 100) -> List[dict]:
        """Last ``n`` records, newest first."""
        n = max(0, min(int(n), 5000))
        out: List[dict] = []
        if n == 0 or not os.path.exists(self.path):
            return out
        with self.lock:
            with open(self.path, "r", encoding="utf-8",
                      errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    out.append(rec)
                    if len(out) > n:
                        out.pop(0)
        out.reverse()
        return out

    def window(self, before_seq: Optional[int] = None,
               limit: int = 50, action: Optional[str] = None
               ) -> Tuple[List[dict], Optional[int]]:
        """Paged window of the chain, newest first (P6 console/logs view).

        Returns ``(records, next_before_seq)``: records have
        ``seq < before_seq`` (or any seq when None), optionally filtered by
        a substring of ``action``, capped at ``limit``; ``next_before_seq``
        is the seq to pass on the following page, or None when exhausted.
        Filtering happens BEFORE capping, so a page is never silently
        short unless the chain is."""
        limit = max(1, min(int(limit), 500))
        out: List[dict] = []
        nxt: Optional[int] = None
        if not os.path.exists(self.path):
            return out, None
        with self.lock:
            with open(self.path, "r", encoding="utf-8",
                      errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    seq = rec.get("seq")
                    if not isinstance(seq, int):
                        continue
                    if before_seq is not None and seq >= before_seq:
                        continue
                    if action:
                        if not _action_matches(rec.get("action", ""),
                                               action):
                            continue
                    out.append(rec)
                    if len(out) > limit:
                        out.pop(0)
        if len(out) < limit:
            nxt = None  # exhausted: no older page exists
        elif out:
            # out is in append (ascending-seq) order here: the OLDEST
            # record of this page is out[0], NOT the last one.
            oldest = out[0].get("seq")
            nxt = int(oldest) if isinstance(oldest, int) else None
        out.reverse()
        return out, nxt

    def verify(self) -> Tuple[bool, int]:
        """Re-walk the chain. Returns (ok, bad_seq); bad_seq = 0 when the
        failure is structural (gap/break at the head) rather than a hash
        mismatch on a specific record."""
        prev = GENESIS_PREV
        expect_seq = 0
        with self.lock:
            if not os.path.exists(self.path):
                return True, 0
            with open(self.path, "r", encoding="utf-8",
                      errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        return False, expect_seq + 1
                    seq = int(rec.get("seq", 0))
                    if seq != expect_seq + 1 or rec.get("prev") != prev:
                        return False, seq
                    if rec.get("hash") != record_hash(prev, rec):
                        return False, seq
                    prev = rec["hash"]
                    expect_seq = seq
        return True, 0
