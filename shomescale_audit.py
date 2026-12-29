#!/usr/bin/env python3
"""shomescale configuration audit log (R2.7, design §12).

Append-only, hash-chained JSONL audit trail. Every *configuration-mutating*
protocol action and every policy change lands here as exactly one event,
so "who changed what, when, and as whom" survives independently of the
operational logs (``logger.info``) and of mutable state (peers.json).

Guarantees
----------
* **Hash chain**: ``hash = sha256(canonical(event_without_hash))`` and
  ``prev_hash`` chains to the previous event's hash (genesis chains from
  ``"0"*64``). Any in-place edit, insertion, or reorder of any field of
  any record breaks the chain. A truncated *tail* is not detectable by
  the chain alone — signed checkpoints (design §12 "Checkpoint signing")
  close that gap: ``checkpoint()`` records the head (seq, hash) under a
  keyed BLAKE2b MAC, so truncation is detected by ``verify()``.
* **Authenticated actor only**: events are constructed through
  :class:`Actor` factories that take SERVER-VERIFIED identities (the
  uuid returned by the wg-keyproof handshake, the admin record returned
  by the admin-HMAC handshake, or an explicit local-server identity).
  A client-supplied string can never become an actor: :class:`Actor`
  validates the type enum and the server code paths never pass request
  fields into it.
* **Always on**: there is no flag to disable the chain. Retention is
  90 days (mirrors the Tailscale audit window) and expiry means an
  explicit *archive* move — never a silent drop.
* **Startup integrity**: :class:`AuditLog` verifies the whole chain when
  opened in server mode and raises :class:`ChainBroken` — the server
  refuses to start on a broken chain rather than appending to evidence
  it cannot vouch for.

Scope notes (kanban t_44f8f284)
-------------------------------
* Netflow is **not** part of this module: the R4 reconciliation moved flow
  accounting to its own card (t_45b8bd65, ADR-0013) so the product keeps
  exactly ONE flow subsystem. Nothing here captures network traffic.
* The action catalogue reserves the R5 §5.2 SSH/ingress event names
  (``ssh_cert_issued`` ... ``acme_failed``) and the R2.6 ``lock_*``
  family so those stages emit into this chain without schema change.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

AUDIT_FILE = "audit.jsonl"
ANCHOR_FILE = "audit.anchor.json"
ARCHIVE_FILE = "audit-archive.jsonl"
CHECKPOINT_FILE = "audit.checkpoints.jsonl"
CHECKPOINT_KEY_FILE = "audit.key"

GENESIS_HASH = "0" * 64
RETENTION_DAYS = 90
AUDIT_VERSION = 1

# ---------------------------------------------------------------------------
# Action catalogue
# ---------------------------------------------------------------------------
# Every audit action must appear here; AuditLog.append refuses unknown
# actions (typo protection at the ONE write boundary). The catalogue is
# intentionally larger than today's protocol surface: stages R2.4/R2.5/
# R2.6 and R5 emit into this chain, and the event names were fixed by
# their designs (R2 §12 catalogue + R5 §5.2 alignment delta). Extending
# the catalogue later is backward compatible: old records do not embed
# the catalogue, only the action name.
ACTION_CATALOG: frozenset = frozenset({
    # devices / enrollment (R2.4 lands the *_approved/_pending paths)
    "device_enrolled",
    "device_approved",
    "device_pending",
    "device_deleted",
    "tag_applied",
    "tag_removed",
    # policy (R2.3/R2.7): full before/after text in diff
    "policy_applied",
    "policy_rejected",
    # keys (R2.5 lands expired/extended/expiry_disabled)
    "key_created",
    "key_revoked",
    "node_key_rotated",
    "node_key_expired",
    "node_key_extended",
    "expiry_disabled",
    "revoked",
    "unrevoked",
    # node TLS leaves (R2.8): explicit/renewal issuance via the peer
    # `ca_issue` action; enrollment auto-issue rides device_enrolled
    "ca_cert_issued",
    # admin credentials
    "admin_created",
    "admin_revoked",
    # routes (S2 approvals are configuration changes)
    "route_approved",
    "route_revoked",
    # exit nodes (S3-B approvals are configuration changes, same family)
    "exit_node_approved",
    "exit_node_revoked",
    # Tailnet Lock analogue (R2.6). The design fixed the family prefix
    # (``lock_*``); concrete names below are what R2.6 is expected to
    # emit — extend as the AUM set grows.
    "lock_enabled",
    "lock_disabled",
    "lock_node_approved",
    "lock_node_rejected",
    "lock_aum_applied",
    "lock_disable_secret_issued",
    # SSH short-lived certificates (R5 §5.2 delta, verbatim names)
    "ssh_cert_issued",
    "ssh_cert_denied",
    "ssh_krl_published",
    # public ingress (R5 §5.2 delta, verbatim names)
    "funnel_created",
    "funnel_removed",
    "funnel_rate_limited",
    "acme_issued",
    "acme_failed",
    # ---- integration-train completion (t_52940d6f) --------------------
    # The train merged stages whose ROUTE_TABLE audit names never made it
    # into this catalogue; AuditLog.append refused them and _emit_audit
    # logged CRITICAL — evidence silently missing. Completing the
    # catalogue closes that class of bug (a G8 test now pins every
    # CONFIG-class ROUTE_TABLE name to this set).
    # R2.4 enrollment plane (auth keys + device approval workflow)
    "auth_key_created",
    "auth_key_revoked",
    "device_unapproved",
    "approval_mode_changed",
    # R2.5 key-lifecycle admin plane (raw lifecycle trail is anchored
    # separately via sidecar_anchored)
    "key_extended",
    "key_expiry_changed",
    # S6 peer self-service logout (emitted by the owning peer path)
    "device_logged_out",
    # R2.6 lock relay PUBLISH pair: the coordinator mutates the relayed
    # AUM chain / sig store even though it stays opaque (lock_aum_applied
    # above is the NODE-side event; publish is the coordinator-side one).
    "lock_aum_published",
    "nodekey_sig_published",
    # P2 DNS / device prefs / S2b route-selection policy changes
    "device_prefs_updated",
    "dns_policy_updated",
    "route_policy_updated",
    # t_52940d6f sidecar anchoring: one event per appended line of
    # lifecycle-events.jsonl / policy-events.jsonl (and a whole-file
    # baseline at wire time), carrying the sha256 of the exact bytes.
    "sidecar_anchored",
})

ACTOR_TYPES = ("user", "device", "server", "authkey")


class AuditError(Exception):
    """Programming/validation error at the audit boundary."""


class ChainBroken(AuditError):
    """The hash chain does not verify: refuse to start, investigate."""

    def __init__(self, problems: List[str]):
        super().__init__("; ".join(problems) or "audit chain broken")
        self.problems = problems


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

class Actor:
    """An AUTHENTICATED principal. Never construct from request fields.

    The server builds Actors exclusively from values produced by its own
    auth gates: the uuid verified by ``_auth_peer`` (wg-keyproof), the
    admin record verified by ``_auth_admin`` (admin-HMAC), or an explicit
    local-process identity (CLI). There is deliberately no public
    constructor that accepts an arbitrary type+id pair from wire data:
    ``peer``/``admin``/``server``/``authkey`` are the only factories and
    each takes a server-side source.
    """

    __slots__ = ("type", "id")

    def __init__(self, type_: str, id_: str):
        if type_ not in ACTOR_TYPES:
            raise AuditError(f"unknown actor type: {type_!r}")
        if not isinstance(id_, str) or not id_:
            raise AuditError("actor id must be a non-empty string")
        self.type = type_
        self.id = id_

    @classmethod
    def peer(cls, authenticated_uuid: str) -> "Actor":
        """A device that passed the wg-keyproof possession check."""
        return cls("device", str(authenticated_uuid))

    @classmethod
    def admin(cls, verified_record: Dict[str, Any]) -> "Actor":
        """An admin credential that passed admin-HMAC + scope checks.

        ``verified_record`` is the record returned by
        ``AdminEngine.verify_proof`` (server-side store), keyed by the
        admin id — never the request's self-declared admin_id string.
        """
        return cls("user", str(verified_record["id"]))

    @classmethod
    def server(cls, what: str) -> "Actor":
        """The server process itself (CLI runs, timers, bootstrap)."""
        return cls("server", str(what))

    @classmethod
    def authkey(cls, label: str) -> "Actor":
        """An enrollment/auth key principal. ``label`` must be a
        NON-SECRET handle (id or hash prefix), never the key itself."""
        return cls("authkey", str(label))

    def to_dict(self) -> Dict[str, str]:
        return {"type": self.type, "id": self.id}


def enroll_key_actor(enroll_token: Optional[str]) -> Actor:
    """Actor for a bootstrap register under the enrollment-token gate.

    The token VALUE never enters the log — only a non-reversible,
    non-secret-looking handle (sha256 prefix) so events stay joinable
    to the key that was configured without exposing it.
    """
    if enroll_token:
        digest = hashlib.sha256(enroll_token.encode()).hexdigest()[:12]
        return Actor.authkey("enroll:" + digest)
    return Actor.server("bootstrap-open")


# ---------------------------------------------------------------------------
# Canonicalisation / hashing
# ---------------------------------------------------------------------------

def canonical_bytes(event: Dict[str, Any]) -> bytes:
    """Deterministic JSON encoding used as the hash pre-image."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def event_hash(event_without_hash: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(event_without_hash)).hexdigest()


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds") \
        .replace("+00:00", "Z")


def _iso_to_epoch(ts: str) -> float:
    """Parse an event/export timestamp. Tolerates Z and +HH:MM offsets."""
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError) as e:
        raise AuditError(f"bad timestamp: {ts!r}") from e


def _resolve_time(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return _iso_to_epoch(value)


# Public aliases (used by the dashboard's audit view filters).
iso_to_epoch = _iso_to_epoch
resolve_time = _resolve_time


# ---------------------------------------------------------------------------
# Low-level file helpers
# ---------------------------------------------------------------------------

def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _read_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return [ln for ln in f.read().splitlines() if ln.strip()]


def _tail_line(path: str) -> Optional[str]:
    """Last non-empty line without reading a large file whole."""
    if not os.path.exists(path):
        return None
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size <= 1 << 20:
            data = f.read()
        else:
            f.seek(max(0, size - (1 << 16)))
            data = f.read()
    lines = [ln for ln in data.decode("utf-8", "replace").splitlines()
             if ln.strip()]
    return lines[-1] if lines else None


def _atomic_write(path: str, data: str) -> None:
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-audit-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(path)


# ---------------------------------------------------------------------------
# Checkpoints (truncation detection)
# ---------------------------------------------------------------------------

class Checkpoints:
    """Keyed-BLAKE2b checkpoint chain alongside the audit log.

    A checkpoint binds (seq, head_hash). The chain alone cannot prove the
    log was never *shortened at the tail*; checkpoints can, because they
    assert a head that must still be reachable. The MAC key lives in a
    separate 0600 file: an attacker with write access to audit.jsonl but
    not the key cannot forge a checkpoint set consistent with a truncated
    log. (The design allowed Ed25519; runtime here is stdlib-only, so a
    keyed hash is the BLAKE2b option the design explicitly permits.)
    """

    def __init__(self, base_dir: str):
        self.path = os.path.join(base_dir, CHECKPOINT_FILE)
        self.key_file = os.path.join(base_dir, CHECKPOINT_KEY_FILE)

    def _key(self) -> bytes:
        try:
            fd = os.open(self.key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                         0o600)
            with os.fdopen(fd, "wb") as f:
                key = os.urandom(32)
                f.write(key)
            return key
        except FileExistsError:
            with open(self.key_file, "rb") as f:
                return f.read()

    def _mac(self, record: Dict[str, Any], key: bytes) -> str:
        body = {k: v for k, v in record.items()
                if k not in ("mac", "hash")}
        return hashlib.blake2b(canonical_bytes(body), key=key,
                               digest_size=32).hexdigest()

    def append(self, seq: int, head_hash: str) -> Dict[str, Any]:
        lines = _read_lines(self.path)
        prev = "0" * 64
        if lines:
            last = json.loads(lines[-1])
            prev = last.get("hash", "0" * 64)
        record: Dict[str, Any] = {
            "v": AUDIT_VERSION,
            "ts": _utcnow_iso(),
            "seq": seq,
            "head_hash": head_hash,
            "prev_ckpt": prev,
        }
        key = self._key()
        record["mac"] = self._mac(record, key)
        record["hash"] = event_hash({k: v for k, v in record.items()
                                     if k != "hash"})
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        return record

    def verify(self, resolve_head) -> List[str]:
        """Verify checkpoint MACs/chaining and reachability of each head.

        ``resolve_head(seq) -> Optional[str]`` must return the hash of the
        audit record with that seq across live+archive, or None if the
        log (including archives) no longer contains that seq — the
        truncation signal.
        """
        problems: List[str] = []
        lines = _read_lines(self.path)
        if not lines:
            return problems
        key = self._key()
        prev = "0" * 64
        for i, line in enumerate(lines):
            try:
                rec = json.loads(line)
            except ValueError:
                problems.append(f"checkpoint line {i + 1} is not JSON")
                continue
            mac = rec.get("mac")
            body = {k: v for k, v in rec.items()
                    if k not in ("mac", "hash")}
            if not isinstance(mac, str) or \
                    not _consteq(mac, self._mac(body, key)):
                problems.append(
                    f"checkpoint line {i + 1}: MAC invalid (key rotated? "
                    f"file edited?)")
                continue
            if rec.get("prev_ckpt") != prev:
                problems.append(
                    f"checkpoint line {i + 1}: prev_ckpt mismatch")
            prev = rec.get("hash", "")
            head = resolve_head(int(rec.get("seq", -1)))
            if head is None:
                problems.append(
                    f"checkpoint at seq {rec.get('seq')}: log no longer "
                    f"contains that seq — TRUNCATION (records were "
                    f"deleted from the tail)")
            elif head != rec.get("head_hash"):
                problems.append(
                    f"checkpoint at seq {rec.get('seq')}: head hash "
                    f"mismatch — records rewritten at/before the "
                    f"checkpoint")
        return problems


def _consteq(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------------------
# The audit log
# ---------------------------------------------------------------------------

class VerifyResult:
    def __init__(self, ok: bool, problems: List[str], head_seq: int,
                 head_hash: str):
        self.ok = ok
        self.problems = problems
        self.head_seq = head_seq
        self.head_hash = head_hash

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "problems": self.problems,
                "head_seq": self.head_seq, "head_hash": self.head_hash}


class AuditLog:
    """Append-only hash-chained JSONL audit log bound to one directory.

    Files (all alongside peers.json, all 0600):
      audit.jsonl            the live chain
      audit-archive.jsonl    retention archive (append-only, chain-continuity
                             kept via the anchor)
      audit.anchor.json      {through_seq, last_hash, archive}: where the
                             live chain resumes after archival
      audit.checkpoints.jsonl + audit.key   truncation evidence
    """

    def __init__(self, path: str, retention_days: int = RETENTION_DAYS,
                 require_valid: bool = True):
        self.path = os.path.abspath(path)
        self.base_dir = os.path.dirname(self.path)
        self.retention_days = retention_days
        self.anchor_path = os.path.join(self.base_dir, ANCHOR_FILE)
        self.archive_path = os.path.join(self.base_dir, ARCHIVE_FILE)
        self.checkpoints = Checkpoints(self.base_dir)
        self._lock = threading.Lock()
        if require_valid:
            res = self.verify()
            if not res.ok:
                raise ChainBroken(res.problems)

    # -- state ------------------------------------------------------------

    def _anchor(self) -> Optional[Dict[str, Any]]:
        try:
            with open(self.anchor_path) as f:
                a = json.load(f)
            return {"through_seq": int(a["through_seq"]),
                    "last_hash": str(a["last_hash"])}
        except (OSError, ValueError, KeyError):
            return None

    def head(self) -> Tuple[int, str]:
        """(next_seq, prev_hash) derived from under the append lock."""
        anchor = self._anchor()
        tail = _tail_line(self.path)
        if tail is None:
            if anchor is None:
                return 1, GENESIS_HASH
            return anchor["through_seq"] + 1, anchor["last_hash"]
        try:
            last = json.loads(tail)
            return int(last["seq"]) + 1, str(last["hash"])
        except (ValueError, KeyError) as e:
            raise AuditError("audit log tail is corrupt; refusing to append") \
                from e

    def live_records(self) -> List[Dict[str, Any]]:
        out = []
        for line in _read_lines(self.path):
            out.append(json.loads(line))  # raises ValueError -> caller guards
        return out

    # -- append ------------------------------------------------------------

    def append(self, action: str, actor: Actor, target: Optional[Dict[str, str]] = None,
               diff: Optional[Dict[str, Any]] = None,
               details: Optional[Dict[str, Any]] = None,
               policy_version: Optional[int] = None,
               policy_hash: Optional[str] = None,
               policy_epoch: Optional[int] = None,
               ts: Optional[float] = None) -> Dict[str, Any]:
        """Append one event. The ONLY write path into the live chain.

        ``action`` must be in ACTION_CATALOG; ``actor`` must be an Actor
        built from a server-verified identity. Raises AuditError on
        validation failure (no partial writes).
        """
        if action not in ACTION_CATALOG:
            raise AuditError(f"audit action not in catalogue: {action!r}")
        if not isinstance(actor, Actor):
            raise AuditError(
                "actor must be a server-built Actor (authenticated "
                "identity), not a raw string/dict")
        if diff is not None:
            if not isinstance(diff, dict) or \
                    not all(k in diff for k in ("before", "after")):
                raise AuditError("diff must carry before/after verbatim")
        target = target or {"type": "tailnet", "id": "default"}
        event: Dict[str, Any] = {
            "v": AUDIT_VERSION,
            "ts": (_utcnow_iso() if ts is None else
                   datetime.fromtimestamp(ts, timezone.utc)
                   .isoformat(timespec="microseconds").replace("+00:00", "Z")),
            "actor": actor.to_dict(),
            "action": action,
            "target": {"type": str(target.get("type", "unknown")),
                       "id": str(target.get("id", "unknown"))},
            "diff": diff,
            "details": details,
            "policy_version": policy_version,
            "policy_hash": policy_hash,
            "policy_epoch": policy_epoch,
        }
        with self._lock:
            fd = os.open(self.path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                seq, prev_hash = self.head()
                event["seq"] = seq
                event["prev_hash"] = prev_hash
                event["hash"] = event_hash(event)
                # Compact one-line JSON: the hash pre-image is canonical
                # regardless of storage separators, and a byte-edit of the
                # stored line (the sed-tamper model) always collides with
                # a field value, never hides in separator whitespace.
                os.write(fd, (json.dumps(event, sort_keys=True,
                                         separators=(",", ":")) + "\n")
                         .encode())
                os.fsync(fd)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        return event

    # -- verify ------------------------------------------------------------

    def verify(self, include_checkpoints: bool = True) -> VerifyResult:
        """Full chain verification: per-record hash, chaining, gaps.

        Handles the retention anchor: after archival the live file starts
        at a resume point instead of genesis. If the anchor file was lost
        mid-archive it is rebuilt from the archive (archive bytes are
        immutable, so this cannot launder a tamper: the rebuilt anchor
        must hash-match the archive tail AND the live head's prev_hash).
        """
        problems: List[str] = []
        raw_lines = _read_lines(self.path)
        records: List[Dict[str, Any]] = []
        for i, line in enumerate(raw_lines):
            try:
                records.append(json.loads(line))
            except ValueError:
                problems.append(f"line {i + 1}: not valid JSON")
        anchor = self._anchor()
        if anchor is None and records:
            anchor = self._maybe_rebuild_anchor(records)
        expect_prev = anchor["last_hash"] if anchor else GENESIS_HASH
        expect_seq = (anchor["through_seq"] + 1) if anchor else 1
        for i, rec in enumerate(records):
            n = i + 1
            stored_hash = rec.get("hash")
            body = {k: v for k, v in rec.items() if k != "hash"}
            if not isinstance(stored_hash, str) or \
                    not _consteq(stored_hash, event_hash(body)):
                problems.append(
                    f"seq {rec.get('seq', f'? (line {n})')}: hash "
                    f"mismatch — record content was edited")
                continue
            if rec.get("prev_hash") != expect_prev:
                problems.append(
                    f"seq {rec.get('seq', n)}: prev_hash does not chain "
                    f"(insertion, deletion or reorder)")
            elif rec.get("seq") != expect_seq:
                problems.append(
                    f"line {n}: seq {rec.get('seq')} is not {expect_seq} "
                    f"(gap or reorder)")
            else:
                expect_prev = stored_hash
                expect_seq = rec["seq"] + 1
        head_seq = int(records[-1].get("seq", 0)) if records else 0
        head_hash = str(records[-1].get("hash") or (
            anchor["last_hash"] if anchor else GENESIS_HASH)) \
            if records else (anchor["last_hash"] if anchor else GENESIS_HASH)
        if include_checkpoints:
            problems.extend(self.checkpoints.verify(self._resolve_head))
        return VerifyResult(not problems, problems, int(head_seq),
                            str(head_hash))

    def _maybe_rebuild_anchor(self, records: List[Dict[str, Any]]) \
            -> Optional[Dict[str, Any]]:
        """Anchor lost? Reconstruct from the archive when the evidence is
        unambiguous (archive tail chains into the live head)."""
        if not records or not os.path.exists(self.archive_path):
            return None
        try:
            arch = [json.loads(ln) for ln in _read_lines(self.archive_path)]
        except ValueError:
            return None
        if not arch:
            return None
        # verify archive chain from genesis
        prev = GENESIS_HASH
        for rec in arch:
            body = {k: v for k, v in rec.items() if k != "hash"}
            if rec.get("prev_hash") != prev or \
                    rec.get("hash") != event_hash(body):
                return None
            prev = rec["hash"]
        last = arch[-1]
        if records[0].get("prev_hash") != last["hash"] or \
                records[0].get("seq") != last["seq"] + 1:
            return None
        rebuilt = {"through_seq": last["seq"], "last_hash": last["hash"]}
        try:
            _atomic_write(self.anchor_path, json.dumps(rebuilt))
        except OSError:
            pass
        return rebuilt

    def _resolve_head(self, seq: int) -> Optional[str]:
        """Hash of the record with this seq across live+archive (None =
        the seq no longer exists anywhere: truncation)."""
        try:
            records = self.live_records()
        except ValueError:
            records = []
        for rec in records:
            if rec.get("seq") == seq:
                return rec.get("hash")
        try:
            for ln in _read_lines(self.archive_path):
                rec = json.loads(ln)
                if rec.get("seq") == seq:
                    return rec.get("hash")
        except ValueError:
            return None
        return None

    # -- export ------------------------------------------------------------

    def export(self, since: Optional[str] = None, until: Optional[str] = None,
               out_path: Optional[str] = None) -> List[str]:
        """Verbatim JSONL lines with since <= ts <= until.

        Covers the live chain AND the retention archive (an operator
        exporting a 200-day window must not silently get only the last
        90 days). Lines are emitted BYTE-IDENTICAL — hashes must survive
        the round trip — and ordered by seq, deduplicated by seq.
        """
        lo = _resolve_time(since)
        hi = _resolve_time(until)
        by_seq: Dict[int, str] = {}
        overflow: List[str] = []  # unparseable: export, never drop silently

        def _collect(lines: List[str]) -> None:
            for ln in lines:
                try:
                    rec = json.loads(ln)
                    seq = int(rec["seq"])
                    ts = _iso_to_epoch(rec["ts"])
                except (ValueError, KeyError, TypeError, AuditError):
                    overflow.append(ln)
                    continue
                if (lo is not None and ts < lo) or (hi is not None and ts > hi):
                    continue
                by_seq.setdefault(seq, ln)

        _collect(_read_lines(self.archive_path))
        _collect(_read_lines(self.path))
        kept = [by_seq[s] for s in sorted(by_seq)] + overflow
        payload = "".join(ln + "\n" for ln in kept)
        if out_path:
            _atomic_write(out_path, payload)
        return kept

    # -- retention ------------------------------------------------------------

    def apply_retention(self, now: Optional[float] = None) -> int:
        """Move events older than the retention window into the archive.

        NEVER drops: events are appended to audit-archive.jsonl first and
        only then removed from the live file; the anchor records where the
        live chain resumes so verification continues across the seam.
        Returns the number of archived events.
        """
        now = now if now is not None else time.time()
        cutoff = now - self.retention_days * 86400
        with self._lock:
            lines = _read_lines(self.path)
            if not lines:
                return 0
            old: List[Tuple[Dict[str, Any], str]] = []
            keep: List[str] = []
            for ln in lines:
                try:
                    rec = json.loads(ln)
                    ts = _iso_to_epoch(rec["ts"])
                except (ValueError, KeyError, AuditError):
                    keep.append(ln)
                    continue
                if ts < cutoff:
                    # Only the oldest contiguous expired prefix may be
                    # archived: an expired record AFTER a fresh one means
                    # out-of-order timestamps — archive nothing rather
                    # than cut a hole into the chain.
                    if keep:
                        return 0
                    old.append((rec, ln))
                else:
                    keep.append(ln)
            if not old:
                return 0
            # 1) archive first (idempotent: skip seqs already archived)
            existing_seqs = set()
            for ln in _read_lines(self.archive_path):
                try:
                    existing_seqs.add(json.loads(ln)["seq"])
                except (ValueError, KeyError):
                    pass
            with open(self.archive_path, "a", encoding="utf-8") as af:
                for rec, ln in old:  # verbatim bytes preserve the hashes
                    if rec["seq"] not in existing_seqs:
                        af.write(ln + "\n")
                af.flush()
                os.fsync(af.fileno())
            # 2) rebuild live file + anchor atomically as a pair
            last_rec = old[-1][0]
            anchor = {"through_seq": last_rec["seq"],
                      "last_hash": last_rec["hash"],
                      "archive": os.path.basename(self.archive_path)}
            _atomic_write(self.anchor_path, json.dumps(anchor))
            _atomic_write(self.path, "".join(ln + "\n" for ln in keep))
            return len(old)

    def checkpoint(self) -> Dict[str, Any]:
        seq, head = self.head()
        # head() returns the NEXT seq; checkpoints bind the LAST event.
        last_seq, last_hash = seq - 1, head
        if last_seq < 1:
            raise AuditError("nothing to checkpoint: the audit log is empty")
        return self.checkpoints.append(last_seq, last_hash)

    def iter_events(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        try:
            records = self.live_records()
        except ValueError:
            return []
        if limit is not None and limit >= 0:
            return records[-limit:]
        return records


# ---------------------------------------------------------------------------
# CLI plumbing shared with server.py (`server audit verify|export|...`)
# ---------------------------------------------------------------------------

def audit_path_for(peers_file: str) -> str:
    base = os.path.dirname(os.path.abspath(peers_file))
    return os.path.join(base, AUDIT_FILE)


def cli_verify(path: str) -> int:
    """Exit 0 on a valid chain, 1 on any breakage (used by acceptance)."""
    log = AuditLog(path, require_valid=False)
    res = log.verify()
    if res.ok:
        print(f"audit chain OK: {res.head_seq} events, head {res.head_hash[:16]}…")
        return 0
    for p in res.problems:
        print(f"BROKEN: {p}")
    return 1


def cli_export(path: str, since: Optional[str], until: Optional[str],
               out_path: Optional[str]) -> int:
    log = AuditLog(path, require_valid=False)
    lines = log.export(since=since, until=until, out_path=out_path)
    if out_path:
        print(f"exported {len(lines)} events to {out_path}")
    else:
        for ln in lines:
            print(ln)
    return 0


def cli_archive(path: str) -> int:
    log = AuditLog(path, require_valid=False)
    n = log.apply_retention()
    print(f"archived {n} events (retention {log.retention_days} days)")
    return 0


def cli_checkpoint(path: str) -> int:
    log = AuditLog(path, require_valid=False)
    rec = log.checkpoint()
    print(f"checkpoint at seq {rec['seq']} head {rec['head_hash'][:16]}…")
    return 0


# ===========================================================================
# PART 2 — P5 API audit chain (AuditChain). Appended on the parity-train
# integration: R2.7's AuditLog above is the canonical CONFIG chain
# (audit.jsonl); the P5 API layer keeps its own chain writer with the
# seq/event_id vocabulary its router, webhooks and console depend on. The
# two chains live in SEPARATE files (AUDIT_FILENAME below) so a
# record-schema mix can never corrupt either chain.
# ===========================================================================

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
target/result/detail/prev/hash``). On the parity train R2.7 landed as the
canonical CONFIG chain; full unification (API mutations appending through
AuditLog with an extended ACTION_CATALOG and an event_id on the record) is
a tracked follow-up, so until then this seam writes its own chain file
(api_audit.jsonl) next to — never inside — the R2.7 trail.

Format: JSONL, one object per line, 0600 (private-chain integrity file).
hash = sha256( prev_hash + "|" + canonical_json(record minus hash) ),
hex. Genesis uses prev_hash = "0"*64.
"""

# The API chain must NOT share audit.jsonl with the R2.7 AuditLog:
# different record schema, different hash pre-image — a shared file
# breaks both chains' verification.
AUDIT_FILENAME = "api_audit.jsonl"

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
