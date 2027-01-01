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

Also hosts the P9 service-lifecycle half (wait_online, state export/import,
run_update, uninstall_dns), merged in from feat/packaging-t_afa9df49.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import shutil
import tarfile
import time
from collections import deque
from typing import Callable, Optional
import uuid as uuid_mod

import shomescale_state

logger = logging.getLogger(__name__)

# ==========================================================================
# PART 1 — R2.5 key lifecycle (expiry policy + lifecycle audit trail)
# ==========================================================================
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

# MERGE-GAP (R2.5 lifecycle x R2.7 chain) — CLOSED by t_52940d6f:
# the lifecycle trail is a RAW event stream (no seq/hash) and must NOT
# share a file with the R2.7 hash-chain audit log — AuditLog.head() would
# read non-chain tail lines and refuse appends. The chain owns
# audit.jsonl; lifecycle lives in its own sidecar (same rule as the
# PolicyManager's policy-events.jsonl). Chain coverage is provided by
# ANCHORING, not by moving the raw trail: attach_anchor_sink() binds this
# writer to the chain so every appended line also lands as exactly one
# ``sidecar_anchored`` chain event carrying the sha256 of the exact bytes
# written (server.wire_sidecar_anchors does the wiring at startup).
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
        # t_52940d6f chain anchor (see AUDIT_FILE note above): when a
        # sink is attached, every SUCCESSFUL line append also calls
        # sink(line, seq) exactly once, where ``line`` is the exact JSON
        # written and ``seq`` is the 1-based line number in this file.
        # Unwired (default) = zero behaviour change for store-level use.
        self.on_anchor: Optional[Callable[[str, int], None]] = None
        self._anchor_seq = 0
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

    def attach_anchor_sink(self, sink: Optional[Callable[[str, int], None]],
                           start_seq: int = 0) -> None:
        """Bind (or unbind with sink=None) the chain anchor for new lines.

        ``start_seq`` is the number of lines already in the file, so the
        first anchored append carries the correct line number; the whole
        pre-existing history is expected to be covered by a whole-file
        baseline anchor emitted by the wiring side
        (server.wire_sidecar_anchors).
        """
        with self.lock:
            self.on_anchor = sink
            self._anchor_seq = max(0, int(start_seq))

    def emit(self, event: str, **fields):
        record = {"ts": self._clock(), "event": event}
        record.update(fields)
        line = json.dumps(record, sort_keys=True) + "\n"
        anchored = False
        seq = 0
        with self.lock:
            self.buffer.append(record)
            try:
                exists = os.path.exists(self.path)
                flags = os.O_WRONLY | os.O_CREAT | (0 if exists else os.O_EXCL)
                fd = os.open(self.path, flags, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(line)
                if not exists:
                    os.chmod(self.path, 0o600)
            except OSError:
                pass  # audit must never break the serving path
            else:
                if self.on_anchor is not None:
                    self._anchor_seq += 1
                    seq = self._anchor_seq
                    anchored = True
        if anchored:
            # Outside the writer lock: the sink appends to the audit
            # CHAIN (different lock); an anchor failure must never break
            # the serving path or lose the raw sidecar line.
            try:
                self.on_anchor(line, seq)  # type: ignore[misc]
            except Exception:
                logger.exception("sidecar anchor failed for %s seq %d",
                                 self.path, seq)
        return record

    def events(self, event: Optional[str] = None):
        with self.lock:
            items = list(self.buffer)
        if event is None:
            return items
        return [e for e in items if e.get("event") == event]

    def count(self, event: str) -> int:
        return len(self.events(event))

# ==========================================================================
# PART 2 — P9 service lifecycle (wait / export / import / update / uninstall)
# ==========================================================================
# Fields the export schema may carry WITHOUT --with-key. Anything else —
# notably private key material — is only included with the explicit opt-in.
PUBLIC_STATE_FIELDS = ("uuid", "name", "internal_ip", "listen_port",
                       "pubkey", "server", "servers", "safe_mode",
                       "accept_dns", "subnet")
PRIVATE_STATE_FIELDS = ("privkey", "admin_secret")

EXPORT_SCHEMA_VERSION = 1


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

def audit_path() -> str:
    return os.path.join(shomescale_state.state_dir(), "audit.log")


def audit_event(event: str, **fields) -> None:
    """Append one JSON-lines audit record (append-only, fsynced)."""
    rec = {"ts": time.time(), "event": event}
    rec.update(fields)
    try:
        os.makedirs(os.path.dirname(audit_path()), 0o700, exist_ok=True)
        fd = os.open(audit_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass  # audit must never break the primary operation


def read_audit() -> list[dict]:
    try:
        with open(audit_path()) as f:
            return [json.loads(line) for line in f if line.strip()]
    except OSError:
        return []


# ---------------------------------------------------------------------------
# wait
# ---------------------------------------------------------------------------

def wait_online(timeout: float = 10.0, interval: float = 0.25,
                config_path: str | None = None) -> bool:
    """Block until this node is online (registered + tunnel up) or timeout.

    Returns True on success. Used by ``shomescale wait`` and
    ``shomescale-online.service``; exit code is the contract.
    """
    deadline = time.monotonic() + timeout
    while True:
        if _online(config_path):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(interval, max(0.01, deadline - time.monotonic())))


def _online(config_path: str | None) -> bool:
    from client_wireguard import is_up
    cfg_file = config_path or shomescale_state.state_path()
    cfg, _ = shomescale_state.read_json_with_fallback(cfg_file) \
        if os.path.exists(cfg_file) or shomescale_state.is_ephemeral() else (None, None)
    if not cfg or not cfg.get("uuid"):
        return False
    try:
        return bool(is_up())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# export / import
# ---------------------------------------------------------------------------

def export_state(config_path: str, with_key: bool = False) -> dict:
    """Build the export envelope. Without --with-key no private material."""
    cfg, _ = shomescale_state.read_json_with_fallback(config_path)
    if not cfg:
        raise SystemExit(f"no state at {config_path} — nothing to export")
    out = {
        "schema": EXPORT_SCHEMA_VERSION,
        "exported_at": time.time(),
        "shomescale_version": shomescale_state.get_version(),
        "state": {k: cfg[k] for k in PUBLIC_STATE_FIELDS if k in cfg},
    }
    if with_key:
        out["private"] = {k: cfg[k] for k in PRIVATE_STATE_FIELDS if k in cfg}
    return out


def assert_no_private_material(envelope: dict) -> None:
    """Schema guard used by export (defence in depth) and by tests."""
    def walk(node, path=""):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in PRIVATE_STATE_FIELDS or "privkey" in str(k).lower():
                    raise AssertionError(
                        f"private key material at {path}/{k} in a "
                        "keyless export")
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
    walk(envelope)


def import_state(config_path: str, envelope: dict,
                 live_running: bool | None = None) -> dict:
    """Rotate-then-adopt restore with duplicate-identity detection.

    1. Rotate the CURRENT live state into the backup chain first
       (rotate-then-adopt): the pre-import identity is always recoverable.
    2. Adopt the imported state.
    3. Duplicate detection: if the imported uuid equals the uuid of a state
       that is live (was active on this node before the import, or another
       running node shares it — same-host proxy: the pre-import live uuid),
       the adopted identity is ROTATED (fresh uuid + WG keypair) and an
       audit entry records it. Never a silent clone.
    """
    if not isinstance(envelope, dict) or "state" not in envelope:
        raise SystemExit("not a shomescale state export (missing 'state')")
    imported = dict(envelope.get("state") or {})
    imported.update(envelope.get("private") or {})

    pre, _ = shomescale_state.read_json_with_fallback(config_path) \
        if os.path.exists(config_path) else (None, None)

    # 1) rotate-then-adopt: snapshot current state into the backup chain by
    # writing the new file through the rotating writer over the old path.
    if not imported.get("uuid"):
        raise SystemExit("imported state has no uuid — refusing")

    rotated = False
    if pre and pre.get("uuid") == imported.get("uuid"):
        # Duplicate: the identity we are adopting is the one already live
        # here. If a daemon is running, a second holder is about to appear —
        # rotate to a fresh identity instead of cloning.
        if live_running is None:
            live_running = _daemon_alive(config_path)
        if live_running:
            imported = _rotate_identity(imported)
            rotated = True
            audit_event("identity_rotation_duplicate",
                        imported_uuid=envelope["state"].get("uuid"),
                        new_uuid=imported["uuid"],
                        reason="imported uuid already live on this node")
        else:
            audit_event("state_import_duplicate_offline",
                        imported_uuid=envelope["state"].get("uuid"),
                        note="no live daemon; adopted without rotation")
    else:
        audit_event("state_import", uuid=imported.get("uuid"),
                    previous_uuid=(pre or {}).get("uuid"))

    # 2) adopt atomically (writer rotates the pre-import file automatically)
    shomescale_state.write_json_atomic(config_path, imported)
    return {"adopted_uuid": imported.get("uuid"),
            "rotated_identity": rotated,
            "previous_uuid": (pre or {}).get("uuid")}


def _daemon_alive(config_path: str) -> bool:
    pid_file = os.path.join(os.path.dirname(config_path) or ".",
                            "client.pid")
    try:
        with open(pid_file) as f:
            os.kill(int(f.read().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def _rotate_identity(state: dict) -> dict:
    from client_wireguard import generate_keys
    out = dict(state)
    priv, pub = generate_keys()
    out["uuid"] = str(uuid_mod.uuid4())
    out["privkey"] = priv
    out["pubkey"] = pub
    return out


# ---------------------------------------------------------------------------
# update
# ---------------------------------------------------------------------------

def install_root() -> str:
    return os.environ.get("SHOMESCALE_INSTALL_ROOT", "/opt/shomescale")


def update_source_dir() -> str:
    return os.environ.get("SHOMESCALE_UPDATE_DIR",
                          os.path.join(install_root(), "dist"))


def active_version() -> str | None:
    link = os.path.join(install_root(), "active")
    try:
        target = os.path.realpath(link)
        name = os.path.basename(target)
        return name.split("-", 1)[1] if "-" in name else None
    except OSError:
        return None


def marker_path() -> str:
    return shomescale_state.update_marker_path()


def _marker_load() -> dict | None:
    obj, _ = shomescale_state.read_json_with_fallback(marker_path())
    return obj if isinstance(obj, dict) else None


def _parse_ver(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def run_update(target_version: str | None = None, artifact: str | None = None,
               dry_run: bool = False, assume_yes: bool = False,
               recover: bool = False) -> int:
    """Snapshot-guarded update of the *installed* tree (no vendor track).

    Layout: ``$SHOMESCALE_INSTALL_ROOT/<name>-<version>/`` per release and an
    ``active`` symlink.  Artifacts are local tarballs named
    ``shomescale-<version>.tgz`` (found in $SHOMESCALE_UPDATE_DIR) holding a
    top-level dir with the release tree.  Crash semantics: a marker file
    (``update.json``) records the running update; any invocation while a
    stale marker exists first restores the previous active symlink and the
    pre-update state snapshot, so an interrupted update always leaves the
    previous version running.
    """
    root = install_root()
    link = os.path.join(root, "active")
    marker = _marker_load()

    if marker and marker.get("status") == "running":
        recover_update()

    if recover:
        return 0

    # resolve target artifact
    if artifact is None:
        if not target_version:
            print("update: need --version X or an artifact path")
            return 2
        artifact = os.path.join(update_source_dir(),
                                f"shomescale-{target_version}.tgz")
    if not os.path.exists(artifact):
        print(f"update: artifact not found: {artifact}")
        return 2
    mtime_name = os.path.basename(artifact)
    ver: str = str(target_version if target_version
                   else mtime_name[len("shomescale-"):-len(".tgz")])

    current = active_version()
    # Downgrade guard: a target older than UPDATE_MIN_VERSION does not ship
    # `shomescale update` itself — installing it would strand the host.
    import shared
    minv = shared.UPDATE_MIN_VERSION
    try:
        too_old = _parse_ver(ver) < _parse_ver(minv)
        downgrade = current is not None and _parse_ver(ver) < _parse_ver(current)
    except ValueError:
        print(f"update: cannot parse target version {ver!r}")
        return 2
    if too_old or downgrade:
        why = (("target cannot run 'shomescale update' (needs >= "
                + minv) if too_old else f"downgrade from {current}")
        print(f"update: REFUSED — {why}. The downgrade guard will not "
              "install a release that strands future updates; pass the "
              "guard by exporting SHOMESCALE_ALLOW_DOWNGRADE=1 only if you "
              "also restore state manually.")
        if not (downgrade and not too_old
                and os.environ.get("SHOMESCALE_ALLOW_DOWNGRADE") == "1"):
            return 3
        audit_event("update_downgrade_override", from_version=current,
                    to_version=ver)

    probe = _verify_artifact(artifact, ver)
    if probe is not None:
        print(f"update: REFUSED — {probe}")
        return 4

    snap = os.path.join(shomescale_state.state_dir(),
                        f"pre-update-{int(time.time())}")
    plan: dict[str, str] = {
        "from_version": str(current),
        "to_version": ver,
        "artifact": artifact,
        "snapshot": snap,
    }
    if dry_run:
        print(json.dumps({"dry_run": True, **plan,
                          "changes": ["state snapshot",
                                      "install <dir>",
                                      "repoint active symlink"]},
                         indent=2, sort_keys=True))
        audit_event("update_dry_run", **{k: str(v) for k, v in plan.items()})
        return 0
    if not assume_yes:
        print(f"update: will move {current} -> {ver}; pass --yes to apply")
        return 2

    # --- apply -------------------------------------------------------------
    snap = plan["snapshot"]
    os.makedirs(snap, 0o700, exist_ok=True)
    st = shomescale_state.state_path()
    if os.path.exists(st):
        shutil.copy2(st, snap)
        for b in shomescale_state.backup_paths(st):
            shutil.copy2(b, snap)

    incoming = os.path.join(root, f"incoming-{ver}")
    shutil.rmtree(incoming, ignore_errors=True)
    os.makedirs(root, exist_ok=True)
    with tarfile.open(artifact, "r:gz") as tf:
        _safe_extract(tf, incoming)
    inner = os.path.join(incoming, os.listdir(incoming)[0]) \
        if len(os.listdir(incoming)) == 1 else incoming
    staged = os.path.join(root, f"shomescale-{ver}")
    if os.path.exists(staged):
        shutil.rmtree(staged)
    os.replace(inner, staged)

    shomescale_state.write_json_atomic(
        marker_path(), {"status": "running", **{k: str(v) for k, v in plan.items()}},
        rotate=False)
    if os.environ.get("SHOMESCALE_UPDATE_HOOK") == "pause-after-stage":
        # test seam: lets fault-injection SIGKILL between stage and swap
        print("hook:paused", flush=True)
        time.sleep(30)

    prev_active = os.path.realpath(link) if os.path.lexists(link) else None
    tmp_link = link + f".tmp-{os.getpid()}"
    if os.path.lexists(tmp_link):
        os.remove(tmp_link)
    os.symlink(staged, tmp_link)
    os.replace(tmp_link, link)
    _post_swap_hook()

    shomescale_state.write_json_atomic(
        marker_path(), {"status": "ok", **{k: str(v) for k, v in plan.items()}},
        rotate=False)
    audit_event("update_applied", from_version=current, to_version=ver)
    print(f"update: {current} -> {ver} applied "
          f"(state snapshot: {snap})")
    if prev_active and os.path.isdir(prev_active) and prev_active != staged:
        shutil.rmtree(prev_active, ignore_errors=True)
    shutil.rmtree(incoming, ignore_errors=True)
    return 0


def _post_swap_hook() -> None:
    if os.environ.get("SHOMESCALE_UPDATE_HOOK") == "pause-after-swap":
        print("hook:paused", flush=True)
        time.sleep(30)


def _safe_extract(tf: tarfile.TarFile, dest: str) -> None:
    """Unpack an operator-supplied update artifact into dest, fail-closed.

    Refuses (R11-Q7 hardening):
      * path traversal (``..``/absolute member names);
      * any member that is not a plain file or directory — symlinks and
        hardlinks can point outside dest (or at /etc/shadow), device and
        fifo members can hang or shadow host paths.
    On CPython >=3.12 (and 3.11.4/3.10.12/3.9.17 security backports) the
    built-in ``filter="data"`` additionally drops uid/gid and setuid bits;
    on older interpreters the pre-validation above is the guarantee.
    """
    members = []
    for m in tf.getmembers():
        name = os.path.normpath(m.name)
        if name.startswith("..") or os.path.isabs(name):
            raise SystemExit(
                f"update: refusing path traversal in artifact: {m.name}")
        if not (m.isfile() or m.isdir()):
            raise SystemExit(
                "update: refusing non-regular member in artifact: "
                f"{m.name} (type {m.type!r})")
        members.append(m)
    try:
        tf.extractall(dest, members=members,  # noqa: S202 reason="members pre-validated above (traversal + non-regular refusal) and screened again by filter='data'"
                      filter="data")  # py3.12+/security backports
    except TypeError:  # py<3.9.17/3.11.4: no filter kwarg; pre-validated
        tf.extractall(dest, members=members)  # noqa: S202 reason="members pre-validated above: no traversal, no symlinks/hardlinks/devices/fifos"


def _verify_artifact(artifact: str, ver: str) -> str | None:
    """Return a refusal reason or None. Checks version metadata inside tar."""
    import shared
    try:
        with tarfile.open(artifact, "r:gz") as tf:
            names = tf.getnames()
            shared_member = next((n for n in names
                                  if n.endswith("shared.py")
                                  and n.count("/") <= 1), None)
            if shared_member is None:
                return "artifact has no shared.py at its root"
            f = tf.extractfile(shared_member)
            if f is None:
                return "shared.py member is not a regular file"
            src = f.read().decode("utf-8")
    except (OSError, tarfile.TarError) as e:
        return f"unreadable artifact: {e}"
    if f'VERSION = "{ver}"' not in src and f"VERSION = '{ver}'" not in src:
        return f"artifact version metadata != {ver}"
    import re
    if not re.search(rf"UPDATE_MIN_VERSION\s*=\s*[\"']{re.escape(shared.UPDATE_MIN_VERSION)}[\"']",
                     src):
        # Any release without update capability must not be installable.
        if "UPDATE_MIN_VERSION" not in src:
            return "target release lacks update capability (no UPDATE_MIN_VERSION)"
    return None


def recover_update() -> dict:
    """Undo an interrupted update: restore active symlink + state snapshot."""
    marker = _marker_load()
    if not marker or marker.get("status") != "running":
        return {"recovered": False}
    root = install_root()
    link = os.path.join(root, "active")
    restored_link = False
    prev = marker.get("from_version")
    if prev:
        prev_dir = os.path.join(root, f"shomescale-{prev}")
        if os.path.isdir(prev_dir):
            tmp = link + f".tmp-{os.getpid()}"
            if os.path.lexists(tmp):
                os.remove(tmp)
            os.symlink(prev_dir, tmp)
            os.replace(tmp, link)
            restored_link = True
    snap = marker.get("snapshot")
    restored_state = False
    if snap and os.path.isdir(snap):
        st = shomescale_state.state_path()
        src = os.path.join(snap, os.path.basename(st))
        if os.path.exists(src):
            shutil.copy2(src, st + ".recovered")
            # adopt recovered copy through the atomic writer too
            with open(st + ".recovered") as f:
                shomescale_state.write_json_atomic(st, json.load(f))
            os.remove(st + ".recovered")
            restored_state = True
    to_v = marker.get("to_version")
    if to_v:
        shutil.rmtree(os.path.join(root, f"shomescale-{to_v}"),
                      ignore_errors=True)
        shutil.rmtree(os.path.join(root, f"incoming-{to_v}"),
                      ignore_errors=True)
    shomescale_state.write_json_atomic(
        marker_path(), {**marker, "status": "recovered"}, rotate=False)
    audit_event("update_recovered", from_version=prev, to_version=to_v,
                restored_link=restored_link, restored_state=restored_state)
    print(f"update: recovered interrupted update to {to_v}; "
          f"active is {prev}")
    return {"recovered": True, "restored_link": restored_link,
            "restored_state": restored_state}


# ---------------------------------------------------------------------------
# uninstall (package prerm hook)
# ---------------------------------------------------------------------------

def uninstall_dns() -> int:
    """Revert the resolver adapter FIRST, before any package removal.

    Delegates to client_dns.clean_dns(): adapter rollback is preserve-rule
    aware and idempotent, so running it when nothing was applied is a no-op
    that leaves /etc/resolv.conf byte-identical and never touches a foreign
    dnsmasq process.
    """
    try:
        from client_dns import clean_dns
        clean_dns()
        audit_event("uninstall_dns_reverted")
        return 0
    except Exception as e:  # never block a package purge on DNS state
        print(f"uninstall-dns: warning: {e}")
        audit_event("uninstall_dns_failed", error=str(e))
        return 0
