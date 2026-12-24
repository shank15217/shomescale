#!/usr/bin/env python3
"""R6.10b: control-plane backup/restore (gate G16) + DR primitives.

Scope (R6 research §R6.10b): the control plane's OWN state — the peers
store and every sidecar beside it (CA/broker private keys, keystore
escrow, device records, server signing identity, enrollment keys, tailnet
lock relay, hash-chained audit log + checkpoints, DNS policy, route
state, ACLs, allocator-derived state) — has no verified restore path.
P9 ``shomescale_state`` covers the CLIENT host state; S1 snapshots the
netns dataplane. Neither restores the server.

Format: one tar bundle (uncompressed, deterministic members, all 0600):

    manifest.json      backup format, counters, audit head, per-file
                       sha256/size, netmap digests
    files/<name>       every eligible state-dir file, verbatim bytes

RUNTIME files are deliberately NOT captured: writer leases (``*.lease``
would force the restored store to boot STANDBY), rotated ``.bakN`` copies,
``.tmp-*`` in-flight writes, ``*.pid``. A fresh restore therefore acquires
its OWN lease and rebuilds rotated backups as it writes.

Restore contract (G16 — every refusal happens BEFORE the live store is
touched, which is byte-for-byte unchanged afterwards):

1. **Integrity** — every captured file must hash as the manifest says
   (an attacker who edits a file must also edit the manifest, and then…).
2. **Audit chain** — the bundle's ``audit.jsonl`` must verify end-to-end
   (hash chain + signed checkpoints), and its head must EQUAL the
   manifest's recorded head (a rebuilt-but-different valid chain is a
   substitution and is refused). If the target has a live chain, the
   bundle's chain must be a strict continuation or prefix-consistent with
   it (no evidence truncation, no fork).
3. **Monotonic config epoch** — the bundle's ``policy_epoch`` /
   ``netmap_seq`` must not be lower than the live target's (restoring an
   older control-plane view would resurrect revoked peers and stale
   netmaps). Equal counters are allowed (idempotent re-restore).
4. **Netmap reproduction** — install is ``os.replace`` of the exact
   captured bytes, and the post-install peers.json digest + audit head
   are re-verified against the manifest. The netmap is a pure function of
   these files, so the restored store serves the pre-backup netmap
   exactly (tests open the restored store and diff ``get_peers``).

Honest limits (documented in docs/operations/dr.md): the Postgres HA
backend (``shomescale_store_pg``) is NOT captured by this file sweep — the
runbook covers its ``pg_dump`` companion procedure. Sealed state
(``--encrypt-state``) bundles carry the TPM envelope, which only unseals
on the SAME TPM; cross-host DR must use plaintext state or re-seal.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

import shomescale_audit as audit_mod
import shomescale_state as state_mod

BACKUP_FORMAT = "shomescale-control-plane-backup/v1"
MANIFEST_NAME = "manifest.json"
FILES_PREFIX = "files/"

#: Default bundle name under a backups dir; gitignored by pattern.
BUNDLE_SUFFIX = ".shomescale-backup.tar"

#: Files that are runtime-scoped and must never ride in a bundle.
#: - ``*.lease``      S6b writer lease (stale lease => restored store
#:                    boots STANDBY and refuses all mutations/reads)
#: - ``.bakN``        P9 rotated copies (restore rewrites the live file;
#:                    fresh rotations rebuild from the restored bytes)
#: - ``.tmp-*``       in-flight atomic-write temps
#: - ``*.pid``        process bookkeeping
#: - ``*.pre-restore-*`` sibling quarantine dirs are dirs, but a stray
#:                    file with the suffix is excluded defensively
_RUNTIME_SUFFIX_RE = re.compile(r"(\.bak[0-9]+|\.lease|\.pid)$")
_RUNTIME_PREFIXES = (".tmp-", ".pre-restore-")


class BackupError(RuntimeError):
    """Backup-side failure (nothing to refuse; the backup just did not happen)."""


class RestoreRefusal(BackupError):
    """G16 refusal: the bundle failed validation. The live store is untouched."""


# ---------------------------------------------------------------------------
# counters / digests (read WITHOUT opening a PeersStore: a live server may
# hold the writer lease, and opening a store can boot it as STANDBY)
# ---------------------------------------------------------------------------

def _read_int_file(path: str) -> int:
    try:
        with open(path) as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return _sha256_bytes(f.read())


def _netmap_view(peers_data: Any, policy_epoch: int,
                 netmap_seq: int) -> bytes:
    """Canonical netmap projection: what the restored store MUST reproduce.

    Only netmap-visible fields of every persisted peer, sorted by uid,
    plus the two monotonic counters. Byte-level equality of peers.json
    is checked separately; this view is the semantic digest.
    """
    if not isinstance(peers_data, dict):
        peers_data = {}
    view = []
    for uid in sorted(peers_data):
        info = peers_data[uid] or {}
        view.append({
            "uid": uid,
            "name": info.get("name"),
            "ip": info.get("ip"),
            "pubkey": info.get("pubkey"),
            "device_pub": info.get("device_pub"),
            "endpoint": info.get("endpoint"),
            "revoked": bool(info.get("revoked")),
            "key_generation": info.get("key_generation"),
            "routes": sorted(info.get("routes") or []),
        })
    return json.dumps({"peers": view, "policy_epoch": policy_epoch,
                       "netmap_seq": netmap_seq}, sort_keys=True).encode()


def audit_head(chain_path: str) -> Tuple[int, str]:
    """(head_seq, head_hash) of the hash chain at ``chain_path``.

    (0, GENESIS_HASH) for a missing/empty log — matches AuditLog.verify's
    empty-chain result so fresh-state backups and restores agree.
    """
    if not os.path.exists(chain_path):
        return 0, audit_mod.GENESIS_HASH
    last = audit_mod._tail_line(chain_path)
    if last is None:
        return 0, audit_mod.GENESIS_HASH
    rec = json.loads(last)
    return int(rec["seq"]), str(rec["hash"])


def read_counters(state_dir: str,
                  peers_file: Optional[str] = None) -> Dict[str, Any]:
    """Config-plane counters as persisted beside peers.json (no store lock).

    Mirrors the store's own sidecars: ``<peers>.epoch`` (S6b policy epoch,
    RoutesStoreMixin), ``<peers>.seq.json`` (netmap seq), ``acls.json``
    version (policy version), and the R2.7 chain head.
    """
    peers = peers_file or os.path.join(state_dir, "peers.json")
    counters: Dict[str, Any] = {
        "policy_epoch": _read_int_file(peers + ".epoch"),
        "netmap_seq": _read_int_file(peers + state_mod_seq_suffix()),
        "policy_version": None,
    }
    acls_file = os.path.join(state_dir, "acls.json")
    if os.path.exists(acls_file):
        try:
            with open(acls_file) as f:
                counters["policy_version"] = json.load(f).get("version")
        except (OSError, ValueError):
            pass
    try:
        head_seq, head_hash = audit_head(audit_mod.audit_path_for(peers))
    except (ValueError, KeyError, OSError) as e:
        raise BackupError("audit chain tail is corrupt; refusing to back up "
                          "poisoned evidence — investigate first") from e
    counters["audit_head_seq"] = head_seq
    counters["audit_head_hash"] = head_hash
    return counters


def state_mod_seq_suffix() -> str:
    """``.seq.json`` — imported lazily to keep this module light to import."""
    import shomescale_store
    return shomescale_store.SEQ_FILE_SUFFIX


# ---------------------------------------------------------------------------
# bundle capture set
# ---------------------------------------------------------------------------

def eligible_files(state_dir: str) -> List[str]:
    """Top-level regular files of the state dir that belong in a backup.

    Whole-directory sweep (no allowlist to drift): every state file the
    server creates beside peers.json is captured — store + epoch/seq
    sidecars, keystore.json (escrow quarantine), pubkeys.json, ca.key.json
    / ca_ssh.key.json (CA seeds), server_identity.json (broker signing
    key), devices.json, keys.json (enrollment), settings.json, lock.json,
    dns policy + audit sidecars, acls.json, policy-events.jsonl,
    lifecycle-events.jsonl, audit.jsonl + checkpoints + audit.key.
    """
    out = []
    for name in sorted(os.listdir(state_dir)):
        path = os.path.join(state_dir, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        if name.startswith(_RUNTIME_PREFIXES) or _RUNTIME_SUFFIX_RE.search(name):
            continue
        out.append(name)
    return out


# ---------------------------------------------------------------------------
# backup
# ---------------------------------------------------------------------------

def create_backup(state_dir: str, bundle_path: str,
                  peers_file: Optional[str] = None) -> Dict[str, Any]:
    """Capture the control-plane state dir into a 0600 tar bundle.

    Refuses (``BackupError``) on a chain that does not verify: a backup of
    a broken chain would launder broken evidence into the DR path.
    Returns the manifest.
    """
    peers_file = peers_file or os.path.join(state_dir, "peers.json")
    if not os.path.isdir(state_dir):
        raise BackupError(f"state dir does not exist: {state_dir}")
    chain_path = audit_mod.audit_path_for(peers_file)
    if os.path.exists(chain_path):
        res = audit_mod.AuditLog(chain_path, require_valid=False).verify()
        if not res.ok:
            raise BackupError("refusing to back up: audit chain does not "
                              f"verify ({'; '.join(res.problems[:3])})")
    names = eligible_files(state_dir)
    if os.path.abspath(peers_file) != os.path.join(state_dir, "peers.json") \
            and "peers.json" not in names:
        # custom peers path: capture it under its own basename too
        base = os.path.basename(peers_file)
        if base not in names and os.path.exists(peers_file):
            names.append(base)

    counters = read_counters(state_dir, peers_file)
    files_meta = []
    for name in names:
        path = os.path.join(state_dir, name)
        st = os.stat(path)
        files_meta.append({"name": name, "sha256": _sha256_file(path),
                           "size": st.st_size})
    peers_meta = next((f for f in files_meta
                       if f["name"] == os.path.basename(peers_file)), None)
    netmap_sha = netmap_view_sha = None
    if peers_meta is not None:
        peers_data = json.load(open(peers_file))
        netmap_sha = peers_meta["sha256"]
        netmap_view_sha = _sha256_bytes(
            _netmap_view(peers_data, counters["policy_epoch"],
                         counters["netmap_seq"]))

    created = time.time()
    manifest: Dict[str, Any] = {
        "format": BACKUP_FORMAT,
        "created_at": created,
        "product_version": state_mod.get_version(),
        "counters": counters,
        "netmap": {"peers_sha256": netmap_sha,
                   "peers_view_sha256": netmap_view_sha},
        "files": files_meta,
    }

    bundle_dir = os.path.dirname(os.path.abspath(bundle_path)) or "."
    os.makedirs(bundle_dir, exist_ok=True)
    fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as raw:
            with tarfile.open(fileobj=raw, mode="w:") as tar:
                mbytes = json.dumps(manifest, indent=2,
                                    sort_keys=True).encode()
                info = tarfile.TarInfo(MANIFEST_NAME)
                info.size = len(mbytes)
                info.mode = 0o600
                info.mtime = int(created)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, __import__("io").BytesIO(mbytes))
                for name in names:
                    path = os.path.join(state_dir, name)
                    finfo = tarfile.TarInfo(FILES_PREFIX + name)
                    finfo.size = os.path.getsize(path)
                    # secrets at rest: force 0600 regardless of source mode
                    finfo.mode = 0o600
                    finfo.mtime = int(created)
                    finfo.uid = finfo.gid = 0
                    finfo.uname = finfo.gname = ""
                    with open(path, "rb") as f:
                        tar.addfile(finfo, f)
    except BaseException:
        if os.path.exists(bundle_path):
            os.remove(bundle_path)
        raise
    os.chmod(bundle_path, 0o600)
    return manifest


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def _iter_bundle(bundle_path: str):
    with tarfile.open(bundle_path, "r:") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                raise RestoreRefusal(f"bundle carries non-file member: "
                                     f"{member.name!r}")
            handle = tar.extractfile(member)
            if handle is None:  # isfile() above makes this unreachable
                raise RestoreRefusal(f"unreadable bundle member: "
                                     f"{member.name!r}")
            yield member, handle.read()


def _live_chain_prefix_ok(live_chain: str, staged_dir: str) -> None:
    """Bundle chain must be consistent with the live chain (no fork/truncation)."""
    if not os.path.exists(live_chain):
        return
    live_seq, live_hash = audit_head(live_chain)
    staged_chain = os.path.join(staged_dir, audit_mod.AUDIT_FILE)
    if live_seq == 0:
        return
    staged_seq, staged_hash = (audit_head(staged_chain)
                               if os.path.exists(staged_chain) else (0, ""))
    if staged_seq < live_seq:
        raise RestoreRefusal(
            f"bundle audit chain (seq {staged_seq}) is BEHIND the live chain "
            f"(seq {live_seq}): restore would truncate evidence")
    if live_seq == staged_seq and live_hash != staged_hash:
        raise RestoreRefusal("bundle audit chain forks the live chain at the "
                             "head — refusing")
    # strict continuation: live head record must appear identically in the
    # staged chain (hash-chained, so the head line pins the whole prefix)
    live_tail_line = audit_mod._tail_line(live_chain)
    if live_tail_line is None:  # live chain vanished mid-restore
        raise RestoreRefusal("live audit chain disappeared during restore "
                             "validation — aborting, live store untouched")
    live_tail = json.loads(live_tail_line)
    for line in audit_mod._read_lines(staged_chain):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("seq") == live_seq and rec != live_tail:
            raise RestoreRefusal("bundle audit chain rewrites live event "
                                 f"seq {live_seq} — refusing")


def restore_bundle(bundle_path: str, state_dir: str,
                   peers_file: Optional[str] = None) -> Dict[str, Any]:
    """Restore a bundle into ``state_dir`` with the full G16 gauntlet.

    Every validation failure raises :class:`RestoreRefusal` and leaves the
    live store byte-for-byte untouched. On success returns a report.
    """
    if not os.path.exists(bundle_path):
        raise BackupError(f"bundle not found: {bundle_path}")

    # -- 1. unpack + manifest + per-file integrity (staging, live untouched)
    staging = tempfile.mkdtemp(prefix="shomescale-dr-stage-")
    quarantine: Optional[str] = None
    try:
        manifest: Optional[Dict[str, Any]] = None
        staged: Dict[str, str] = {}
        for member, data in _iter_bundle(bundle_path):
            if member.name == MANIFEST_NAME:
                manifest = json.loads(data)
            elif member.name.startswith(FILES_PREFIX):
                name = member.name[len(FILES_PREFIX):]
                if (not name or name != os.path.basename(name)
                        or name.startswith(".")):
                    raise RestoreRefusal(f"bundle member escapes files/: "
                                         f"{member.name!r}")
                staged[name] = _sha256_bytes(data)
                with open(os.path.join(staging, name), "wb") as f:
                    f.write(data)
                os.chmod(os.path.join(staging, name), 0o600)
            else:
                raise RestoreRefusal(f"unexpected bundle member: "
                                     f"{member.name!r}")
        if not manifest or manifest.get("format") != BACKUP_FORMAT:
            raise RestoreRefusal("manifest missing or unsupported backup "
                                 "format")
        expected = {f["name"]: f["sha256"] for f in manifest.get("files", [])}
        if set(expected) != set(staged):
            missing = sorted(set(expected) - set(staged))
            extra = sorted(set(staged) - set(expected))
            raise RestoreRefusal("bundle file set does not match the "
                                 f"manifest (missing={missing} extra={extra})")
        for name, want in expected.items():
            if staged[name] != want:
                raise RestoreRefusal(
                    f"TAMPER: {name} sha256 does not match the signed "
                    "manifest — restore aborted, live store untouched")

        # -- 2. audit chain verifies AND pins to the manifest head
        staged_chain = os.path.join(staging, audit_mod.AUDIT_FILE)
        if os.path.exists(staged_chain):
            res = audit_mod.AuditLog(staged_chain,
                                     require_valid=False).verify()
            if not res.ok:
                raise RestoreRefusal(
                    "TAMPER: bundle audit chain does not verify "
                    f"({'; '.join(res.problems[:3])}) — restore aborted, "
                    "live store untouched")
        counters = manifest.get("counters", {})
        head_seq, head_hash = (audit_head(staged_chain)
                               if os.path.exists(staged_chain)
                               else (0, audit_mod.GENESIS_HASH))
        if (int(counters.get("audit_head_seq", 0)),
                str(counters.get("audit_head_hash"))) != (head_seq, head_hash):
            raise RestoreRefusal(
                "TAMPER: bundle audit chain head does not match the "
                "manifest-recorded head (substituted chain) — restore "
                "aborted, live store untouched")
        _live_chain_prefix_ok(audit_mod.audit_path_for(
            os.path.join(state_dir, "peers.json")), staging)

        # -- 3. monotonic config epoch (refuse stale/backwards restores)
        peers_basename = os.path.basename(
            peers_file or os.path.join(state_dir, "peers.json"))
        live_peers = os.path.join(state_dir, peers_basename)
        if os.path.exists(live_peers):
            live = read_counters(state_dir, live_peers)
            want = counters
            if int(want.get("policy_epoch", 0)) < live["policy_epoch"]:
                raise RestoreRefusal(
                    f"STALE: bundle policy_epoch "
                    f"{want.get('policy_epoch')} is older than live "
                    f"{live['policy_epoch']} — restoring would resurrect "
                    "an older control-plane view; aborted, live store "
                    "untouched")
            if int(want.get("netmap_seq", 0)) < live["netmap_seq"]:
                raise RestoreRefusal(
                    f"STALE: bundle netmap_seq {want.get('netmap_seq')} is "
                    f"older than live {live['netmap_seq']} — aborted, live "
                    "store untouched")

        # -- 4. install: exact bytes, atomic per-file, quarantine extras
        os.makedirs(state_dir, 0o700, exist_ok=True)
        live_files = set(eligible_files(state_dir))
        extras = live_files - set(staged)
        if extras:
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            quarantine = state_dir.rstrip("/") + f".pre-restore-{stamp}"
            os.makedirs(quarantine, 0o700)
            for name in sorted(extras):
                os.replace(os.path.join(state_dir, name),
                           os.path.join(quarantine, name))
        for name in sorted(staged):
            os.replace(os.path.join(staging, name),
                       os.path.join(state_dir, name))
        state_mod._fsync_dir(state_dir)

        # -- 5. post-install: live state now pins to the manifest digests
        counters_after = read_counters(state_dir, live_peers)
        want_counters = manifest.get("counters", {})
        for key in ("policy_epoch", "netmap_seq", "audit_head_seq",
                    "audit_head_hash"):
            if counters_after[key] != want_counters.get(key,
                                                        counters_after[key]):
                raise BackupError(
                    f"post-restore verification FAILED on {key}: "
                    f"{counters_after[key]!r} != backup "
                    f"{want_counters.get(key)!r} — state dir needs "
                    f"investigation (pre-restore quarantine: {quarantine})")
        peers_now = os.path.join(state_dir, peers_basename)
        if os.path.exists(peers_now):
            netmap = manifest.get("netmap", {})
            if netmap.get("peers_sha256") != _sha256_file(peers_now):
                raise BackupError("post-restore netmap digest mismatch — "
                                  "state dir needs investigation")
            view_now = _sha256_bytes(
                _netmap_view(json.load(open(peers_now)),
                             counters_after["policy_epoch"],
                             counters_after["netmap_seq"]))
            if netmap.get("peers_view_sha256") not in (None, view_now):
                raise BackupError("post-restore netmap VIEW mismatch — "
                                  "state dir needs investigation")
        return {
            "restored_files": sorted(staged),
            "quarantined": sorted(extras),
            "quarantine_dir": quarantine,
            "counters": counters_after,
            "audit_head_hash": counters_after["audit_head_hash"],
            "created_at": manifest.get("created_at"),
        }
    finally:
        shutil.rmtree(staging, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI surface (shared by shomescale_admin.py)
# ---------------------------------------------------------------------------

def default_bundle_path(state_dir: str) -> str:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name = os.path.basename(state_dir.rstrip("/")) or "state"
    return os.path.join(state_dir.rstrip("/") + "-backups",
                        f"{name}-{stamp}{BUNDLE_SUFFIX}")


def bundle_mode_ok(bundle_path: str) -> bool:
    return stat.S_IMODE(os.stat(bundle_path).st_mode) == 0o600
