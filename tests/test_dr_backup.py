"""G16 / R6.10b: control-plane backup/restore acceptance tests.

Gate register (R6 research §R6.10b, gate **G16**):

  A restored control-plane state must verify its audit chain, must not
  move the config epoch backwards, and must reproduce the pre-backup
  netmap exactly; a failing verification aborts the restore and leaves
  the live store untouched.

Required matrix: (a) valid dump, (b) tampered chain, (c) stale epoch —
plus the secret-safety and runtime-file rules of the bundle format.

Netmap-identity is asserted at BOTH levels: byte-identity of the store
files (sha256 vs the backup manifest) AND semantic identity of the
served netmap (a PeersStore reopened on the restored directory returns
the same get_peers view and the same audit-chain head hash).
"""

import hashlib
import io
import json
import os
import sys
import tarfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_admin
import shomescale_audit as audit_mod
import shomescale_ca
import shomescale_dr as dr
from shomescale_store import PeersStore

from tests.test_identity_v2 import client_keys, register_v2


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def make_live_store(tmp_path, peers=2, chain_events=3):
    """A live control plane: PeersStore + CA + v2 peers + hash-chain audit."""
    base = tmp_path / "server"
    base.mkdir(parents=True, exist_ok=True)
    store = PeersStore(str(base / "peers.json"))
    shomescale_ca.CertAuthority(str(base)).init()
    uids = []
    for i in range(peers):
        client = client_keys(tmp_path, tag=f"c{i}")
        resp = register_v2(store, f"peer{i}", client)
        uids.append(resp["uuid"])
    store.next_epoch()  # a configuration change certifies the epoch
    chain = audit_mod.AuditLog(audit_mod.audit_path_for(store.peers_file))
    for i in range(chain_events):
        chain.append("device_enrolled", audit_mod.Actor.server(f"test-{i}"),
                     target={"type": "device", "id": f"dev{i}"},
                     policy_epoch=store.policy_epoch)
    if chain_events:
        chain.checkpoint()
    return store, uids, chain


def snapshot_dir(path):
    """{relname: sha256} for every regular file under path (recursively)."""
    out = {}
    for root, _dirs, files in os.walk(path):
        for f in files:
            p = os.path.join(root, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, path)] = hashlib.sha256(
                    fh.read()).hexdigest()
    return out


def tamper_bundle(bundle, edits, resign=False):
    """Rewrite a bundle with {member_name: bytes} edits.

    ``resign=True`` also updates the manifest's per-file sha256 (a stronger
    attacker that defeats the integrity layer — the audit CHAIN must still
    catch it). Without resign the manifest hash mismatch must refuse first.
    """
    members = {}
    with tarfile.open(bundle, "r:") as tar:
        for m in tar.getmembers():
            members[m.name] = tar.extractfile(m).read()
    for name, data in edits.items():
        key = name if name in members else dr.FILES_PREFIX + name
        members[key] = data if isinstance(data, bytes) else data.encode()
    if resign:
        manifest = json.loads(members[dr.MANIFEST_NAME])
        by_name = {f["name"]: f for f in manifest["files"]}
        for name, data in edits.items():
            raw = data if isinstance(data, bytes) else data.encode()
            if name in by_name:
                by_name[name]["sha256"] = hashlib.sha256(raw).hexdigest()
                by_name[name]["size"] = len(raw)
        members[dr.MANIFEST_NAME] = json.dumps(manifest, sort_keys=True).encode()
    out = str(bundle) + ".tampered"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as raw:
        with tarfile.open(fileobj=raw, mode="w:") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                tar.addfile(info, io.BytesIO(data))
    return out


def edit_audit_line(bundle_lines_edit):
    def mutator(chain_bytes):
        lines = chain_bytes.decode().splitlines()
        return bundle_lines_edit(lines)
    return mutator


def netmap_view(store):
    """Semantic served-netmap: sorted (name, ip, pubkey) over a peer view."""
    epoch, peers = store.get_peers_with_epoch(source_name="peer0")
    assert epoch >= 0
    peers = peers.get("peers", []) if isinstance(peers, dict) else peers
    return sorted((p.get("name"), p.get("ip"), p.get("pubkey"))
                  for p in peers)


# ---------------------------------------------------------------------------
# (a) VALID DUMP — restore into a clean dir reproduces netmap + chain head
# ---------------------------------------------------------------------------

def test_backup_then_restore_into_clean_dir_reproduces_state(tmp_path):
    store, uids, _chain = make_live_store(tmp_path)
    bundle = str(tmp_path / "backup.tar")
    manifest = dr.create_backup(store.peers_file.rsplit("/", 1)[0], bundle)

    # secret-safety: bundle is 0600 and captures the sensitive files
    assert dr.bundle_mode_ok(bundle)
    captured = {f["name"] for f in manifest["files"]}
    for secret in ("peers.json", "ca.key.json", "server_identity.json",
                   "pubkeys.json", "devices.json", "audit.jsonl",
                   "audit.checkpoints.jsonl"):
        assert secret in captured, f"{secret} missing from backup"

    live_dir = os.path.dirname(store.peers_file)
    live_snap = snapshot_dir(live_dir)
    head_seq, head_hash = dr.audit_head(
        os.path.join(live_dir, "audit.jsonl"))

    fresh = str(tmp_path / "restored")
    report = dr.restore_bundle(bundle, fresh)

    # identical netmap: byte-identical store files (captured set only —
    # runtime files like the writer lease are deliberately NOT restored;
    # the restored store acquires its own lease)
    restored_snap = snapshot_dir(fresh)
    for name, sha in live_snap.items():
        if name not in captured:
            continue
        assert restored_snap[name] == sha, f"{name} differs after restore"
    assert not any(n.endswith(".lease") for n in restored_snap)
    # …and a reopened store serves the SAME netmap + same chain head
    restored = PeersStore(os.path.join(fresh, "peers.json"))
    assert netmap_view(restored) == netmap_view(store)
    assert {u for u in uids} <= set(restored.peers.keys())
    r_head = dr.audit_head(os.path.join(fresh, "audit.jsonl"))
    assert r_head == (head_seq, head_hash)
    assert report["counters"]["policy_epoch"] == \
        manifest["counters"]["policy_epoch"]
    assert report["counters"]["netmap_seq"] == \
        manifest["counters"]["netmap_seq"]
    assert not restored.is_standby  # lease NOT carried in the bundle


def test_bundle_excludes_runtime_files(tmp_path):
    store, _uids, _chain = make_live_store(tmp_path, peers=1)
    live_dir = os.path.dirname(store.peers_file)
    open(os.path.join(live_dir, "peers.json.bak1"), "w").write("{}")
    open(os.path.join(live_dir, "peers.json.lease"), "w").write("stale")
    open(os.path.join(live_dir, ".tmp-peers.json.abc"), "w").write("torn")
    bundle = str(tmp_path / "b.tar")
    manifest = dr.create_backup(live_dir, bundle)
    names = [f["name"] for f in manifest["files"]]
    assert "peers.json.bak1" not in names
    assert "peers.json.lease" not in names
    assert ".tmp-peers.json.abc" not in names


# ---------------------------------------------------------------------------
# (b) TAMPERED CHAIN — refused; live store byte-for-byte untouched
# ---------------------------------------------------------------------------

def _chain_bytes(store):
    with open(store.peers_file.replace("peers.json", "audit.jsonl"),
              "rb") as f:
        return f.read()


def test_tampered_chain_is_refused_live_untouched(tmp_path):
    import pytest
    store, _uids, _chain = make_live_store(tmp_path)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)

    # attacker rewrites event #2's action AND re-hashes it into the chain?
    # No: a tamperer without the signing logic edits a line's payload; the
    # per-record hash breaks. Resign the manifest so the file-integrity
    # layer is passed — the audit CHAIN itself must refuse.
    def mutate(lines):
        rec = json.loads(lines[1])
        rec["action"] = "policy_applied"
        lines[1] = json.dumps(rec, sort_keys=True)
        return "\n".join(lines).encode()

    tampered = tamper_bundle(
        bundle, {"audit.jsonl": mutate(_chain_bytes(store).decode().splitlines())},
        resign=True)
    before = snapshot_dir(live_dir)
    before_names = set(os.listdir(live_dir))
    with pytest.raises(dr.RestoreRefusal) as exc:
        dr.restore_bundle(tampered, live_dir)
    assert "audit chain" in str(exc.value)
    # G16: refusal must leave the live store exactly as it was
    assert snapshot_dir(live_dir) == before
    assert set(os.listdir(live_dir)) == before_names


def test_manifest_hash_mismatch_refused(tmp_path):
    """Tamper WITHOUT re-signing the manifest: integrity layer refuses."""
    import pytest
    store, _uids, _chain = make_live_store(tmp_path)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)

    raw = _chain_bytes(store)
    lines = raw.decode().splitlines()
    rec = json.loads(lines[0])
    rec["actor"] = {"type": "system", "id": "root"}  # launder the actor
    lines[0] = json.dumps(rec, sort_keys=True)

    tampered = tamper_bundle(bundle, {"audit.jsonl":
                                      "\n".join(lines).encode()})
    before = snapshot_dir(live_dir)
    with pytest.raises(dr.RestoreRefusal) as exc:
        dr.restore_bundle(tampered, live_dir)
    assert "TAMPER" in str(exc.value)
    assert snapshot_dir(live_dir) == before


def test_substituted_valid_chain_refused_via_manifest_head(tmp_path):
    """A rebuilt-but-valid chain (different events) must not impersonate."""
    import pytest
    store, _uids, _chain = make_live_store(tmp_path, chain_events=3)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)

    # forge a NEW valid 2-event chain and re-pin nothing: the head hash no
    # longer matches the manifest-recorded head.
    import shutil
    stage = str(tmp_path / "forge")
    os.makedirs(stage)
    fake = audit_mod.AuditLog(os.path.join(stage, "audit.jsonl"))
    fake.append("device_enrolled", audit_mod.Actor.server("forged"))
    fake.append("key_created", audit_mod.Actor.server("forged"))
    forged = open(os.path.join(stage, "audit.jsonl"), "rb").read()

    tampered = tamper_bundle(bundle, {"audit.jsonl": forged}, resign=True)
    before = snapshot_dir(live_dir)
    with pytest.raises(dr.RestoreRefusal) as exc:
        dr.restore_bundle(tampered, live_dir)
    assert "chain" in str(exc.value)
    assert snapshot_dir(live_dir) == before
    shutil.rmtree(stage, ignore_errors=True)


# ---------------------------------------------------------------------------
# (c) STALE EPOCH — refused; live store untouched
# ---------------------------------------------------------------------------

def test_stale_epoch_restore_is_refused_live_untouched(tmp_path):
    import pytest
    store, _uids, _chain = make_live_store(tmp_path, peers=2)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    manifest = dr.create_backup(live_dir, bundle)

    # live plane moves forward: a configuration change bumps the epoch
    client = client_keys(tmp_path, tag="late")
    register_v2(store, "latecomer", client)
    store.next_epoch()
    assert store.policy_epoch > manifest["counters"]["policy_epoch"]

    before = snapshot_dir(live_dir)
    with pytest.raises(dr.RestoreRefusal) as exc:
        dr.restore_bundle(bundle, live_dir)
    assert "STALE" in str(exc.value)
    assert "policy_epoch" in str(exc.value)
    assert snapshot_dir(live_dir) == before
    # the peer registered AFTER the backup stays live: the stale bundle
    # would have resurrected the pre-backup membership
    status = store.get_status()
    live_names = {(p.get("name") if isinstance(p, dict) else p)
                  for p in (status.get("peers") or [])}
    assert "latecomer" in live_names


def test_stale_bundle_still_restores_into_clean_dir(tmp_path):
    """Epoch guard compares against the TARGET: a fresh host may seed."""
    store, _uids, _chain = make_live_store(tmp_path, peers=1)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)
    register_v2(store, "peer-after", client_keys(tmp_path, tag="after"))
    store.next_epoch()
    fresh = dr.restore_bundle(bundle, str(tmp_path / "dr-host"))
    assert fresh["counters"]["netmap_seq"] >= 1
    assert not os.listdir(str(tmp_path / "dr-host")) == []


# ---------------------------------------------------------------------------
# operational edges: idempotency, extras quarantine, CLI exit codes
# ---------------------------------------------------------------------------

def test_re_restore_same_bundle_is_idempotent(tmp_path):
    store, _uids, _chain = make_live_store(tmp_path, peers=1)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)
    before = snapshot_dir(live_dir)
    report = dr.restore_bundle(bundle, live_dir)  # equal counters: allowed
    assert report["quarantined"] == []
    assert snapshot_dir(live_dir) == before


def test_extraneous_live_files_quarantined_on_restore(tmp_path):
    store, _uids, _chain = make_live_store(tmp_path, peers=1)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "b.tar")
    dr.create_backup(live_dir, bundle)
    stray = os.path.join(live_dir, "rogue-sidecar.json")
    with open(stray, "w") as f:
        f.write('{"evil": true}')
    report = dr.restore_bundle(bundle, live_dir)
    assert "rogue-sidecar.json" in report["quarantined"]
    assert not os.path.exists(stray)
    assert os.path.exists(os.path.join(report["quarantine_dir"],
                                       "rogue-sidecar.json"))


def test_cli_backup_restore_roundtrip_and_exit_codes(tmp_path):
    store, _uids, _chain = make_live_store(tmp_path, peers=1)
    live_dir = os.path.dirname(store.peers_file)
    bundle = str(tmp_path / "cli.tar")
    assert shomescale_admin.main(
        ["backup", "--state-dir", live_dir, "--bundle", bundle,
         "--json"]) == 0
    assert dr.bundle_mode_ok(bundle)
    fresh = str(tmp_path / "cli-restored")
    assert shomescale_admin.main(
        ["restore", "--bundle", bundle, "--state-dir", fresh]) == 0
    assert os.path.exists(os.path.join(fresh, "peers.json"))
    # stale restore onto a NEWER live dir exits 2 (refusal) not 1 (error)
    register_v2(store, "cli-peer-after", client_keys(tmp_path, tag="z"))
    store.next_epoch()
    assert shomescale_admin.main(
        ["restore", "--bundle", bundle, "--state-dir", live_dir]) == 2


def test_backup_refuses_broken_chain(tmp_path):
    import pytest
    store, _uids, chain = make_live_store(tmp_path)
    live_dir = os.path.dirname(store.peers_file)
    # break the chain at rest, then try to capture poisoned evidence
    path = os.path.join(live_dir, "audit.jsonl")
    with open(path) as f:
        lines = f.read().splitlines()
    rec = json.loads(lines[0])
    rec["action"] = "policy_applied"
    lines[0] = json.dumps(rec, sort_keys=True)
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    with pytest.raises(dr.BackupError):
        dr.create_backup(live_dir, str(tmp_path / "never.tar"))
    assert not os.path.exists(str(tmp_path / "never.tar"))
