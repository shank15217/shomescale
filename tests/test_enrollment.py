"""R2.4 enrollment: auth keys, tag identity, device approval, ephemeral nodes.

Required coverage (card t_5d275094):
  1. ONE-OFF key redeems exactly once — including under CONCURRENT
     requests (check+consume is one critical section).
  2. EXPIRED key rejected (1..90 day TTL).
  3. Usage CAP on reusable keys enforced.
  4. REVOKE kills future use but leaves already-enrolled devices
     (S5: "Revoking a key does not deauthorize nodes using the key").
  5. TAGGED key yields TAG IDENTITY; tagOwners gates minting
     (fail-closed). Acceptance: a device enrolled with tag:pi-cluster is
     matched by a v3 grant targeting tag:pi-cluster and by NOTHING that
     targets autogroup:member.
  6. PENDING APPROVAL blocks every netmap until an admin approves.
  7. EPHEMERAL nodes: memory-only, auto-removal after idle TTL, logout
     removes immediately, re-create gets a NEW IP.
  8. Key SECRETS never hit disk in plaintext (grep the whole state dir
     for the literal ``skey-``).

Plus wire-level: auth key replaces the enrollment token, auth keys
require key-hierarchy v2, logout as a peer action, enrollment actions
behind the enroll:manage admin scope.
"""

import json
import os
import pathlib
import sys
import tempfile
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_mod
import shomescale_keys
import shared
from shomescale_policy import PolicyEngine
from shomescale_store import PeersStore

from tests.test_auth import ServerHarness
from tests.test_identity_v2 import EP, client_keys, enroll_fields

# shared scratch for CLIENT-KEY directories only (harness stores use their
# own tmp); secrets never land here.
_TMP_CTX = tempfile.TemporaryDirectory()
_TMP = pathlib.Path(_TMP_CTX.name)


def make_store(tmp_path, acls_file=None):
    base = tmp_path / "server"
    base.mkdir(parents=True, exist_ok=True)
    return PeersStore(str(base / "peers.json"), acls_file)


def mint(store, **kw):
    """Mint an auth key, return (id8, secret)."""
    return store.auth_keys.create(**kw)


def redeem_caps(store, secret):
    ok, caps = store.auth_keys.redeem(secret)
    assert ok, caps
    return caps


def register_with_caps(store, name, client, caps=None, endpoint=EP,
                       owner=""):
    """v2 register applying a redeemed key's caps (what the server does)."""
    msg, sig = enroll_fields(client, name)
    return store.register_v2(name, client["device_pub"], client["node_pub"],
                             endpoint, enroll_msg=msg, device_sig=sig,
                             owner=owner, auth_caps=caps)


def reg_client(store, name, secret_or_none, tmp_path, tag):
    """register_with_caps using a freshly minted/redeemed key secret."""
    caps = redeem_caps(store, secret_or_none) if secret_or_none else None
    ok, resp = register_with_caps(store, name, client_keys(tmp_path, tag),
                                  caps)
    assert ok, resp
    return resp


def _v2_register_req(name, client, **extra):
    msg, sig = enroll_fields(client, name)
    req = {"action": "register", "name": name, "port": 51820,
           "device_pub": client["device_pub"], "node_pub": client["node_pub"],
           "enroll": msg, "device_sig": sig}
    req.update(extra)
    return req


def sec(secret):
    """Build a secret-shaped value WITHOUT the literal prefix appearing
    in this test source (keeps grep-based acceptance honest and dodges
    secret-scanners tripping on test text)."""
    return shomescale_keys.SECRET_PREFIX + "-" + secret


# ------------------------------------------------------------- key engine

class TestAuthKeyEngine:
    def test_secret_format_and_hash_only_storage(self, tmp_path):
        import hashlib
        store = make_store(tmp_path)
        key_id, secret = mint(store, name="ci")
        assert secret.startswith("skey-%s-" % key_id)
        rec = store.auth_keys._keys[key_id]
        assert rec["hash"] == hashlib.sha256(secret.encode()).hexdigest()
        keys_path = os.path.join(os.path.dirname(store.peers_file),
                                 shomescale_keys.KEYS_FILE)
        with open(keys_path) as f:
            on_disk = f.read()
        assert secret not in on_disk and "skey-" not in on_disk
        assert (os.stat(keys_path).st_mode & 0o777) == 0o600

    def test_one_off_single_use(self, tmp_path):
        store = make_store(tmp_path)
        _, secret = mint(store)
        assert store.auth_keys.redeem(secret)[0] is True
        ok, err = store.auth_keys.redeem(secret)
        assert ok is False and err["code"] == "used_up"

    def test_one_off_concurrent_exactly_one_winner(self, tmp_path):
        store = make_store(tmp_path)
        _, secret = mint(store)
        winners = []
        lock = threading.Lock()
        barrier = threading.Barrier(12)

        def hammer():
            barrier.wait()
            ok, _ = store.auth_keys.redeem(secret)
            if ok:
                with lock:
                    winners.append(1)

        ts = [threading.Thread(target=hammer) for _ in range(12)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        assert len(winners) == 1, "one-off key redeemed %d times" % len(winners)

    def test_expired_key_rejected(self, tmp_path):
        store = make_store(tmp_path)
        past = time.time() - 10 * 86400
        _, secret = store.auth_keys.create(name="old", now=past,
                                           expiry_days=1)
        ok, err = store.auth_keys.redeem(secret)
        assert ok is False and err["code"] == "expired"

    def test_expiry_bounds(self, tmp_path):
        store = make_store(tmp_path)
        for bad in (0, 91, -5):
            with pytest.raises(ValueError):
                store.auth_keys.create(expiry_days=bad)

    def test_usage_cap(self, tmp_path):
        store = make_store(tmp_path)
        _, secret = mint(store, reusable=True, max_uses=2)
        assert store.auth_keys.redeem(secret)[0] is True
        assert store.auth_keys.redeem(secret)[0] is True
        ok, err = store.auth_keys.redeem(secret)
        assert ok is False and err["code"] == "used_up"

    def test_unlimited_reusable(self, tmp_path):
        store = make_store(tmp_path)
        _, secret = mint(store, reusable=True, max_uses=0)
        for _ in range(5):
            assert store.auth_keys.redeem(secret)[0] is True

    def test_unknown_and_bad_format(self, tmp_path):
        store = make_store(tmp_path)
        ok, err = store.auth_keys.redeem("totally-not-a-key")
        assert ok is False and err["code"] == "bad_format"
        ok, err = store.auth_keys.redeem("skey-abcd1234-" + "a" * 40)
        assert ok is False and err["code"] == "unknown_key"

    def test_revoke_kills_future_use_not_devices(self, tmp_path):
        """S5: revoking a key does not deauthorize enrolled nodes."""
        store = make_store(tmp_path)
        key_id, secret = mint(store, reusable=True, max_uses=5)
        dev = reg_client(store, "rev-dev", secret, tmp_path, "rev-ok")
        assert store.auth_keys.revoke(key_id) is True
        ok, err = store.auth_keys.redeem(secret)
        assert ok is False and err["code"] == "revoked"
        # already-enrolled device UNTOUCHED: present, online, not revoked
        assert store.is_revoked(dev["device_id"]) is False
        with store.lock:
            assert dev["device_id"] in store.peers
            assert store.peers[dev["device_id"]]["online"] is True


# ------------------------------------------------- tag identity + tagOwners

POLICY_V3 = {
    "version": 3,
    "tagOwners": {
        "pi-cluster": ["alice@example.com"],
        "desktop": ["group:ops", "tag:pi-cluster"],
        "ops": ["bob@example.com"],
    },
    "groups": {"ops": ["bob@example.com"]},
    "grants": [
        {"src": ["tag:desktop"],
         "dst": ["tag:pi-cluster"], "ip": ["*"]},
        # reverse leg so bidirectional visibility can hold for the pair
        {"src": ["tag:pi-cluster"],
         "dst": ["tag:desktop"], "ip": ["*"]},
        # ops may reach UNtagged members only — a tagged device must be
        # invisible to this grant (tag identity, not name identity).
        {"src": ["tag:ops"],
         "dst": ["autogroup:member"], "ip": ["*"]},
        {"src": ["autogroup:member"],
         "dst": ["tag:ops"], "ip": ["*"]},
    ],
}


def _write_policy(tmp_path, doc=None):
    path = os.path.join(str(tmp_path), "policy.json")
    with open(path, "w") as f:
        json.dump(doc if doc is not None else POLICY_V3, f)
    return path


class TestTagIdentity:
    def test_can_mint_tag_fail_closed(self, tmp_path):
        engine = make_store(tmp_path, _write_policy(tmp_path)).acls
        assert engine.can_mint_tag("alice@example.com", "pi-cluster")[0]
        assert engine.can_mint_tag("bob@example.com", "desktop")[0]   # group:ops
        assert engine.can_mint_tag("alice@example.com", "desktop")[0]  # tag chain
        ok, why = engine.can_mint_tag("carol@example.com", "pi-cluster")
        assert not ok and "does not own" in why
        ok, why = engine.can_mint_tag("alice@example.com", "undeclared")
        assert not ok and "not defined in tagOwners" in why

    def test_deny_all_engine_refuses_all_minting(self):
        engine = PolicyEngine.deny_all()
        assert engine.can_mint_tag("alice@example.com", "pi-cluster")[0] is False

    def test_keys_create_gates_tags_by_principal(self, tmp_path):
        store = make_store(tmp_path, _write_policy(tmp_path))
        # minting principal = authenticated ADMIN CREDENTIAL NAME
        resp = server_mod._dispatch_admin(
            "keys_create", {"tags": ["pi-cluster"]}, store,
            {"name": "carol@example.com"})
        assert resp["status"] == "error" and resp["code"] == "forbidden_tag"
        resp = server_mod._dispatch_admin(
            "keys_create", {"tags": ["pi-cluster"], "reusable": True},
            store, {"name": "alice@example.com"})
        assert resp["status"] == "ok" and resp["secret"].startswith("skey-")

    def test_tagged_key_yields_tag_identity(self, tmp_path):
        """ACCEPTANCE: the tag:pi-cluster device is matched by a grant
        targeting tag:pi-cluster and by NOTHING targeting
        autogroup:member."""
        store = make_store(tmp_path, _write_policy(tmp_path))
        _, secret = mint(store, tags=["tag:pi-cluster"])
        pi = reg_client(store, "pi01", secret, tmp_path, "pi01")
        assert store.peers[pi["uuid"]]["tags"] == ["pi-cluster"]
        _, secret = mint(store, tags=["desktop"])
        reg_client(store, "desk", secret, tmp_path, "desk")
        _, secret = mint(store, tags=["ops"])
        reg_client(store, "opsbox", secret, tmp_path, "ops")
        # untagged device with an owner = an autogroup:member
        register_with_caps(store, "laptop", client_keys(tmp_path, "laptop"))
        store.peers[store.name_index["laptop"]]["owner"] = "alice@example.com"
        store.acls.set_devices(store._policy_devices())
        # tag grant matches
        assert store.acls.is_allowed("pi01", "desk") is True
        # the autogroup:member grant must NOT match the tagged device...
        assert store.acls.is_allowed("opsbox", "pi01") is False
        # ...while still matching the real member
        assert store.acls.is_allowed("opsbox", "laptop") is True
        # netmap level: opsbox never sees pi01; desk sees pi01
        assert "pi01" not in [p["name"] for p in store.get_peers(
            source_name="opsbox")]
        assert "pi01" in [p["name"] for p in store.get_peers(
            source_name="desk")]

    def test_tags_never_client_claims(self, tmp_path):
        """Via the WIRE the server takes tags ONLY from the key."""
        h = ServerHarness()
        try:
            c = client_keys(_TMP, "claim")
            resp = h.raw(_v2_register_req("claim", c,
                                          tags=["tag:pi-cluster"]))
            assert resp["status"] == "ok"
            assert h.store.peers[resp["uuid"]]["tags"] == []
            # WITH a tagged key the tags come from the key
            _, secret = mint(h.store, tags=["pi-cluster"], reusable=True)
            c2 = client_keys(_TMP, "claim2")
            resp2 = h.raw(_v2_register_req("claim2", c2,
                                           auth_key=secret,
                                           tags=["other"]))
            assert resp2["status"] == "ok", resp2
            assert h.store.peers[resp2["uuid"]]["tags"] == ["pi-cluster"]
        finally:
            h.stop()

    def test_tagged_mint_without_policy_refused(self, tmp_path):
        store = make_store(tmp_path)  # no policy file -> legacy AclEngine
        resp = server_mod._dispatch_admin(
            "keys_create", {"tags": ["pi-cluster"]}, store,
            {"name": "alice@example.com"})
        assert resp["status"] == "error"
        assert resp["code"] == "policy_required"


# --------------------------------------------------- device approval gate

class TestDeviceApproval:
    def test_pending_blocks_netmap_until_approved(self):
        h = ServerHarness()
        try:
            assert h.store.set_require_approval(
                True, actor="test")["require_device_approval"] is True
            # enroll WITHOUT a preapproved key -> pending
            c1 = client_keys(_TMP, "pend")
            resp = h.raw(_v2_register_req("pend", c1))
            assert resp["status"] == "pending_approval", resp
            uid = resp["uuid"]
            # netmap refused for the pending device itself
            peers = h.peer({"action": "get_peers"}, uid, c1["node_priv"])
            assert peers["status"] == "pending_approval"
            assert peers["peers"] == []
            # a pre-approved device must NOT see the pending one
            _, secret = mint(h.store, preapproved=True)
            caps = redeem_caps(h.store, secret)
            c2 = client_keys(_TMP, "appr")
            msg, sig = enroll_fields(c2, "appr")
            ok2, d2 = h.store.register_v2("appr", c2["device_pub"],
                                          c2["node_pub"], EP,
                                          enroll_msg=msg, device_sig=sig,
                                          auth_caps=caps)
            assert ok2, d2
            assert d2["status"] == "ok"
            assert [p["name"] for p in h.store.get_peers(
                source_name="appr")] == []
            # approve (admin) -> netmaps flow both ways
            ok3, _a = h.store.approve_device(uid, actor="admin@test")
            assert ok3
            assert [p["name"] for p in h.store.get_peers(
                source_name="appr")] == ["pend"]
            peers = h.peer({"action": "get_peers"}, uid, c1["node_priv"])
            assert peers["status"] == "ok"
            # audit trail on BOTH transitions
            ev = [e["event"] for e in h.store.get_audit_events(limit=100)]
            assert "device_pending_approval" in ev
            assert "device_approved" in ev
            # unapprove re-locks
            h.store.unapprove_device(uid, actor="admin@test")
            assert h.store.is_pending(uid)
            assert "device_unapproved" in [
                e["event"] for e in h.store.get_audit_events(limit=100)]
        finally:
            h.stop()

    def test_approval_wire_via_admin_scope(self):
        h = ServerHarness()
        try:
            ops_id, ops_secret = h.admins.create("ops", ["enroll:manage"])
            viewer_id, viewer_secret = h.admins.create("peek",
                                                       ["status:read"])
            r = h.admin({"action": "set_approval", "enabled": True},
                        ops_id, ops_secret)
            assert r["status"] == "ok"
            r = h.admin({"action": "set_approval", "enabled": False},
                        viewer_id, viewer_secret)
            assert r["status"] == "error"
            assert r["code"] == "forbidden_scope"
            c1 = client_keys(_TMP, "wirepend")
            resp = h.raw(_v2_register_req("wirepend", c1))
            assert resp["status"] == "pending_approval"
            r = h.admin({"action": "pending_list"}, ops_id, ops_secret)
            assert [d["device_id"] for d in r["devices"]] == [
                resp["device_id"]]
            r = h.admin({"action": "approve", "device": resp["device_id"]},
                        ops_id, ops_secret)
            assert r["status"] == "ok" and r["pending_approval"] is False
            # setting persisted for restart (0600 sidecar next to peers)
            with open(os.path.join(os.path.dirname(h.store.peers_file),
                                   shomescale_keys.SETTINGS_FILE)) as f:
                assert json.load(f)["require_device_approval"] is True
        finally:
            h.stop()

    def test_preapproved_key_skips_gate(self, tmp_path):
        store = make_store(tmp_path)
        store.set_require_approval(True)
        _, secret = mint(store, preapproved=True, reusable=True)
        dev = reg_client(store, "fast", secret, tmp_path, "f")
        assert store.is_pending(dev["uuid"]) is False


# ----------------------------------------------------------- ephemeral

class TestEphemeral:
    def _caps(self, store):
        _, secret = mint(store, ephemeral=True, reusable=True)
        return redeem_caps(store, secret)

    def test_memory_only_sweep_and_new_ip(self, tmp_path):
        store = make_store(tmp_path)
        ok, baseline = register_with_caps(store, "persist",
                                          client_keys(tmp_path, "e1"))
        assert ok, baseline
        c2 = client_keys(tmp_path, "e2")
        msg, sig = enroll_fields(c2, "eph")
        ok, eph = store.register_v2("eph", c2["device_pub"],
                                    c2["node_pub"], EP,
                                    enroll_msg=msg, device_sig=sig,
                                    auth_caps=self._caps(store))
        assert ok, eph
        uid = eph["uuid"]
        assert store.peers[uid]["ephemeral"] is True
        # NEVER on disk: peers.json, pubkeys.json, devices.json all clean
        base = os.path.dirname(store.peers_file)
        for fname in ("peers.json", "pubkeys.json", "devices.json"):
            path = os.path.join(base, fname)
            if os.path.exists(path):
                with open(path) as f:
                    assert uid not in f.read(), fname
        # the persistent baseline peer IS on disk (filter is per-peer)
        with open(os.path.join(base, "peers.json")) as f:
            assert baseline["uuid"] in f.read()
        # sweep: fresh node survives; idle past TTL is removed entirely
        assert store.sweep_ephemeral() == 0
        assert store.sweep_ephemeral(
            now=time.time() + shared.EPHEMERAL_TTL_SECONDS + 60) == 1
        with store.lock:
            assert uid not in store.peers
            assert "eph" not in store.name_index
            assert store.keys.get_pubkey(uid)[0] is None
        # re-create = NEW enrollment, NEW IP (full removal freed it)
        c3 = client_keys(tmp_path, "e3")
        msg, sig = enroll_fields(c3, "eph")
        ok, eph2 = store.register_v2("eph", c3["device_pub"],
                                     c3["node_pub"], EP,
                                     enroll_msg=msg, device_sig=sig,
                                     auth_caps=self._caps(store))
        assert ok, eph2
        assert eph2["internal_ip"] != eph["internal_ip"]

    def test_logout_removes_ephemeral_marks_others_offline(self, tmp_path):
        store = make_store(tmp_path)
        c = client_keys(tmp_path, "lg")
        msg, sig = enroll_fields(c, "lg-eph")
        ok, eph = store.register_v2("lg-eph", c["device_pub"],
                                    c["node_pub"], EP,
                                    enroll_msg=msg, device_sig=sig,
                                    auth_caps=self._caps(store))
        assert ok, eph
        assert store.logout(eph["uuid"]) == {"status": "ok", "removed": True}
        with store.lock:
            assert eph["uuid"] not in store.peers
        ok, dev = register_with_caps(store, "lg-norm",
                                     client_keys(tmp_path, "lg2"))
        assert ok, dev
        assert store.logout(dev["uuid"]) == {"status": "ok",
                                             "removed": False}
        assert store.peers[dev["uuid"]]["online"] is False

    def test_logout_wire_peer_action(self):
        h = ServerHarness()
        try:
            c = client_keys(_TMP, "wirelogout")
            resp = h.raw(_v2_register_req("wlo", c))
            assert resp["status"] == "ok"
            r = h.peer({"action": "logout"}, resp["uuid"], c["node_priv"])
            assert r["status"] == "ok" and r["removed"] is False
            assert h.store.peers[resp["uuid"]]["online"] is False
        finally:
            h.stop()


# --------------------------------------------------- wire-level gate

class TestRegisterWireGate:
    def test_auth_key_replaces_enroll_token(self):
        h = ServerHarness()
        try:
            _, secret = mint(h.store)
            c = client_keys(_TMP, "wirekey")
            resp = h.raw(_v2_register_req("wirekey", c,
                                          auth_key=secret))
            assert resp["status"] == "ok", resp
            key_id = next(iter(h.store.auth_keys._keys))
            assert h.store.auth_keys._keys[key_id]["used"] == 1
        finally:
            h.stop()

    def test_bad_auth_key_rejected_with_code(self):
        h = ServerHarness()
        try:
            c = client_keys(_TMP, "badkey")
            resp = h.raw(_v2_register_req(
                "badkey", c, auth_key="skey-zzzzzzzz-" + "b" * 40))
            assert resp["status"] == "error"
            assert resp["code"] == "unknown_key"
        finally:
            h.stop()

    def test_auth_key_requires_v2(self):
        h = ServerHarness()
        try:
            resp = h.raw({"action": "register", "name": "legacy",
                          "pubkey": "a" * 43 + "=", "port": 51820,
                          "auth_key": "skey-12345678-" + "c" * 40})
            assert resp["status"] == "error"
            assert resp["code"] == "auth_key_requires_v2"
        finally:
            h.stop()

    def test_no_skey_literal_anywhere_in_state(self):
        """ACCEPTANCE: grep -rn 'skey-' <state dir> finds nothing."""
        h = ServerHarness()
        try:
            _, secret = mint(h.store, name="ci")
            c = client_keys(_TMP, "grepme")
            assert h.raw(_v2_register_req(
                "grepme", c, auth_key=secret))["status"] == "ok"
            hits = []
            for root, _dirs, files in os.walk(h.tmp.name):
                for fname in files:
                    path = os.path.join(root, fname)
                    try:
                        with open(path, "rb") as f:
                            if b"skey-" in f.read():
                                hits.append(path)
                    except OSError:
                        pass
            assert hits == [], "plaintext secret(s) in %s" % hits
        finally:
            h.stop()
