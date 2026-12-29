"""shomescale test suite - end-to-end key revocation tests.

Covers: authorized revoke/unrevoke, denial of credentials and peer
distribution for revoked nodes, rotation preserving revocation,
revocation surviving restart, and client-side WireGuard teardown.
"""

import json
import sys
import os
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_auth as auth
from tests.test_auth import ServerHarness, fake_generate_keypair
from shomescale_rotation import KeyEngine
from shomescale_store import PeersStore


def _mock_keypair():
    import uuid as _uuid
    s = str(_uuid.uuid4())[:16]
    return (s + "P" * (44 - len(s)), s + "Q" * (44 - len(s)))


def make_store(tmp_path):
    """PeersStore with mocked key generation (no wg binary needed)."""
    with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
        return PeersStore(str(tmp_path / "peers.json"))


def register(store, name):
    with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
        ok, resp = store.register(name, "unused-pubkey", "1.2.3.4:51820")
    assert ok, resp
    return resp["uuid"]


class TestRotationPreservesRevocation:
    def test_rotate_refused_for_revoked(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            engine = KeyEngine(str(tmp_path))
            engine.create_keypair("p1")
            gen_before = engine.get_pubkey("p1")[1]
            engine.revoke("p1")

            priv, pub, gen = engine.rotate("p1")
            assert priv is None and pub is None and gen == 0
            assert engine.is_revoked("p1") is True
            assert engine.get_pubkey("p1")[1] == gen_before

    def test_rotate_all_online_skips_revoked(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            engine = KeyEngine(str(tmp_path))
            engine.create_keypair("p1")
            engine.create_keypair("p2")
            engine.revoke("p1")

            count = engine.rotate_all_online(["p1", "p2"])
            assert count == 1
            assert engine.get_pubkey("p1")[1] == 1  # revoked: untouched
            assert engine.get_pubkey("p2")[1] == 2
            assert engine.is_revoked("p1") is True

    def test_store_rotate_keys_preserves_revocation(self, tmp_path):
        store = make_store(tmp_path)
        u1 = register(store, "alice")
        u2 = register(store, "bob")
        store.revoke_peer("bob")
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            rotated = store.rotate_keys()
        assert [r["uuid"] for r in rotated] == [u1]
        assert store.is_revoked(u2) is True


class TestRevocationPersistence:
    def test_keystore_survives_restart(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            e1 = KeyEngine(str(tmp_path))
            e1.create_keypair("p1")
            e1.revoke("p1")
            e2 = KeyEngine(str(tmp_path))
            assert e2.is_revoked("p1") is True

    def test_store_reload_keeps_revoked_peer_offline(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "mallory")
        store.revoke_peer("mallory")

        # Reload models a process restart: the old writer releases its
        # S6b lease before the fresh store instance takes over.
        store.release_writer_lease()
        store2 = PeersStore(str(tmp_path / "peers.json"))
        assert store2.is_revoked("mallory") is True
        status = store2.get_status()
        m = [p for p in status["peers"] if p["name"] == "mallory"][0]
        assert m["revoked"] is True
        assert m["online"] is False
        # Revoked peer must not resurrect itself into the peer list
        assert store2.get_peers(source_name=None) == []


class TestDistributionDenial:
    def test_revoked_peer_excluded_from_peers(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "alice")
        register(store, "bob")
        # alice identifies -> bob visible, alice herself excluded (self)
        peers = store.get_peers(source_name="alice")
        assert "bob" in {p["name"] for p in peers}

        store.revoke_peer("bob")
        peers = store.get_peers(source_name="alice")
        assert "bob" not in {p["name"] for p in peers}

    def test_revoked_requestor_denied(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "alice")
        mallory = register(store, "mallory")
        store.revoke_peer("mallory")
        assert store.get_peers(source_uuid=mallory) is None
        assert store.get_peers(source_name="mallory") is None

    def test_revoked_credentials_denied(self, tmp_path):
        store = make_store(tmp_path)
        mallory = register(store, "mallory")
        assert store.get_peer_keys(mallory) is not None
        store.revoke_peer(mallory)
        assert store.get_peer_keys(mallory) is None

    def test_revoked_heartbeat_rejected(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "mallory")
        store.revoke_peer("mallory")
        ok, resp = store.hello("mallory", "1.2.3.4:51820")
        assert ok is False
        assert resp.get("revoked") is True
        # Cannot sneak back online
        assert store.get_status()["online"] == 0

    def test_revoked_cannot_reregister(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "mallory")
        store.revoke_peer("mallory")
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            ok, resp = store.register("mallory", "pk", "1.2.3.4:1")
        assert ok is False
        assert resp.get("revoked") is True

    def test_revoked_dns_records_removed(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "mallory")
        assert "mallory" in store.get_dns_records()
        store.revoke_peer("mallory")
        assert "mallory" not in store.get_dns_records()


class TestUnrevoke:
    def test_unrevoke_restores_access(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "alice")
        mallory = register(store, "mallory")
        store.revoke_peer("mallory")
        assert store.get_peer_keys(mallory) is None

        ok, resp = store.unrevoke_peer("mallory")
        assert ok is True
        assert store.is_revoked(mallory) is False
        # R2.2: revocation DELETES the quarantined private key for good
        # (a revoked node's identity must never remain restorable from
        # server disk). Unrevoking restores control-plane access — the
        # registered PUBLIC key still authenticates possession proofs —
        # but key handout never resumes: recovering a lost local key is
        # re-enrollment or a client-driven rotation.
        assert store.get_peer_keys(mallory) is None
        ok, resp = store.hello("mallory", "1.2.3.4:51820")
        assert ok is True
        assert "mallory" in {p["name"] for p in store.get_peers(source_name="alice")}


class TestServerAdminAuth:
    """revoke/unrevoke/rotate under the unified scoped-admin gate (P0-3).

    Ported from the D-branch env-token tests to shomescale-auth-v1
    admin-hmac: the env `SHOMESCALE_ADMIN_TOKEN` path was removed in the
    integration train; revocation lives in AdminEngine under the
    `keys:revoke` scope.
    """

    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        self.srv = ServerHarness()
        self.admin_id, self.secret = self.srv.admins.create(
            "ops", [auth.SCOPE_KEYS_REVOKE, auth.SCOPE_KEYS_ROTATE])

    def teardown_method(self):
        self.srv.stop()
        self._patcher.stop()

    def _revoke_admin(self, req):
        return self.srv.admin(req, self.admin_id, self.secret)

    def test_revoke_requires_admin(self):
        resp_reg = self.srv.register("mallory")
        resp = self.srv.raw({"action": "revoke", "peer": "mallory"})
        assert resp["status"] == "error"
        assert self.srv.store.is_revoked(resp_reg["uuid"]) is False

    def test_revoke_wrong_credentials_denied(self):
        resp_reg = self.srv.register("mallory")
        resp = self.srv.admin({"action": "revoke", "peer": "mallory"},
                              self.admin_id, "wrong-secret")
        assert resp["status"] == "error"
        assert self.srv.store.is_revoked(resp_reg["uuid"]) is False

    def test_revoke_wrong_scope_denied(self):
        resp_reg = self.srv.register("mallory")
        viewer_id, viewer_secret = self.srv.admins.create(
            "viewer", [auth.SCOPE_STATUS_READ])
        resp = self.srv.admin({"action": "revoke", "peer": "mallory"},
                              viewer_id, viewer_secret)
        assert resp["status"] == "error"
        assert resp.get("code") in ("forbidden_scope", "forbidden")
        assert self.srv.store.is_revoked(resp_reg["uuid"]) is False

    def test_revoke_with_scoped_admin_ok(self):
        resp_reg = self.srv.register("mallory")
        resp = self._revoke_admin({"action": "revoke", "peer": "mallory"})
        assert resp["status"] == "ok", resp
        assert self.srv.store.is_revoked(resp_reg["uuid"]) is True

    def test_admin_disabled_when_no_credentials_configured(self):
        srv2 = ServerHarness()
        try:
            resp = srv2.raw({"action": "revoke", "peer": "anyone"})
            assert resp["status"] == "error"
            assert resp.get("code") in ("no_admins", "auth_required")
        finally:
            srv2.stop()

    def test_rotate_keys_requires_admin(self):
        self.srv.register("alice")
        resp = self.srv.raw({"action": "rotate_keys"})
        assert resp["status"] == "error"
        resp = self._revoke_admin({"action": "rotate_keys"})
        assert resp["status"] == "ok"
        assert resp["rotated_count"] == 1

    def test_revoked_client_gets_revoked_flag(self):
        """hello / get_keys / get_peers all carry revoked:true for revoked peers."""
        reg = self.srv.register("mallory")
        uid, priv = reg["uuid"], reg["privkey"]
        self._revoke_admin({"action": "revoke", "peer": "mallory"})
        for action, extra in (("hello", {"name": "mallory", "port": 51820}),
                              ("get_keys", {"uuid": uid}),
                              ("get_peers", {})):
            req = {"action": action}
            req.update(extra)
            resp = self.srv.peer(req, uid, priv)
            assert resp.get("revoked") is True, (action, resp)
            assert resp["status"] == "error"
            assert resp.get("code") == "revoked"


class TestRevokeTeardownE2E:
    """P0-2: revoke via scoped admin -> wire reply carries teardown signal
    -> daemon's fetch_my_keys raises PeerRevokedError (WG teardown trigger),
    all under the final wg-keyproof protocol."""

    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        self.srv = ServerHarness()
        self.admin_id, self.secret = self.srv.admins.create(
            "ops", [auth.SCOPE_KEYS_REVOKE])

    def teardown_method(self):
        self.srv.stop()
        self._patcher.stop()

    def test_revoke_then_daemon_tears_down(self):
        import client_daemon
        reg = self.srv.register("victim")
        peer_auth = {"uuid": reg["uuid"], "privkey": reg["privkey"]}

        # Healthy first: fetch_my_keys returns the keypair over the wire.
        # get_keys now REQUIRES the wg-keyproof, so pass real credentials.
        keys = client_daemon.fetch_my_keys("127.0.0.1", self.srv.port,
                                           reg["uuid"], peer_auth=peer_auth)
        assert keys and keys["privkey"] == reg["privkey"]

        # Admin revokes over the same wire.
        resp = self.srv.admin({"action": "revoke", "peer": "victim"},
                              self.admin_id, self.secret)
        assert resp["status"] == "ok"

        # Daemon sees the unified `revoked: true` teardown signal on the
        # real protocol path and raises (run() maps that to handle_revocation
        # -> wg down + credentials wiped).
        try:
            client_daemon.fetch_my_keys("127.0.0.1", self.srv.port,
                                        reg["uuid"], peer_auth=peer_auth)
            assert False, "expected PeerRevokedError"
        except client_daemon.PeerRevokedError:
            pass

        # And the WG-state wipe itself works on real files.
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.json")
            wg = os.path.join(td, "wg0.conf")
            with open(cfg, "w") as f:
                json.dump({"name": "victim", "privkey": "SECRETKEY"}, f)
            with open(wg, "w") as f:
                f.write("[Interface]\nPrivateKey = SECRETKEY\n")
            with unittest.mock.patch.object(client_daemon, "is_configured",
                                            return_value=True), \
                 unittest.mock.patch.object(client_daemon, "wg_down") as m_down, \
                 unittest.mock.patch.object(client_daemon, "clean_dns"):
                client_daemon.handle_revocation(cfg, wg_conf_file=wg)
            m_down.assert_called_once()
            assert not os.path.exists(wg)
            assert json.load(open(cfg))["privkey"] == ""



class TestClientTeardown:
    def test_fetch_my_keys_raises_on_revoked(self):
        import client_daemon
        with unittest.mock.patch.object(
                client_daemon, "send_request",
                return_value={"status": "error", "msg": "Peer revoked", "revoked": True}):
            try:
                client_daemon.fetch_my_keys("h", 1, "uuid")
                assert False, "expected PeerRevokedError"
            except client_daemon.PeerRevokedError:
                pass

    def test_handle_revocation_removes_state(self, tmp_path):
        import client_daemon
        config_file = tmp_path / "config.json"
        wg_conf = tmp_path / "wg0.conf"
        config_file.write_text(json.dumps({"name": "m", "privkey": "SECRETKEY"}))
        wg_conf.write_text("[Interface]\nPrivateKey = SECRETKEY\n")

        with unittest.mock.patch.object(client_daemon, "is_configured",
                                        return_value=True), \
             unittest.mock.patch.object(client_daemon, "wg_down") as m_down, \
             unittest.mock.patch.object(client_daemon, "clean_dns"):
            client_daemon.handle_revocation(str(config_file), wg_conf_file=str(wg_conf))

        m_down.assert_called_once()
        assert not wg_conf.exists()
        saved = json.loads(config_file.read_text())
        assert saved["privkey"] == ""

    def test_daemon_loop_exits_on_revoked_heartbeat(self, tmp_path):
        import client_daemon
        config = {"name": "m", "uuid": "u-1", "internal_ip": "100.64.0.9",
                  "privkey": "x", "pubkey": "y", "listen_port": 51820}
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(config))

        calls = {"revoked_handled": False}

        def fake_send_request(host, port, req, timeout=10, peer_auth=None, **kw):
            if req["action"] == "hello":
                return {"status": "error", "msg": "Peer revoked", "revoked": True}
            return {"status": "ok"}

        def fake_handle_revocation(cf, wg_conf_file=None):
            calls["revoked_handled"] = True

        with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
             unittest.mock.patch.object(client_daemon, "setup_dns"), \
             unittest.mock.patch.object(client_daemon, "get_local_ip", return_value=None), \
             unittest.mock.patch.object(client_daemon, "fetch_my_keys", return_value=None), \
             unittest.mock.patch.object(client_daemon, "send_request", fake_send_request), \
             unittest.mock.patch.object(client_daemon, "handle_revocation", fake_handle_revocation):
            client_daemon.run(dict(config), str(config_file), "127.0.0.1", 1)

        assert calls["revoked_handled"] is True


class TestUnrevokeManualOnlyContract:
    """P2 contract: unrevoke restores SERVER-SIDE access only. The daemon
    never auto-re-registers after a revocation wipe, and credentials are
    never auto-recreated — recovery is a manual operator procedure behind
    the enrollment gate (README 'Recovering a revoked node')."""

    def test_wipe_keeps_uuid_for_manual_recovery(self, tmp_path):
        import client_daemon
        config = {"name": "m", "uuid": "u-1", "privkey": "SECRETKEY",
                  "pubkey": "PUB", "key_generation": 3,
                  "internal_ip": "100.64.0.9", "listen_port": 51820}
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(config))
        with unittest.mock.patch.object(client_daemon, "is_configured",
                                        return_value=False), \
             unittest.mock.patch.object(client_daemon, "clean_dns"):
            client_daemon.handle_revocation(str(config_file))
        saved = json.loads(config_file.read_text())
        assert saved["privkey"] == ""
        # Identity fields survive the wipe so operator Path A (restore the
        # escrowed keypair into config.json) can reuse the same identity.
        assert saved["uuid"] == "u-1" and saved["name"] == "m"

    def test_daemon_refuses_start_and_never_reregisters(self, tmp_path):
        import client_daemon
        wiped = {"name": "m", "uuid": "u-1", "privkey": "", "pubkey": "PUB",
                 "key_generation": 3, "internal_ip": "100.64.0.9",
                 "listen_port": 51820}
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(wiped))

        sent = []

        def spy_send_request(host, port, req, timeout=10, peer_auth=None, **kw):
            sent.append(req)
            return {"status": "ok"}

        with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
             unittest.mock.patch.object(client_daemon, "setup_dns"), \
             unittest.mock.patch.object(client_daemon, "get_local_ip", return_value=None), \
             unittest.mock.patch.object(client_daemon, "send_request", spy_send_request):
            client_daemon.run(dict(wiped), str(config_file), "127.0.0.1", 1)

        # No register/hello/any request at all: the refusal is terminal,
        # NOT a re-register flow.
        assert sent == []
        # And no credentials were auto-recreated on disk.
        assert json.loads(config_file.read_text()) == wiped

    def test_unrevoke_response_declares_manual_recovery(self, tmp_path):
        store = make_store(tmp_path)
        register(store, "mallory")
        store.revoke_peer("mallory")
        ok, resp = store.unrevoke_peer("mallory")
        assert ok is True
        # Wire-visible contract: recovery of the client is manual.
        assert resp.get("recovery") == "manual"

    def test_unrevoked_identity_gets_no_free_credentials(self, tmp_path):
        store = make_store(tmp_path)
        uid = register(store, "victim")
        _, pub_before, gen_before = store.keys.get_keypair(uid)
        store.revoke_peer("victim")
        store.unrevoke_peer("victim")
        # A register attempt on the OLD name after unrevoke cannot mint
        # credentials into the old identity: the name stays occupied.
        with unittest.mock.patch("shomescale_rotation.generate_keypair", _mock_keypair):
            ok, resp = store.register("victim", "pk", "1.2.3.4:1")
        assert ok is False
        assert "taken" in resp.get("msg", "").lower()
        # The escrowed keypair is untouched: no silent re-mint on unrevoke.
        _, pub, gen = store.keys.get_keypair(uid)
        assert (pub, gen) == (pub_before, gen_before)


class TestUnrevokeEnrollGate:
    """Wire-level contract: after revoke+unrevoke, the only way to give the
    machine credentials again is a plain `register` — the enrollment gate
    applies to it like to any new peer; the old identity never receives
    auto-recreated credentials."""

    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        self._saved_token = os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.admin_id, self.secret = self.srv.admins.create(
            "ops", [auth.SCOPE_KEYS_REVOKE])

    def teardown_method(self):
        self.srv.stop()
        self._patcher.stop()
        if self._saved_token is not None:
            os.environ[auth.ENROLL_TOKEN_ENV] = self._saved_token
        else:
            os.environ.pop(auth.ENROLL_TOKEN_ENV, None)

    def test_rerenroll_after_unrevoke_still_gated(self):
        # Initial enrollment happens while the gate is open.
        reg = self.srv.register("victim")
        old_uid = reg["uuid"]
        # Admin revokes, then lifts the revocation.
        assert self.srv.admin({"action": "revoke", "peer": "victim"},
                              self.admin_id, self.secret)["status"] == "ok"
        resp = self.srv.admin({"action": "unrevoke", "peer": "victim"},
                              self.admin_id, self.secret)
        assert resp["status"] == "ok"
        assert resp.get("recovery") == "manual"

        # Operator closes the enrollment gate (e.g. after initial rollout).
        os.environ[auth.ENROLL_TOKEN_ENV] = "gate-token"

        # An anonymous 're-register' cannot slip past the gate: the gate is
        # checked before any store lookup, so revoked-then-unrevoked history
        # buys nothing.
        resp = self.srv.raw({"action": "register", "name": "victim",
                             "pubkey": "", "port": 51820})
        assert resp.get("code") == "enroll_token"
        resp = self.srv.raw({"action": "register", "name": "victim",
                             "pubkey": "", "port": 51820,
                             "enroll_token": "wrong"})
        assert resp.get("code") == "enroll_token"

        # With the right token, re-enrollment mints a NEW identity; the old
        # uuid's name stays occupied and its escrowed keypair is untouched.
        resp = self.srv.raw({"action": "register", "name": "victim",
                             "pubkey": "", "port": 51820,
                             "enroll_token": "gate-token"})
        assert resp["status"] == "error"
        assert "taken" in resp.get("msg", "").lower()

        resp = self.srv.raw({"action": "register", "name": "victim-2",
                             "pubkey": "", "port": 51820,
                             "enroll_token": "gate-token"})
        assert resp["status"] == "ok"
        assert resp["uuid"] != old_uid
        assert self.srv.store.is_revoked(old_uid) is False
