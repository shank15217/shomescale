"""shomescale test suite - PeersStore tests."""

import sys
import os
import unittest.mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_store import PeersStore


class TestPeersStore:
    def test_register_new_peer(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A"*43+"=", "B"*43+"=")):
            store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
            ok, resp = store.register("node-a", "pubkey", "1.2.3.4:51820")
            assert ok
            assert resp["status"] == "ok"
            assert "uuid" in resp
            assert resp["name"] == "node-a"

    def test_register_duplicate_name(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A"*43+"=", "B"*43+"=")):
            store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
            store.register("node-a", "pubkey", "1.2.3.4:51820")
            ok, resp = store.register("node-a", "pubkey2", "1.2.3.4:51821")
            assert not ok
            assert resp["status"] == "error"
            assert "taken" in resp["msg"].lower()

    def test_hello(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A"*43+"=", "B"*43+"=")):
            store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
            ok, resp = store.register("node-a", "pubkey", "1.2.3.4:51820")
            _uid = resp["uuid"]

            # Update heartbeat by name
            ok, resp = store.hello("node-a", "1.2.3.4:51821")
            assert ok
            assert resp["status"] == "ok"

    def test_hello_unknown_name(self, tmp_path):
        store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
        ok, resp = store.hello("nonexistent", "1.2.3.4:51820")
        assert not ok
        assert resp["status"] == "error"

    def test_get_peers(self, tmp_path):
        mock_keypair = [("A"*43+"=", "B"*43+"="), ("C"*43+"=", "D"*43+"=")]
        idx = [0]
        def next_key():
            k = mock_keypair[min(idx[0], len(mock_keypair)-1)]
            idx[0] += 1
            return k
        with unittest.mock.patch("shomescale_rotation.generate_keypair", next_key):
            store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
            ok_a, resp_a = store.register("node-a", "pubkey", "1.2.3.4:51820")
            ok_b, resp_b = store.register("node-b", "pubkey2", "1.2.3.4:51821")
            assert ok_a and ok_b
            assert resp_a.get("auth_token") and resp_b.get("auth_token")

            # Anonymous call returns nothing (deny-by-default)
            assert store.get_peers() == []

            # Identified by name: sees the other node, never itself
            names = [p["name"] for p in store.get_peers(source_name="node-a")]
            assert names == ["node-b"]

            # Identified by uuid: resolves to canonical name for ACL matching
            uid_b = store.name_index["node-b"]
            names = [p["name"] for p in store.get_peers(source_uuid=uid_b)]
            assert names == ["node-a"]

            # Unresolvable identity also returns nothing
            assert store.get_peers(source_name="ghost-node") == []

            # all_peers=True is the trusted admin path (dashboard only)
            assert len(store.get_peers(all_peers=True)) == 2

    def test_authenticate(self, tmp_path):
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            store = PeersStore(str(tmp_path / "peers.json"), str(tmp_path / "acls.json"))
            ok, resp = store.register("auth-node", "pubkey", "1.2.3.4:51820")
        uid = resp["uuid"]
        tok = resp["auth_token"]

        assert store.authenticate(uid, tok) == (uid, "auth-node")
        assert store.authenticate("auth-node", tok) == (uid, "auth-node")
        # missing / wrong secret, unknown identity
        assert store.authenticate(uid, None) == (None, None)
        assert store.authenticate(uid, "") == (None, None)
        assert store.authenticate(uid, "f" * 64) == (None, None)
        assert store.authenticate("ghost", tok) == (None, None)
        # legacy peer without a stored secret cannot authenticate
        legacy_uid = "11111111-2222-3333-4444-555555555555"
        with store.lock:
            store.peers[legacy_uid] = {"name": "legacy", "uuid": legacy_uid}
        assert store.authenticate("legacy", "anything") == (None, None)
