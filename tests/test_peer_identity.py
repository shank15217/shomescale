"""Peer identity propagation + ACL enforcement proofs.

End-to-end scenario: three registered peers, two of them mutually isolated.
Asserts (through the REAL server.handle_client) that:

  * isolated peers can never receive each other in a peer list;
  * non-isolated peers still see their allowed peers;
  * self is never included in a peer list;
  * missing / wrong / stolen credentials are rejected with no peer data;
  * ACL visibility is symmetric (one-directional allow rules are impossible
    to exploit for half-open WireGuard tunnels);
  * the ACL engine is deny-by-default when no rule matches.
"""

import json
import os
import socket
import sys
import threading
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_mod
from shomescale_protocol import send_json, recv_json
from shomescale_auth import authed_request
from tests.test_auth import fake_generate_keypair
from shomescale_store import PeersStore
from shomescale_store_acls import AclEngine


ACL_CONFIG = {
    "groups": {
        "team_a": ["alpha"],
        "team_b": ["beta"],
        "ops": ["friend"],
    },
    "isolate": [
        {"group_a": "team_a", "group_b": "team_b"},
    ],
}


def rpc(store, req):
    """Drive the real handle_client with one request; return the response."""
    a, b = socket.socketpair()
    t = threading.Thread(
        target=server_mod.handle_client,
        args=(b, ("203.0.113.9", 40000), store),
        daemon=True,
    )
    t.start()
    try:
        send_json(a, req)
        resp = recv_json(a)
    finally:
        a.close()
    t.join(timeout=5)
    return resp


def register(store, name, port):
    resp = rpc(store, {"action": "register", "name": name,
                        "pubkey": "dummy", "port": port})
    assert resp["status"] == "ok", resp
    return resp  # uuid + privkey


def authed_rpc(store, req, peer):
    """Two-message wg-keyproof handshake through the real handle_client."""
    a, b = socket.socketpair()
    t = threading.Thread(
        target=server_mod.handle_client,
        args=(b, ("203.0.113.9", 40000), store),
        daemon=True,
    )
    t.start()
    try:
        return authed_request(None, None, req, peer=peer, connect=lambda: a)
    finally:
        a.close()
    t.join(timeout=5)


def get_peers(store, ident):
    return authed_rpc(store, {"action": "get_peers"},
                      {"uuid": ident["uuid"], "privkey": ident["privkey"]})


def make_store_from_dir(d):
    acls_file = os.path.join(d, "acls.json")
    with open(acls_file, "w") as f:
        json.dump(ACL_CONFIG, f)
    with unittest.mock.patch("shomescale_rotation.generate_keypair",
                              return_value=("A" * 43 + "=", "B" * 43 + "=")):
        return PeersStore(os.path.join(d, "peers.json"), acls_file)


class TestPeerIsolation:
    def setup_method(self):
        import tempfile
        self.tmpdir = tempfile.mkdtemp()
        self.store = make_store_from_dir(self.tmpdir)
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  fake_generate_keypair):
            self.alpha = register(self.store, "alpha", 51820)
            self.beta = register(self.store, "beta", 51821)
            self.friend = register(self.store, "friend", 51822)

    def teardown_method(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # ---- the core ACL proofs ----

    def test_isolated_alpha_cannot_receive_beta(self):
        resp = get_peers(self.store, self.alpha)
        assert resp["status"] == "ok"
        names = [p["name"] for p in resp["peers"]]
        assert "beta" not in names
        assert "friend" in names          # allowed peers still visible
        assert "alpha" not in names       # self excluded

    def test_isolated_beta_cannot_receive_alpha(self):
        resp = get_peers(self.store, self.beta)
        names = [p["name"] for p in resp["peers"]]
        assert "alpha" not in names
        assert "friend" in names
        assert "beta" not in names

    def test_allowed_peer_sees_both_isolated_peers(self):
        resp = get_peers(self.store, self.friend)
        names = [p["name"] for p in resp["peers"]]
        assert set(names) == {"alpha", "beta"}
        assert "friend" not in names

    def test_no_endpoint_or_key_leak_of_isolated_peer(self):
        """The isolated peer must be absent entirely, not just filtered names."""
        resp = get_peers(self.store, self.alpha)
        assert all(p["name"] != "beta" and p["uuid"] != self.beta["uuid"]
                   for p in resp["peers"])

    # ---- identity enforcement ----

    def test_anonymous_get_peers_denied(self):
        resp = rpc(self.store, {"action": "get_peers"})
        assert resp["status"] == "error"
        assert not resp.get("peers")

    def test_name_without_token_denied(self):
        resp = rpc(self.store, {"action": "get_peers", "name": "alpha"})
        assert resp["status"] == "error"
        assert not resp.get("peers")

    def test_wrong_key_denied(self):
        """A proof computed with the WRONG private key must be rejected."""
        import base64
        import os as _os
        fake_priv = base64.b64encode(_os.urandom(32)).decode()
        resp = authed_rpc(self.store, {"action": "get_peers"},
                          {"uuid": self.alpha["uuid"], "privkey": fake_priv})
        assert resp["status"] == "error"
        assert not resp.get("peers")

    def test_impersonation_denied(self):
        """beta's private key cannot claim alpha's uuid."""
        resp = authed_rpc(self.store, {"action": "get_peers"},
                          {"uuid": self.alpha["uuid"],
                           "privkey": self.beta["privkey"]})
        assert resp["status"] == "error"
        assert not resp.get("peers")

    def test_valid_key_wrong_uuid_denied(self):
        """A real peer key presented for an unknown uuid is denied."""
        resp = authed_rpc(self.store, {"action": "get_peers"},
                          {"uuid": "550e8400-e29b-41d4-a716-446655440000",
                           "privkey": self.alpha["privkey"]})
        assert resp["status"] == "error"

    def test_client_daemon_sends_identity(self):
        """Static proof: the daemon's peer-list request carries identity."""
        import inspect
        import client_daemon
        # R2.1 wrapped run() to scope the TLS transport policy; the daemon
        # loop itself (with the identity-bound get_peers call) now lives in
        # _run_daemon. Invariant under test is unchanged.
        src = inspect.getsource(client_daemon._run_daemon)
        idx = src.index('"get_peers"')
        window = src[idx - 200: idx + 400]
        assert "peer_auth" in window, \
            "get_peers request must be bound to the authenticated peer identity"


class TestAclSemantics:
    def _engine(self, tmp_path, config):
        f = tmp_path / "acls.json"
        f.write_text(json.dumps(config))
        return AclEngine(str(f))

    def test_deny_by_default_when_no_rule_matches(self, tmp_path):
        engine = self._engine(tmp_path, {
            "groups": {"x": ["node-x"]},
            "rules": [{"from": "x", "to": "x", "action": "allow"}],
        })
        assert engine.is_allowed("node-x", "node-x") is True
        assert engine.is_allowed("node-x", "node-z") is False
        assert engine.is_allowed("node-z", "node-x") is False

    def test_anonymous_source_sees_nothing(self, tmp_path):
        engine = self._engine(tmp_path, {"groups": {}, "rules": [
            {"from": "*", "to": "*", "action": "allow"}]})
        candidates = [{"name": "a"}, {"name": "b"}]
        assert engine.filter_peers(None, candidates) == []
        assert engine.filter_peers("", candidates) == []

    def test_visibility_requires_both_directions(self, tmp_path):
        # one-directional allow: a -> b only. WireGuard is symmetric, so
        # neither side may learn about the other.
        engine = self._engine(tmp_path, {
            "groups": {"ga": ["node-a"], "gb": ["node-b"]},
            "rules": [{"from": "ga", "to": "gb", "action": "allow"}],
        })
        assert engine.is_allowed("node-a", "node-b") is True
        assert engine.is_allowed("node-b", "node-a") is False
        a_view = [p["name"] for p in
                  engine.filter_peers("node-a", [{"name": "node-b"}])]
        b_view = [p["name"] for p in
                  engine.filter_peers("node-b", [{"name": "node-a"}])]
        assert a_view == []   # asymmetric rule grants nothing, symmetric mesh
        assert b_view == []

    def test_symmetric_pair_mutually_visible(self, tmp_path):
        engine = self._engine(tmp_path, {
            "groups": {"ga": ["node-a"], "gb": ["node-b"]},
            "rules": [
                {"from": "ga", "to": "gb", "action": "allow"},
                {"from": "gb", "to": "ga", "action": "allow"},
            ],
        })
        assert [p["name"] for p in
                engine.filter_peers("node-a", [{"name": "node-b"}])] == ["node-b"]
        assert [p["name"] for p in
                engine.filter_peers("node-b", [{"name": "node-a"}])] == ["node-a"]
