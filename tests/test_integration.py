"""shomescale test suite - integration tests.

Tests that exercise multiple modules together:
store + ACL + rotation + protocol in a realistic flow.
"""

import json
import shutil
import socket
import tempfile
import threading
import time
import unittest.mock

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_store import PeersStore
from shomescale_protocol import send_json, recv_json
from shomescale_auth import authed_request
from tests.test_auth import fake_generate_keypair


def start_server(store, host="127.0.0.1"):
    """Start a TCP server for the given PeersStore.

    Delegates every connection to the REAL server.handle_client so these
    tests exercise the production request path (identity checks included),
    not a copy of it.
    """
    import server as server_mod

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, 0))
    srv.listen(5)
    srv.settimeout(2.0)
    port = srv.getsockname()[1]

    def handler():
        while True:
            try:
                conn, addr = srv.accept()
            except (socket.timeout, OSError):
                break
            try:
                server_mod.handle_client(conn, addr, store)
            except Exception:
                pass

    t = threading.Thread(target=handler, daemon=True)
    t.start()
    time.sleep(0.1)
    return srv, port, t



def authed(port, req, reg):
    """Authenticated coordination request as registered peer `reg`."""
    return authed_request("127.0.0.1", port, req,
                          peer={"uuid": reg["uuid"], "privkey": reg["privkey"]})


class TestIntegrationRegistration:
    """Full registration flow: client-like request → server response."""

    def setup_method(self):
        # ACLs unconfigured. F1 semantics: a CONFIGURED file that is
        # missing fails closed (deny-all), so "no ACLs" must be None.
        self.acls_file = None
        # Per-test private dir (t_8fc6c2f7 D-2): a fixed /tmp path is a
        # host-global rendezvous point — a concurrent pytest run (or a
        # crashed one whose writer lease lingered on the dead pid) booted
        # this store STANDBY and turned register into 503/store_unavailable.
        self._tmpdir = tempfile.mkdtemp(prefix="shome-int-reg-")
        self.peers_file = os.path.join(self._tmpdir, "peers.json")

        # Create empty peers file
        with open(self.peers_file, "w") as f:
            json.dump({}, f)

        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            self.store = PeersStore(self.peers_file, self.acls_file)
            self.srv, self.port, self.thread = start_server(self.store)

    def teardown_method(self):
        self.srv.close()
        self.thread.join(timeout=2)
        # S6b single-writer: hand the lease back so the next test's store
        # on the same path can acquire it (same-pid holder never dies,
        # so holder-death takeover would not fire within the session).
        self.store.release_writer_lease()
        for f in [self.acls_file, self.peers_file]:
            try:
                if f:
                    os.remove(f)
            except OSError:
                pass
        # Sidecars (.epoch, .seq.json, ...) die with the private dir.
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _send(self, req):
        """Send request to the server and get response."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(("127.0.0.1", self.port))
        send_json(sock, req)
        resp = recv_json(sock)
        sock.close()
        return resp

    def test_full_register_flow(self):
        """Register, verify auth token issued, and peer visibility works."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  fake_generate_keypair):
            resp = self._send({
                "action": "register",
                "name": "test-node",
                "pubkey": "dummy",
                "port": 51820,
            })
            assert resp["status"] == "ok"
            assert "uuid" in resp
            assert "internal_ip" in resp
            assert resp.get("privkey"), "server must return the private key"

            self._send({
                "action": "register",
                "name": "other-node",
                "pubkey": "dummy2",
                "port": 51821,
            })

        # Authenticated get_peers (wg-keyproof): sees the other node,
        # never itself
        peers = authed(self.port, {"action": "get_peers"}, resp)
        assert peers["status"] == "ok"
        names = [p["name"] for p in peers["peers"]]
        assert "other-node" in names
        assert "test-node" not in names  # self must be excluded

    def test_anonymous_get_peers_denied(self):
        """get_peers without identity/token must return no peers."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            self._send({
                "action": "register",
                "name": "secret-node",
                "pubkey": "dummy",
                "port": 51820,
            })

        resp = self._send({"action": "get_peers"})
        assert resp["status"] == "error"
        assert not resp.get("peers"), "anonymous request must not leak peers"

    def test_wrong_token_get_peers_denied(self):
        """A valid uuid with a wrong auth_token must be rejected."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            resp = self._send({
                "action": "register",
                "name": "node-t",
                "pubkey": "dummy",
                "port": 51820,
            })
        bad = self._send({"action": "get_peers",
                           "uuid": resp["uuid"],
                           "auth_token": "0" * 64})
        assert bad["status"] == "error"
        assert not bad.get("peers")

    def test_register_then_hello(self):
        """Register a peer, then heartbeat, verify it stays online."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  fake_generate_keypair):
            resp = self._send({
                "action": "register",
                "name": "heartbeat-node",
                "pubkey": "dummy",
                "port": 51820,
            })
        uid = resp["uuid"]

        # Heartbeat without an auth envelope must be rejected
        anon_hello = self._send({"action": "hello", "uuid": uid, "port": 51820})
        assert anon_hello["status"] == "error"

        # Send heartbeat with wg-keyproof identity
        hello = authed(self.port, {"action": "hello", "port": 51820}, resp)
        assert hello["status"] == "ok", hello

        # Verify the peer is online
        with self.store.lock:
            peer = self.store.peers.get(uid)
            assert peer is not None
            assert peer["online"] is True

    def test_register_duplicate_rejected(self):
        """Register same name twice - second should fail."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            r1 = self._send({
                "action": "register",
                "name": "duplicate-node",
                "pubkey": "dummy",
                "port": 51820,
            })
            r2 = self._send({
                "action": "register",
                "name": "duplicate-node",
                "pubkey": "dummy2",
                "port": 51821,
            })

        assert r1["status"] == "ok"
        assert r2["status"] == "error"
        assert "taken" in r2["msg"].lower()

    def test_get_keys_returns_privkey(self):
        """After registration, get_keys returns the stored keypair."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  fake_generate_keypair):
            reg = self._send({
                "action": "register",
                "name": "keytest-node",
                "pubkey": "dummy",
                "port": 51820,
            })
        uid = reg["uuid"]

        keys_resp = authed(self.port, {"action": "get_keys", "uuid": uid}, reg)
        assert keys_resp["status"] == "ok", keys_resp
        assert "keys" in keys_resp
        assert keys_resp["keys"]["privkey"] == reg["privkey"]
        assert keys_resp["keys"]["pubkey"]

        # Unauthenticated get_keys must not leak the private key
        leak = self._send({"action": "get_keys", "uuid": uid})
        assert leak["status"] == "error"
        assert "keys" not in leak

    def test_get_keys_cannot_fetch_other_peers_keys(self):
        """A peer's valid wg-keyproof must not unlock another peer's keypair."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  side_effect=iter([
                                      ("K1" + "A" * 41 + "=", "K1" + "B" * 41 + "="),
                                      ("K2" + "A" * 41 + "=", "K2" + "B" * 41 + "="),
                                  ])):
            a = self._send({"action": "register", "name": "key-a",
                             "pubkey": "dummy", "port": 51820})
            b = self._send({"action": "register", "name": "key-b",
                             "pubkey": "dummy2", "port": 51821})

        # A completes a valid keyproof for its OWN identity but asks for B's
        # keypair. Identity is bound to the signer, so this must be refused.
        steal = authed(self.port, {"action": "get_keys", "uuid": b["uuid"]}, a)
        assert steal["status"] == "error"
        assert "keys" not in steal


class TestIntegrationWithACLs:
    """Integration tests with ACL enforcement."""

    def setup_method(self):
        self.acls_file = "/tmp/test_int_acl2.%d.json" % os.getpid()
        # Per-process unique path (t_8fc6c2f7 D-2): see TestIntegrationRegistration.
        self._tmpdir = tempfile.mkdtemp(prefix="shome-int-acl-")
        self.peers_file = os.path.join(self._tmpdir, "peers.json")

        # Write an ACL config that isolates two groups
        acl_config = {
            "groups": {
                "isolated1": ["node-a"],
                "isolated2": ["node-b"],
            },
            "isolate": [
                {"group_a": "isolated1", "group_b": "isolated2"}
            ]
        }
        with open(self.acls_file, "w") as f:
            json.dump(acl_config, f)

        with open(self.peers_file, "w") as f:
            json.dump({}, f)

        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  return_value=("A" * 43 + "=", "B" * 43 + "=")):
            self.store = PeersStore(self.peers_file, self.acls_file)
            self.srv, self.port, self.thread = start_server(self.store)

    def teardown_method(self):
        self.srv.close()
        self.thread.join(timeout=2)
        # S6b single-writer: release the lease (see note in the class above).
        self.store.release_writer_lease()
        for f in [self.acls_file, self.peers_file]:
            try:
                if f:
                    os.remove(f)
            except OSError:
                pass
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _send(self, req):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(("127.0.0.1", self.port))
        send_json(sock, req)
        resp = recv_json(sock)
        sock.close()
        return resp

    def test_acl_filtering_during_get_peers(self):
        """Register two isolated nodes; each should not see the other."""
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  fake_generate_keypair):
            a = self._send({"action": "register", "name": "node-a",
                             "pubkey": "dummy", "port": 51820})
            b = self._send({"action": "register", "name": "node-b",
                             "pubkey": "dummy", "port": 51821})

        # node-a's get_peers should NOT include node-b
        peers = authed(self.port, {"action": "get_peers"}, a)
        assert peers["status"] == "ok", peers
        names = [p["name"] for p in peers.get("peers", [])]
        assert "node-b" not in names  # isolated
        assert "node-a" not in names  # self excluded

        # node-b's get_peers should NOT include node-a
        peers = authed(self.port, {"action": "get_peers"}, b)
        assert peers["status"] == "ok", peers
        names = [p["name"] for p in peers.get("peers", [])]
        assert "node-a" not in names  # isolated

    def test_unauthenticated_cannot_see_isolated_peers(self):
        """The old exploit: anonymous get_peers used to return everyone.

        Two mutually-isolated nodes must be invisible to an unauthenticated
        peer-list request.
        """
        mock_key = iter([("K1" + "A" * 41 + "=", "K1" + "B" * 41 + "="),
                          ("K2" + "A" * 41 + "=", "K2" + "B" * 41 + "=")])
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                  side_effect=mock_key):
            self._send({"action": "register", "name": "node-a",
                         "pubkey": "dummy", "port": 51820})
            self._send({"action": "register", "name": "node-b",
                         "pubkey": "dummy", "port": 51821})

        resp = self._send({"action": "get_peers"})
        assert resp["status"] == "error"
        assert not resp.get("peers")

        # name-only (no token) is equally denied
        resp = self._send({"action": "get_peers", "name": "node-a"})
        assert resp["status"] == "error"
        assert not resp.get("peers")
