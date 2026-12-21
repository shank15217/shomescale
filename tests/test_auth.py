"""shomescale-auth-v1 negative + positive authorization tests.

Every protected action is exercised over a REAL TCP socket against the
real server.handle_client() code path. The core assertion style is:
"attacker gets {status:error, code:...} and NO data leak".
"""

import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_auth as auth
import server as server_mod
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def fake_generate_keypair():
    """Real X25519 keypairs in WireGuard base64 format (no `wg` CLI needed)."""
    while True:
        priv = bytearray(os.urandom(32))
        priv[0] &= 248
        priv[31] &= 127
        priv[31] |= 64
        priv = bytes(priv)
        pub = auth.x25519_pub(priv)
        if pub != b"\x00" * 32:  # skip low-order points
            return (base64.b64encode(priv).decode(),
                    base64.b64encode(pub).decode())


def _connect(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(("127.0.0.1", port))
    return s


class ServerHarness:
    """Real handle_client() on a real socket, isolated store/limiter."""

    def __init__(self, acls_file=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                acls_file)
        self.admins = auth.AdminEngine(
            os.path.join(self.tmp.name, auth.ADMINS_FILE))
        # Generous limiter by default; rate-limit test builds its own.
        self.limiter = auth.AuthRateLimiter(max_fails=1000, window=60)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.srv.settimeout(2.0)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()

        def loop():
            while not self._stop.is_set():
                try:
                    conn, addr = self.srv.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(
                    target=server_mod.handle_client,
                    args=(conn, addr, self.store, self.admins, self.limiter),
                    daemon=True).start()

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop(self):
        self._stop.set()
        self.srv.close()
        self.tmp.cleanup()

    # -- raw request helpers -------------------------------------------------

    def raw(self, req):
        """Single message, no auth handshake. Returns first response."""
        s = _connect(self.port)
        try:
            send_json(s, req)
            return recv_json(s)
        finally:
            s.close()

    def peer(self, req, uuid, privkey, tamper_proof=False, swap_uuid=False):
        """Full wg-keyproof handshake; can tamper at each step."""
        client_nonce = auth.new_nonce()
        r1 = dict(req)
        r1["auth"] = {"method": "wg-keyproof", "uuid": uuid,
                      "client_nonce": client_nonce}
        s = _connect(self.port)
        try:
            send_json(s, r1)
            challenge = recv_json(s)
            if challenge.get("status") != "challenge":
                return challenge
            proof = auth.peer_proof(privkey, challenge["server_pubkey"],
                                    client_nonce, challenge["server_nonce"],
                                    uuid)
            if tamper_proof:
                proof = "00" * 32
            r2 = dict(r1)
            r2["auth"] = dict(r1["auth"])
            r2["auth"].update({"server_nonce": challenge["server_nonce"],
                               "proof": proof})
            if swap_uuid:
                r2["auth"]["uuid"] = "deadbeef-0000-0000-0000-000000000000"
            send_json(s, r2)
            return recv_json(s)
        finally:
            s.close()

    def admin(self, req, admin_id, secret):
        client_nonce = auth.new_nonce()
        r1 = dict(req)
        r1["auth"] = {"method": "admin-hmac", "admin_id": admin_id,
                      "client_nonce": client_nonce}
        s = _connect(self.port)
        try:
            send_json(s, r1)
            challenge = recv_json(s)
            if challenge.get("status") != "challenge":
                return challenge
            r2 = dict(r1)
            r2["auth"] = dict(r1["auth"])
            r2["auth"].update({
                "server_nonce": challenge["server_nonce"],
                "proof": auth.admin_proof(secret, client_nonce,
                                          challenge["server_nonce"],
                                          admin_id)})
            send_json(s, r2)
            return recv_json(s)
        finally:
            s.close()

    def register(self, name):
        resp = self.raw({"action": "register", "name": name,
                         "pubkey": "", "port": 51820})
        return resp  # {"status":"ok","uuid":...,"privkey":...}


class AuthTestBase(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Never inherit a real admins.json / enroll token from the env.
        env_patcher = unittest.mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)


# ---------------------------------------------------------------------------
# Negative: unauthenticated access to every protected action
# ---------------------------------------------------------------------------

class TestAnonymousRejected(AuthTestBase):
    def test_get_keys_anonymous_rejected_and_no_key_leak(self):
        reg = self.srv.register("victim")
        resp = self.srv.raw({"action": "get_keys", "uuid": reg["uuid"]})
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "auth_required")
        self.assertNotIn("keys", resp)
        self.assertNotIn("privkey", json.dumps(resp))

    def test_get_peers_anonymous_rejected(self):
        self.srv.register("alice")
        resp = self.srv.raw({"action": "get_peers"})
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "auth_required")
        self.assertNotIn("peers", resp)

    def test_get_peers_claimed_name_no_longer_bypasses(self):
        # Old bug: {"action":"get_peers","name":"alice"} identified the
        # caller WITHOUT any proof. Name claims are now inert.
        self.srv.register("alice")
        resp = self.srv.raw({"action": "get_peers", "name": "alice"})
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "auth_required")

    def test_hello_anonymous_rejected(self):
        reg = self.srv.register("alice")
        resp = self.srv.raw({"action": "hello", "name": reg["uuid"],
                             "port": 51820})
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "auth_required")

    def test_admin_actions_anonymous_rejected(self):
        for action in ("rotate_keys", "reload_acls", "get_status"):
            resp = self.srv.raw({"action": action})
            self.assertEqual(resp["status"], "error", action)
            self.assertEqual(resp.get("code"), "auth_required", action)
        # rotate_keys must NOT have mutated anything
        self.assertEqual(
            self.srv.store.keys.get_pubkey("x")[1], 0)

    def test_peer_proof_cannot_auth_admin_action(self):
        reg = self.srv.register("alice")
        resp = self.srv.peer({"action": "rotate_keys"}, reg["uuid"],
                             reg["privkey"])
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "auth_required")
        # and get_status via peer auth
        resp = self.srv.peer({"action": "get_status"}, reg["uuid"],
                             reg["privkey"])
        self.assertEqual(resp.get("code"), "auth_required")


class TestBadProofs(AuthTestBase):
    def setUp(self):
        super().setUp()
        self.alice = self.srv.register("alice")

    def test_tampered_proof_rejected(self):
        resp = self.srv.peer({"action": "get_keys", "uuid": self.alice["uuid"]},
                             self.alice["uuid"], self.alice["privkey"],
                             tamper_proof=True)
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "invalid_proof")
        self.assertNotIn("privkey", json.dumps(resp))

    def test_wrong_privkey_rejected(self):
        other_priv, _ = fake_generate_keypair()
        resp = self.srv.peer({"action": "get_keys", "uuid": self.alice["uuid"]},
                             self.alice["uuid"], other_priv)
        self.assertEqual(resp.get("code"), "invalid_proof")

    def test_unknown_uuid_fails_identically_to_wrong_proof(self):
        # P2-9: no enumeration oracle. An unknown uuid now receives the
        # challenge like anyone else and fails post-verify with the exact
        # code a registered peer with a wrong key gets.
        resp = self.srv.peer({"action": "get_keys", "uuid": "nope"},
                             "nope", self.alice["privkey"])
        self.assertEqual(resp.get("status"), "error")
        self.assertEqual(resp.get("code"), "invalid_proof")
        self.assertNotIn("privkey", json.dumps(resp))
        self.assertNotIn("unknown_peer", json.dumps(resp))

    def test_unknown_uuid_gets_challenge_like_registered(self):
        # P2-9: the FIRST message must be answered with a challenge for
        # unknown and registered uuids alike - a distinguishable
        # pre-challenge error would be an enumeration oracle.
        def first_message(uid):
            r = {"action": "get_keys", "uuid": uid,
                 "auth": {"method": "wg-keyproof", "uuid": uid,
                          "client_nonce": auth.new_nonce()}}
            s = _connect(self.srv.port)
            try:
                send_json(s, r)
                return recv_json(s)
            finally:
                s.close()

        known = first_message(self.alice["uuid"])
        unknown = first_message("no-such-uuid-at-all")
        self.assertEqual(known.get("status"), "challenge")
        self.assertEqual(unknown.get("status"), "challenge")
        # Same response fields (server_nonce/server_pubkey values differ
        # by construction; shape and code must be identical).
        self.assertEqual(set(unknown), set(known))
        self.assertNotIn("unknown_peer", json.dumps(unknown))

    def test_uuid_swap_in_second_message_rejected(self):
        resp = self.srv.peer({"action": "hello", "name": self.alice["uuid"],
                              "port": 51820},
                             self.alice["uuid"], self.alice["privkey"],
                             swap_uuid=True)
        self.assertEqual(resp.get("code"), "bad_challenge")

    def test_proof_without_challenge_rejected(self):
        # Client fabricates a proof+nonce up front (no server nonce known):
        # must never be accepted.
        fake_auth = {"method": "wg-keyproof", "uuid": self.alice["uuid"],
                     "client_nonce": auth.new_nonce(),
                     "server_nonce": auth.new_nonce(),
                     "proof": "ab" * 32}
        resp = self.srv.raw({"action": "get_keys",
                             "uuid": self.alice["uuid"], "auth": fake_auth})
        self.assertEqual(resp.get("code"), "bad_request")

    def test_replay_of_captured_exchange_rejected(self):
        # Capture a full valid exchange for get_keys.
        client_nonce = auth.new_nonce()
        s = _connect(self.srv.port)
        req = {"action": "get_keys", "uuid": self.alice["uuid"],
               "auth": {"method": "wg-keyproof", "uuid": self.alice["uuid"],
                        "client_nonce": client_nonce}}
        send_json(s, req)
        ch = recv_json(s)
        req["auth"]["server_nonce"] = ch["server_nonce"]
        req["auth"]["proof"] = auth.peer_proof(
            self.alice["privkey"], ch["server_pubkey"], client_nonce,
            ch["server_nonce"], self.alice["uuid"])
        send_json(s, req)
        good = recv_json(s)
        s.close()
        self.assertEqual(good["status"], "ok")  # first use works

        # Replay the exact captured messages on a fresh connection.
        s = _connect(self.srv.port)
        try:
            replay1 = {"action": "get_keys", "uuid": self.alice["uuid"],
                       "auth": {"method": "wg-keyproof",
                                "uuid": self.alice["uuid"],
                                "client_nonce": client_nonce}}
            send_json(s, replay1)
            ch2 = recv_json(s)
            replay2 = dict(replay1)
            replay2["auth"] = dict(replay1["auth"])
            replay2["auth"].update({"server_nonce": ch2["server_nonce"],
                                    "proof": req["auth"]["proof"]})
            send_json(s, replay2)
            replayed = recv_json(s)
        finally:
            s.close()
        # New server nonce -> old proof is cryptographically invalid.
        self.assertEqual(replayed["status"], "error")
        self.assertEqual(replayed.get("code"), "invalid_proof")


class TestServerNonceEquality(AuthTestBase):
    """P0-A regression (t_0cb221ea): the server must verify proofs against
    the nonce IT ISSUED and reject any response that does not echo that
    exact value. The admin HMAC key is static (sha256(secret)) with no
    ephemeral, so without this check a captured admin msg2 replays forever
    on fresh connections (full admin auth)."""

    def setUp(self):
        super().setUp()
        self.admin_id, self.secret = self.srv.admins.create(
            "ops", [auth.SCOPE_STATUS_READ])

    def _capture_admin_exchange(self):
        """Full legit get_status session; returns (msg1, msg2) wire frames."""
        client_nonce = auth.new_nonce()
        msg1 = {"action": "get_status",
                "auth": {"method": "admin-hmac", "admin_id": self.admin_id,
                         "client_nonce": client_nonce}}
        s = _connect(self.srv.port)
        try:
            send_json(s, msg1)
            ch = recv_json(s)
            self.assertEqual(ch.get("status"), "challenge")
            msg2 = {"action": "get_status",
                    "auth": {"method": "admin-hmac",
                             "admin_id": self.admin_id,
                             "client_nonce": client_nonce,
                             "server_nonce": ch["server_nonce"],
                             "proof": auth.admin_proof(
                                 self.secret, client_nonce,
                                 ch["server_nonce"], self.admin_id)}}
            send_json(s, msg2)
            ok = recv_json(s)
            self.assertEqual(ok["status"], "ok")  # first use works
            self.assertIn("data", ok)
        finally:
            s.close()
        return msg1, msg2

    def test_replay_of_captured_admin_exchange_rejected(self):
        # Mirror of test_replay_of_captured_exchange_rejected for ADMIN.
        # Attacker holds only frames captured from one plaintext session,
        # zero knowledge of the secret.
        msg1, msg2 = self._capture_admin_exchange()
        s = _connect(self.srv.port)
        try:
            send_json(s, msg1)
            recv_json(s)              # fresh challenge - attacker ignores it
            send_json(s, msg2)        # captured proof bound to OLD nonce
            resp = recv_json(s)
        finally:
            s.close()
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_challenge")
        self.assertNotIn("data", resp)  # no status payload leaked

    def test_admin_mismatched_echoed_server_nonce_rejected(self):
        # A valid HMAC over a DIFFERENT server_nonce (fabricated or from
        # another session) must be rejected: the echo is never accepted as
        # verification input.
        client_nonce = auth.new_nonce()
        wrong = auth.new_nonce()
        s = _connect(self.srv.port)
        try:
            send_json(s, {"action": "get_status", "auth": {
                "method": "admin-hmac", "admin_id": self.admin_id,
                "client_nonce": client_nonce}})
            ch = recv_json(s)
            self.assertEqual(ch.get("status"), "challenge")
            send_json(s, {"action": "get_status", "auth": {
                "method": "admin-hmac", "admin_id": self.admin_id,
                "client_nonce": client_nonce, "server_nonce": wrong,
                "proof": auth.admin_proof(self.secret, client_nonce, wrong,
                                          self.admin_id)}})
            resp = recv_json(s)
        finally:
            s.close()
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_challenge")
        self.assertNotIn("data", resp)

    def test_peer_mismatched_echoed_server_nonce_rejected(self):
        # Defense in depth on the peer path (ephemeral already binds the
        # proof per-connection): a valid proof over a wrong echoed nonce
        # is rejected at the nonce-equality gate, before HMAC verification.
        reg = self.srv.register("alice")
        client_nonce = auth.new_nonce()
        wrong = auth.new_nonce()
        s = _connect(self.srv.port)
        try:
            send_json(s, {"action": "get_keys", "uuid": reg["uuid"],
                          "auth": {"method": "wg-keyproof",
                                   "uuid": reg["uuid"],
                                   "client_nonce": client_nonce}})
            ch = recv_json(s)
            self.assertEqual(ch.get("status"), "challenge")
            send_json(s, {"action": "get_keys", "uuid": reg["uuid"],
                          "auth": {"method": "wg-keyproof",
                                   "uuid": reg["uuid"],
                                   "client_nonce": client_nonce,
                                   "server_nonce": wrong,
                                   "proof": auth.peer_proof(
                                       reg["privkey"], ch["server_pubkey"],
                                       client_nonce, wrong, reg["uuid"])}})
            resp = recv_json(s)
        finally:
            s.close()
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_challenge")
        self.assertNotIn("keys", resp)


class TestLeastPrivilege(AuthTestBase):
    def test_peer_cannot_fetch_other_peers_keys(self):
        alice = self.srv.register("alice")
        bob = self.srv.register("bob")
        resp = self.srv.peer({"action": "get_keys", "uuid": bob["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "forbidden")
        self.assertNotIn("privkey", json.dumps(resp))

    def test_peer_can_fetch_own_keys(self):
        alice = self.srv.register("alice")
        resp = self.srv.peer({"action": "get_keys", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(resp["keys"]["privkey"], alice["privkey"])

    def test_get_peers_acl_bound_to_authenticated_identity(self):
        # alice in isolated-a, bob in isolated-b: neither may see the other.
        self.srv.stop()  # rebuild with ACL file
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        acls_path = os.path.join(tmp.name, "acls.json")
        with open(acls_path, "w") as f:
            json.dump({"groups": {"isolated-a": ["alice"],
                                  "isolated-b": ["bob"]},
                       "isolate": [{"group_a": "isolated-a",
                                    "group_b": "isolated-b"}]}, f)
        self.srv = ServerHarness(acls_file=acls_path)
        alice = self.srv.register("alice")
        self.srv.register("bob")
        resp = self.srv.peer({"action": "get_peers"}, alice["uuid"],
                             alice["privkey"])
        self.assertEqual(resp["status"], "ok")
        names = [p["name"] for p in resp["peers"]]
        self.assertNotIn("bob", names)

    def test_hello_updates_endpoint_only_for_authenticated_peer(self):
        alice = self.srv.register("alice")
        bob = self.srv.register("bob")
        resp = self.srv.peer({"action": "hello", "name": bob["uuid"],
                              "port": 9999},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp["status"], "ok")  # identity is enforced in auth
        # The uuid the attacker TRIED to claim must be untouched:
        with self.srv.store.lock:
            self.assertNotIn(":9999", self.srv.store.peers[bob["uuid"]]
                             .get("endpoint", ""))
        # ...the authenticated peer got the update instead.
        with self.srv.store.lock:
            self.assertIn(":9999", self.srv.store.peers[alice["uuid"]]
                          ["endpoint"])


class TestAdminAuth(AuthTestBase):
    def setUp(self):
        super().setUp()
        self.alice = self.srv.register("alice")

    def test_unknown_admin_id_rejected(self):
        resp = self.srv.admin({"action": "get_status"}, "ffffffff",
                              "not-a-real-secret")
        self.assertEqual(resp.get("code"), "unknown_admin")

    def test_wrong_secret_rejected(self):
        aid, _ = self.srv.admins.create("ops", [auth.SCOPE_STATUS_READ])
        resp = self.srv.admin({"action": "get_status"}, aid, "wrong-secret")
        self.assertEqual(resp.get("code"), "invalid_proof")

    def test_revoked_admin_rejected(self):
        aid, secret = self.srv.admins.create("ops", [auth.SCOPE_STATUS_READ])
        self.srv.admins.revoke(aid)
        resp = self.srv.admin({"action": "get_status"}, aid, secret)
        self.assertEqual(resp.get("code"), "unknown_admin")

    def test_scope_enforcement(self):
        # status-only admin may read status but NOT rotate keys
        aid, secret = self.srv.admins.create("viewer",
                                             [auth.SCOPE_STATUS_READ])
        resp = self.srv.admin({"action": "get_status"}, aid, secret)
        self.assertEqual(resp["status"], "ok")
        self.assertIn("data", resp)

        resp = self.srv.admin({"action": "rotate_keys"}, aid, secret)
        self.assertEqual(resp.get("code"), "forbidden_scope")

        # rotate-scoped admin triggers rotation
        rid, rsecret = self.srv.admins.create("rotator",
                                              [auth.SCOPE_KEYS_ROTATE])
        resp = self.srv.admin({"action": "rotate_keys"}, rid, rsecret)
        self.assertEqual(resp["status"], "ok")
        self.assertGreaterEqual(resp["rotated_count"], 1)

        # reload-scoped admin reloads ACLs
        lid, lsecret = self.srv.admins.create("acladmin",
                                              [auth.SCOPE_ACLS_RELOAD])
        resp = self.srv.admin({"action": "reload_acls"}, lid, lsecret)
        self.assertEqual(resp["status"], "ok")

    def test_admins_file_contains_only_hashes(self):
        _, secret = self.srv.admins.create("ops")
        with open(self.srv.admins.path) as f:
            blob = f.read()
        self.assertNotIn(secret, blob)
        self.assertIn("secret_sha256", blob)

    def test_unknown_scope_rejected_at_creation(self):
        with self.assertRaises(ValueError):
            self.srv.admins.create("bad", ["god-mode"])


class TestEnrollToken(AuthTestBase):
    def test_registration_gated_by_enroll_token(self):
        os.environ[auth.ENROLL_TOKEN_ENV] = "s3cret-bootstrap"
        resp = self.srv.raw({"action": "register", "name": "eve",
                             "pubkey": "", "port": 51820})
        self.assertEqual(resp.get("code"), "enroll_token")

        resp = self.srv.raw({"action": "register", "name": "eve",
                             "pubkey": "", "port": 51820,
                             "enroll_token": "wrong"})
        self.assertEqual(resp.get("code"), "enroll_token")

        resp = self.srv.raw({"action": "register", "name": "eve",
                             "pubkey": "", "port": 51820,
                             "enroll_token": "s3cret-bootstrap"})
        self.assertEqual(resp["status"], "ok")


class TestRateLimit(unittest.TestCase):
    def test_repeated_failures_lock_out_source(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = PeersStore(os.path.join(tmp.name, "peers.json"))
        limiter = auth.AuthRateLimiter(max_fails=3, window=60)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        s.settimeout(2)
        port = s.getsockname()[1]
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, addr = s.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(target=server_mod.handle_client,
                                 args=(conn, addr, store, None, limiter),
                                 daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(lambda: (stop.set(), s.close()))

        def anon_get_keys():
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                send_json(c, {"action": "get_status"})
                return recv_json(c)
            finally:
                c.close()

        codes = []
        for _ in range(5):
            codes.append(anon_get_keys().get("code"))
        self.assertEqual(codes[:3], ["auth_required"] * 3)
        self.assertIn("rate_limited", codes[3:],
                      f"expected rate_limited after 3 fails, got {codes}")


class TestRateLimiterSemantics(unittest.TestCase):
    """F-3 regressions: exactly-one-fail, no self-extension, no laundering.

    Pre-fix bugs these guard against:
      * every internal limiter.fail() ALSO hit handle_client's outer
        limiter.fail() -> rejections counted TWICE;
      * the rate_limited rejection itself appended a failure -> a locked-out
        source extended its own lockout with every probe;
      * limiter.clear() on success wiped the whole bucket -> one legit peer
        behind the same NAT laundered an attacker's failures indefinitely.
    """

    def setUp(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        env_patcher = unittest.mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)

    def _bucket(self):
        return list(self.srv.limiter.fails.get("127.0.0.1", []))

    def test_rejection_counts_exactly_one_failure(self):
        # Double-count regression. The harness reads self.limiter at accept
        # time, so swapping it here governs all subsequent connections.
        self.srv.limiter = auth.AuthRateLimiter(max_fails=1000, window=60)
        alice = self.srv.register("alice")

        # Path A: anonymous admin action -> auth_required (always was 1).
        for _ in range(2):
            resp = self.srv.raw({"action": "get_status"})
            self.assertEqual(resp.get("code"), "auth_required")
        # Path B: tampered peer proof -> invalid_proof (was counted 2x:
        # internal fail() in _verify_peer_proof + outer fail()).
        for _ in range(3):
            resp = self.srv.peer({"action": "get_peers", "uuid": alice["uuid"]},
                                 alice["uuid"], alice["privkey"],
                                 tamper_proof=True)
            self.assertEqual(resp.get("code"), "invalid_proof")

        stamps = self._bucket()
        self.assertEqual(
            len(stamps), 5,
            f"expected exactly 1 stamp per rejection (5 total), got {len(stamps)}"
            " — double-count bug reintroduced")

    def test_success_does_not_wipe_recent_failures(self):
        # clear() laundering regression: a valid auth between failures must
        # NOT reset the in-window failure history.
        self.srv.limiter = auth.AuthRateLimiter(max_fails=3, window=60)
        alice = self.srv.register("alice")

        for _ in range(2):
            resp = self.srv.peer({"action": "get_peers", "uuid": alice["uuid"]},
                                 alice["uuid"], alice["privkey"],
                                 tamper_proof=True)
            self.assertEqual(resp.get("code"), "invalid_proof")
        self.assertEqual(len(self._bucket()), 2)

        # Legit auth succeeds...
        resp = self.srv.peer({"action": "get_peers", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("status"), "ok")
        # ...but the two recent failures SURVIVE it (old clear() -> 0).
        self.assertEqual(
            len(self._bucket()), 2,
            "successful auth wiped recent failures (clear()-laundering bug)")

        # One more failure reaches the threshold; next attempt is locked out.
        resp = self.srv.peer({"action": "get_peers", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"],
                             tamper_proof=True)
        self.assertEqual(resp.get("code"), "invalid_proof")
        resp = self.srv.peer({"action": "get_peers", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(
            resp.get("code"), "rate_limited",
            "success must not launder failures: lockout must still engage")

    def test_rate_limited_response_does_not_extend_lockout(self):
        import time as _time
        store_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(store_tmp.cleanup)
        store = PeersStore(os.path.join(store_tmp.name, "peers.json"))
        limiter = auth.AuthRateLimiter(max_fails=2, window=0.5)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        s.settimeout(2)
        port = s.getsockname()[1]
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, addr = s.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(target=server_mod.handle_client,
                                 args=(conn, addr, store, None, limiter),
                                 daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(lambda: (stop.set(), s.close()))

        def anon_get_status():
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                send_json(c, {"action": "get_status"})
                return recv_json(c).get("code")
            finally:
                c.close()

        self.assertEqual(anon_get_status(), "auth_required")
        self.assertEqual(anon_get_status(), "auth_required")  # arms lockout
        stamps_before = sorted(limiter.fails["127.0.0.1"])
        self.assertEqual(len(stamps_before), 2)

        # Hammer while locked out: responses are rate_limited and must NOT
        # append new failures (old code self-extended the lockout).
        for _ in range(3):
            self.assertEqual(anon_get_status(), "rate_limited")
        stamps_after = sorted(limiter.fails["127.0.0.1"])
        self.assertEqual(
            stamps_after, stamps_before,
            "rate_limited rejections added new failures (self-extending "
            "lockout bug)")

        # Lockout expires window after the last REAL failure even though the
        # source kept probing throughout the window.
        _time.sleep(0.7)
        self.assertEqual(anon_get_status(), "auth_required")

    def test_decay_prunes_only_entries_older_than_window(self):
        import time as _time
        limiter = auth.AuthRateLimiter(max_fails=5, window=60)
        now = _time.time()
        limiter.fails["k"] = [now - 120, now - 10]
        limiter.decay("k")
        self.assertEqual(limiter.fails["k"], [now - 10])
        limiter.fails["k"] = [now - 120]
        limiter.decay("k")
        self.assertNotIn("k", limiter.fails)  # all stale -> bucket dropped


class TestRevocationAndGrace(AuthTestBase):
    """Rotation must be survivable (grace fetch) but revocation must bite."""

    def _rotate_admin(self):
        return self.srv.admins.create("rotator", [auth.SCOPE_KEYS_ROTATE])

    def _rotate(self, aid, secret):
        resp = self.srv.admin({"action": "rotate_keys"}, aid, secret)
        self.assertEqual(resp["status"], "ok")

    def test_old_key_may_only_fetch_new_key_in_grace(self):
        alice = self.srv.register("alice")
        aid, secret = self._rotate_admin()
        self._rotate(aid, secret)

        # Old key: get_keys -> ok, returns the NEW keypair.
        resp = self.srv.peer({"action": "get_keys", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp["status"], "ok")
        self.assertNotEqual(resp["keys"]["privkey"], alice["privkey"])
        new_priv = resp["keys"]["privkey"]

        # Old key on any other action -> stale_key (grace is get_keys only).
        resp = self.srv.peer({"action": "get_peers"},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("code"), "stale_key")
        resp = self.srv.peer({"action": "hello", "name": alice["uuid"],
                              "port": 51820}, alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("code"), "stale_key")

        # New key: full access again.
        resp = self.srv.peer({"action": "get_peers"},
                             alice["uuid"], new_priv)
        self.assertEqual(resp["status"], "ok")

    def test_grace_expiry_kills_old_key(self):
        alice = self.srv.register("alice")
        aid, secret = self._rotate_admin()
        self._rotate(aid, secret)
        with unittest.mock.patch.object(auth, "AUTH_GRACE_SECONDS", -1):
            resp = self.srv.peer({"action": "get_keys", "uuid": alice["uuid"]},
                                 alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("code"), "invalid_proof")

    def test_revoked_peer_rejected_even_with_current_key(self):
        alice = self.srv.register("alice")
        # sanity: works now
        resp = self.srv.peer({"action": "get_peers"}, alice["uuid"],
                             alice["privkey"])
        self.assertEqual(resp["status"], "ok")
        self.srv.store.keys.revoke(alice["uuid"])
        resp = self.srv.peer({"action": "get_peers"}, alice["uuid"],
                             alice["privkey"])
        self.assertEqual(resp.get("code"), "revoked")
        resp = self.srv.peer({"action": "get_keys", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("code"), "revoked")

    def test_revoked_peer_gets_no_rotation_grace(self):
        alice = self.srv.register("alice")
        aid, secret = self._rotate_admin()
        self._rotate(aid, secret)
        self.srv.store.keys.revoke(alice["uuid"])
        resp = self.srv.peer({"action": "get_keys", "uuid": alice["uuid"]},
                             alice["uuid"], alice["privkey"])
        self.assertEqual(resp.get("code"), "revoked")


# ---------------------------------------------------------------------------
# X25519 correctness (RFC 7748 §5.2 vectors), both backends
# ---------------------------------------------------------------------------

class TestX25519(unittest.TestCase):
    ALICE_PRIV = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    ALICE_PUB = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    BOB_PRIV = bytes.fromhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    BOB_PUB = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    SHARED = bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    def _run(self):
        self.assertEqual(auth.x25519_pub(self.ALICE_PRIV), self.ALICE_PUB)
        self.assertEqual(auth.x25519_pub(self.BOB_PRIV), self.BOB_PUB)
        self.assertEqual(auth.x25519(self.ALICE_PRIV, self.BOB_PUB),
                         self.SHARED)
        self.assertEqual(auth.x25519(self.BOB_PRIV, self.ALICE_PUB),
                         self.SHARED)

    def test_vectors_primary_backend(self):
        self._run()

    def test_vectors_pure_python_fallback(self):
        prev = auth._FORCE_FALLBACK
        auth._FORCE_FALLBACK = True
        try:
            self._run()
        finally:
            auth._FORCE_FALLBACK = prev

    def test_bad_key_lengths_rejected(self):
        with self.assertRaises(auth.AuthError):
            auth.x25519(b"\x00" * 31, b"\x00" * 32)
        with self.assertRaises(auth.AuthError):
            auth._b64d("not base64 at all!!")


if __name__ == "__main__":
    unittest.main(verbosity=2)
