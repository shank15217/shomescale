"""R8-P0A control-plane regressions (review blockers/highs).

1. BLOCKER  unknown-uuid peer auth bypass: the old dummy u-coordinate
   was the X25519 BASEPOINT, so X25519(eph_priv, dummy) equalled the
   server_pubkey handed out in the challenge and the attacker could
   compute a VALID proof for a NONEXISTENT uuid. The dummy is now an
   independent fixed point AND unknown uuids are rejected outright.
2. HIGH     watch_netmap streamed every online peer to any
   authenticated viewer (no ACL/expiry/grace/pending gates). Frames are
   now viewer-scoped (get_peers visibility) and expired/grace identities
   are refused, over the REAL wire.
3. MEDIUM   CertAuthority.init() first-issuance race: concurrent
   ensure_init on one instance must produce exactly ONE CA (stable
   fingerprint, key/cert always matched).

PG writer-lease fencing (item 3 of the card) is gated on the real
Postgres tier: tests/test_pg_ha_integration.py::test_pg_fenced_writer_*.
"""

import base64
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_auth as auth
import shomescale_ca as ca_mod
import server as server_mod
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore

from tests.test_auth import ServerHarness, AuthTestBase, fake_generate_keypair


# ---------------------------------------------------------------------------
# 1) Unknown-uuid proof: attacker-derived proof must NEVER authenticate
# ---------------------------------------------------------------------------

class TestUnknownUuidAuthBypass(AuthTestBase):
    def test_attacker_proof_from_server_pubkey_rejected(self):
        """The exact reproduced attack: handshake a NONEXISTENT uuid,
        compute proof = HMAC(X25519(eph_priv, server_pubkey)) — under the
        basepoint dummy this AUTHENTICATED. Must now be invalid_proof."""
        ghost = "13371337-0000-4000-8000-000000000000"
        self.assertNotIn(ghost, self.srv.store.peers)
        client_nonce = auth.new_nonce()
        s = socket.create_connection(("127.0.0.1", self.srv.port), timeout=5)
        try:
            send_json(s, {"action": "get_peers", "auth": {
                "method": "wg-keyproof", "uuid": ghost,
                "client_nonce": client_nonce}})
            ch = recv_json(s)
            self.assertEqual(ch.get("status"), "challenge",
                             "P2-9: challenge is issued for EVERY uuid")
            # attacker-side computation that the basepoint dummy enabled:
            # server_pubkey == x25519(eph_priv, basepoint)
            eph_priv = base64.b64decode(ch["server_pubkey"])
            self.assertEqual(auth.x25519_pub(eph_priv),
                             auth.x25519(eph_priv, bytes([9]) + bytes(31)),
                             "sanity: basepoint identity property")
            shared = auth.x25519(eph_priv,
                                 base64.b64decode(ch["server_pubkey"]))
            proof = auth.peer_proof(base64.b64encode(eph_priv).decode(),
                                    ch["server_pubkey"], client_nonce,
                                    ch["server_nonce"], ghost)
            self.assertEqual(
                proof,
                __import__("hmac").new(
                    shared, auth._transcript(b"peer", client_nonce,
                                             ch["server_nonce"], ghost),
                    __import__("hashlib").sha256).hexdigest(),
                    "sanity: peer_proof IS the basepoint-attack proof")
            send_json(s, {"action": "get_peers", "auth": {
                "method": "wg-keyproof", "uuid": ghost,
                "client_nonce": client_nonce,
                "server_nonce": ch["server_nonce"], "proof": proof}})
            resp = recv_json(s)
        finally:
            s.close()
        self.assertEqual(resp.get("status"), "error",
                         "unknown-uuid attacker proof MUST NOT auth: %r"
                         % (resp,))
        self.assertEqual(resp.get("code"), "invalid_proof")
        self.assertNotIn("peers", resp)

    def test_unknown_uuid_indistinguishable_from_wrong_proof(self):
        """P2-9 shape parity (and cost parity sanity): an unknown uuid
        answers byte-identically to a registered peer with a bad proof."""
        reg = self.srv.register("victim")
        stranger_priv, _stranger_pub = fake_generate_keypair()
        wrong = self.srv.peer({"action": "get_peers"}, reg["uuid"],
                              reg["privkey"], tamper_proof=True)
        ghost = self.srv.peer({"action": "get_peers"},
                              "no-such-uuid-0000", stranger_priv)
        for r in (wrong, ghost):
            self.assertEqual(r.get("status"), "error")
            self.assertEqual(r.get("code"), "invalid_proof")
        self.assertEqual(set(wrong), set(ghost),
                         "error SHAPE must be identical (no oracle)")

        # cost parity: the unknown path still burns one X25519 + one
        # HMAC before rejecting. Generous bounds (loaded CI hosts), but
        # the order-of-magnitude asymmetry of a skipped-dummy build
        # would blow these out.
        def _time(args):
            t0 = time.perf_counter()
            self.srv.peer({"action": "get_peers"}, args[0], args[1])
            return time.perf_counter() - t0
        t_unknown = min(_time(("no-such-uuid-1111", stranger_priv))
                        for _ in range(5))
        t_wrong = min(_time((reg["uuid"], reg["privkey"]))
                      for _ in range(5))
        self.assertLess(t_unknown, max(t_wrong * 8.0, 0.25))
        self.assertLess(t_wrong, max(t_unknown * 8.0, 0.25))

    def test_server_side_hmac_of_eph_priv_with_basepoint_always_rejected(self):
        """ROOT-CAUSE unit guard, backend-independent.

        The basepoint dummy means the server-side HMAC key for an
        unknown uuid IS x25519(eph_priv, basepoint) == the server_pubkey
        it just published. A pure-Python x25519 that clamps internally
        masks the end-to-end equality on this host, but the FIX must not
        depend on that accident: even presenting the EXACT HMAC a
        basepoint-dummy server would accept, an unknown uuid must fail
        (registered_pub_b64 is None => reject unconditionally).
        """
        import hmac as _hmac
        import hashlib as _hashlib
        eph_priv = os.urandom(32)
        cn, sn = auth.new_nonce(), auth.new_nonce()
        uid = "ffffffff-1111-2222-3333-444444444444"
        self.assertNotIn(uid, self.srv.store.peers)
        base_shared = auth.x25519(eph_priv, bytes([9]) + bytes(31))
        proof = _hmac.new(base_shared,
                          auth._transcript(b"peer", cn, sn, uid),
                          _hashlib.sha256).hexdigest()

        class _Lim:
            @staticmethod
            def decay(ip):
                pass

        try:
            ident = server_mod._verify_peer_proof(
                uid, None, eph_priv, cn, sn, proof, ("9.9.9.9", 1), _Lim,
                self.srv.store)
        except auth.AuthError as e:
            self.assertEqual(e.code, "invalid_proof")
        else:
            self.fail("basepoint-HMAC authenticated an unknown uuid: %r"
                      % (ident,))

        # end-to-end: even a server whose os.urandom yields a KNOWN
        # ephemeral (worst case) must reject the proof the challenge's
        # server_pubkey enables for a nonexistent uuid.
        fixed = os.urandom(32)
        real_urandom = os.urandom

        def fake_urandom(n):
            return fixed if n == 32 else real_urandom(n)

        with unittest.mock.patch.object(server_mod.os, "urandom",
                                        fake_urandom):
            client_nonce = auth.new_nonce()
            s = socket.create_connection(("127.0.0.1", self.srv.port),
                                         timeout=5)
            try:
                send_json(s, {"action": "get_peers", "auth": {
                    "method": "wg-keyproof", "uuid": uid,
                    "client_nonce": client_nonce}})
                ch = recv_json(s)
                self.assertEqual(ch.get("status"), "challenge")
                # verify the eph really was our fixed scalar via the
                # published pubkey, then compute the server-side HMAC
                self.assertEqual(
                    ch["server_pubkey"],
                    base64.b64encode(auth.x25519_pub(fixed)).decode(),
                    "os.urandom pin for the challenge eph failed")
                p = _hmac.new(auth.x25519(fixed, bytes([9]) + bytes(31)),
                              auth._transcript(b"peer", client_nonce,
                                               ch["server_nonce"], uid),
                              _hashlib.sha256).hexdigest()
                send_json(s, {"action": "get_peers", "auth": {
                    "method": "wg-keyproof", "uuid": uid,
                    "client_nonce": client_nonce,
                    "server_nonce": ch["server_nonce"], "proof": p}})
                resp = recv_json(s)
            finally:
                s.close()
        self.assertEqual(resp.get("status"), "error",
                         "auth bypass: unknown uuid authenticated with "
                         "the basepoint-derived HMAC: %r" % (resp,))
        self.assertEqual(resp.get("code"), "invalid_proof")

    def test_dummy_point_is_not_basepoint_or_low_order(self):
        d = server_mod._DUMMY_UCOORD
        self.assertEqual(len(d), 32)
        self.assertNotEqual(d, bytes([9]) + bytes(31))
        self.assertNotEqual(d, bytes(32))
        self.assertNotEqual(d, bytes([32]) + bytes(31))
        # not low-order: a fresh scalar yields a nonzero secret
        self.assertNotEqual(auth.x25519(os.urandom(32), d), b"\x00" * 32)
        # the attacker's derivation cannot equal the server HMAC key:
        # shared(d) differs from x25519_pub for every probe scalar
        priv = os.urandom(32)
        self.assertNotEqual(auth.x25519(priv, d), auth.x25519_pub(priv))


# ---------------------------------------------------------------------------
# 2) watch_netmap: dispatch-parity gates + per-viewer frames (REAL wire)
# ---------------------------------------------------------------------------

def _isolation_acls(tmp_dir):
    path = os.path.join(tmp_dir, "acls.json")
    with open(path, "w") as f:
        json.dump({"groups": {"g-alice": ["alice"], "g-bob": ["bob"]},
                   "isolate": [{"group_a": "g-alice", "group_b": "g-bob"}]},
                  f)
    return path


class WatchHarness(ServerHarness):
    """ServerHarness with watch_netmap stream helpers."""

    def watch_open(self, uuid, privkey, since_seq=None):
        """Complete the auth handshake + send watch_netmap. Returns the
        live socket (challenge consumed, first frame readable via
        read_frame)."""
        client_nonce = auth.new_nonce()
        req = {"action": "watch_netmap"}
        if since_seq is not None:
            req["since_seq"] = since_seq
        req["auth"] = {"method": "wg-keyproof", "uuid": uuid,
                       "client_nonce": client_nonce}
        req["poll_seconds"] = 0.2
        req["max_seconds"] = 5.0
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        send_json(s, req)
        ch = recv_json(s)
        if ch.get("status") != "challenge":
            s.close()
            return ch  # auth-level refusal (revoked/expired/...)
        proof = auth.peer_proof(privkey, ch["server_pubkey"], client_nonce,
                                ch["server_nonce"], uuid)
        req2 = dict(req)
        req2["auth"] = dict(req["auth"])
        req2["auth"].update({"server_nonce": ch["server_nonce"],
                             "proof": proof})
        send_json(s, req2)
        return s

    def read_frame(self, sock):
        return recv_json(sock)


class TestWatchNetmapAuthorization(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)

    def _harness(self, acls_file=None):
        srv = WatchHarness(acls_file=acls_file)
        self.addCleanup(srv.stop)
        return srv

    @staticmethod
    def _online(srv, reg, name):
        resp = srv.peer({"action": "hello", "port": 51820}, reg["uuid"],
                        reg["privkey"])
        assert resp.get("status") == "ok", (name, resp)

    def _names(self, frame):
        return sorted(p["name"] for p in frame.get("peers", []))

    def test_acl_hidden_peer_absent_from_full_and_delta(self):
        acls = None
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        acls = _isolation_acls(tmp.name)
        srv = self._harness(acls_file=acls)
        alice = srv.register("alice")
        bob = srv.register("bob")
        srv.register("carol")
        for reg, nm in ((alice, "alice"), (bob, "bob")):
            self._online(srv, reg, nm)

        # pull-view parity first (get_peers hides bob from alice)
        pull = srv.peer({"action": "get_peers"}, alice["uuid"],
                        alice["privkey"])
        self.assertNotIn("bob", [p["name"] for p in pull["peers"]])

        sock = srv.watch_open(alice["uuid"], alice["privkey"])
        self.assertIsInstance(sock, socket.socket, sock)
        frame = srv.read_frame(sock)
        self.assertEqual(frame["kind"], "full")
        self.assertNotIn("bob", self._names(frame),
                         "ACL-isolated peer must never ride a push frame")
        self.assertIn("carol", self._names(frame))

        # delta path: bob roams (netmap seq bump) -> alice must NOT see
        srv.peer({"action": "hello", "port": 51821,
                  "local_endpoint": "10.1.2.3:51821"},
                 bob["uuid"], bob["privkey"])
        sock2 = srv.watch_open(alice["uuid"], alice["privkey"],
                               since_seq=frame["seq"])
        self.assertIsInstance(sock2, socket.socket, sock2)
        delta = srv.read_frame(sock2)
        self.assertEqual(delta["kind"], "delta")
        for bucket in ("added", "updated"):
            self.assertNotIn("bob", [p["name"] for p in delta[bucket]],
                             "hidden peer leaked via delta %s" % bucket)
        self.assertNotIn("bob", delta["removed"])
        sock.close()
        sock2.close()

    def test_expired_key_stream_refused_dispatch_parity(self):
        srv = self._harness()
        alice = srv.register("alice")
        bob = srv.register("bob")
        self._online(srv, alice, "alice")
        self._online(srv, bob, "bob")
        with srv.store.lock:
            srv.store.keys.keystore[alice["uuid"]]["expires_at"] = \
                srv.store.clock() - 10_000
            srv.store._enforce_expiry_unlocked()
        assert srv.store.is_key_expired(alice["uuid"])
        sock = srv.watch_open(alice["uuid"], alice["privkey"])
        self.assertIsInstance(sock, socket.socket, sock)
        resp = srv.read_frame(sock)  # refusal rides the stream socket
        self.assertEqual(resp.get("status"), "error")
        self.assertEqual(resp.get("code"), "key_expired")
        self.assertNotIn("peers", json.dumps(resp),
                         "refusal must not carry netmap data")
        sock.close()

    def test_grace_key_stream_refused(self):
        srv = self._harness()
        alice = srv.register("alice")
        bob = srv.register("bob")
        self._online(srv, alice, "alice")
        self._online(srv, bob, "bob")
        # Simulate a just-completed rotation: the keystore now holds a
        # NEW current key; the peer still holds its ORIGINAL (prev) key
        # material. auth on the old key takes the grace path.
        _new_priv, new_pub = fake_generate_keypair()
        orig_pub = base64.b64encode(
            auth.x25519_pub(base64.b64decode(alice["privkey"]))).decode()
        with unittest.mock.patch.object(
                srv.store.keys, "get_keypair",
                lambda uid: (None, new_pub, 2)), \
                unittest.mock.patch.object(
                    srv.store.keys, "get_prev_pubkey",
                    lambda uid: (orig_pub, srv.store.clock())):
            # grace auth SUCCEEDS on the OLD key (proves the handshake
            # really took the grace path)...
            sock = srv.watch_open(alice["uuid"], alice["privkey"])
            self.assertIsInstance(sock, socket.socket,
                                  "grace auth must pass _auth_peer")
            # ...but the STREAM is refused (dispatch parity: grace =>
            # get_keys only, never a netmap)
            resp = srv.read_frame(sock)
        self.assertEqual(resp.get("status"), "error")
        self.assertEqual(resp.get("code"), "stale_key")
        self.assertNotIn("peers", json.dumps(resp))
        sock.close()

    def test_pending_device_gets_empty_frames(self):
        srv = self._harness()
        alice = srv.register("alice")
        bob = srv.register("bob")
        self._online(srv, alice, "alice")
        self._online(srv, bob, "bob")
        with srv.store.lock:
            srv.store.peers[alice["uuid"]]["pending_approval"] = True
        sock = srv.watch_open(alice["uuid"], alice["privkey"])
        self.assertIsInstance(sock, socket.socket, sock)
        frame = srv.read_frame(sock)
        self.assertEqual(frame["kind"], "full")
        self.assertEqual(frame["peers"], [],
                         "pending device gets NO netmap (R2.4 parity)")
        self.assertEqual(frame["seq"], srv.store.current_seq())
        sock.close()

    def test_revoked_viewer_refused(self):
        srv = self._harness()
        alice = srv.register("alice")
        srv.store.revoke_peer(alice["uuid"])
        resp = srv.watch_open(alice["uuid"], alice["privkey"])
        self.assertIsInstance(resp, dict)
        self.assertEqual(resp.get("code"), "revoked")

    def test_store_level_fail_closed_viewers(self):
        """Direct store access: no/unresolvable viewer -> empty frames
        (defence in depth if a future handler forgets to pass identity)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = PeersStore(os.path.join(tmp.name, "peers.json"), None)
        ok, reg = store.register("solo", "pub-s", "1.1.1.1:1")
        store.hello(reg["uuid"], "1.1.1.1:2")
        for viewer in (None, "not-a-uuid"):
            frame = store.watch_netmap(viewer_uuid=viewer)
            self.assertEqual(frame["peers"], [], viewer)


# ---------------------------------------------------------------------------
# 4) CertAuthority first-issuance race
# ---------------------------------------------------------------------------

class TestCAInitRace(unittest.TestCase):
    def _fingerprint(self, pem):
        der = ca_mod.pem_decode(pem, "CERTIFICATE")
        return hashlib.sha256(der).hexdigest()

    def test_concurrent_ensure_init_single_stable_ca(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = os.path.join(tmp.name, "ca-state")
        ca = ca_mod.CertAuthority(base)
        results, errors = [], []
        gate = threading.Barrier(12)

        def worker():
            try:
                gate.wait()
                ca.ensure_init()
                results.append(ca.ca_cert_pem())
            except Exception as e:  # pragma: no cover - failure path
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 12)
        fps = {self._fingerprint(p) for p in results}
        self.assertEqual(len(fps), 1,
                         "concurrent first issuance produced %d distinct "
                         "CA certs (init race)" % len(fps))

        # the persisted key matches the persisted cert (no key/cert
        # mismatch): the CA cert embeds exactly the seed's public key,
        # and issuance echoes the SAME single published CA cert.
        with open(ca.key_file) as f:
            seed_b64 = json.load(f)["seed"]
        pub = ca_mod.ed25519_pub_from_seed(base64.b64decode(seed_b64))
        fp = self._fingerprint(ca.ca_cert_pem())
        ca_der = ca_mod.pem_decode(ca.ca_cert_pem(), "CERTIFICATE")
        spki = bytes.fromhex("302a300506032b6570032100") + pub
        self.assertIn(spki, ca_der,
                      "CA cert subject key != persisted seed's key "
                      "(key/cert mismatch from the init race)")
        out = ca.issue("node-a",
                       base64.b64encode(os.urandom(32)).decode())
        self.assertEqual(
            out["ca_fingerprint"], fp,
            "issuance references a different CA than the published one")
        # and a SECOND instance over the same dir sees the same CA
        ca2 = ca_mod.CertAuthority(base)
        self.assertTrue(ca2.initialized)
        self.assertEqual(self._fingerprint(ca2.ca_cert_pem()), fp)
        self.assertEqual(ca_mod.ed25519_pub_from_seed(base64.b64decode(ca2._seed)), pub)
