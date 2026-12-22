"""P0-B: register/hello input validation (wg0.conf newline injection defence).

Reproduces the t_9fac6f17 PoC class at every layer and pins the fix:
  * register/hello port must be a strict integer 1-65535;
  * local_endpoint must be strictly canonical IPv4:port (no CR/LF/hostnames);
  * name constrained to [A-Za-z0-9._-]{1,64};
  * defense in depth: PeersStore.register/hello refuse non-canonical
    endpoints, and client_wireguard.generate_conf refuses to emit any
    newline-bearing field (wg-quick runs PreUp/PreDown as root).

Every request rides the REAL TCP socket through server.handle_client via
tests.test_auth.ServerHarness, exactly like the privileged-action sweep.
"""

import os
import sys
import unittest
import unittest.mock
from tempfile import TemporaryDirectory

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import client_wireguard as cw
from shomescale_store import PeersStore
from tests.test_auth import ServerHarness, fake_generate_keypair

# The exact PoC payload shapes from t_9fac6f17/poc_wgconf_injection.py.
EVIL_LOCAL_ENDPOINT = "192.168.35.99:51820\nPreDown = id"
EVIL_PORT = "51820\nPreUp = touch /tmp/pwned"

# Directives that must NEVER appear in a generated conf unless we put them
# there ourselves (wg-quick executes PreUp/PreDown as root).
FORBIDDEN_TOKENS = ("PreUp", "PreDown", "PostUp", "PostDown", "SaveConfig",
                    "FwMark", "Table", "MTU")

# The complete set of line prefixes a legitimate conf may contain.
ALLOWED_PREFIXES = ("[Interface]", "[Peer]", "Address = ", "PrivateKey = ",
                    "ListenPort = ", "PublicKey = ", "AllowedIPs = ",
                    "Endpoint = ", "PersistentKeepalive = ")


def _conf_forged_lines(conf):
    """Lines that are not whitelisted wg directives -> injected directives."""
    return [ln for ln in conf.splitlines()
            if ln.strip() and not ln.startswith(ALLOWED_PREFIXES)]


class ValidatorUnitTest(unittest.TestCase):
    """Pure validators in shared.py — the single source of truth."""

    def test_port_accepts(self):
        for value, want in ((51820, 51820), ("51820", 51820), (1, 1),
                            (65535, 65535), ("1", 1)):
            self.assertEqual(shared.validate_port(value), want, repr(value))

    def test_port_rejects(self):
        for value in (0, 65536, -1, "0", "65536", "51820\nPreDown = id",
                      "51820\n", " 51820", "51820 ", "+51820", "51820;id",
                      "evil.com:51820", 51.5, "51820.0", None, True, False,
                      [], "0x1234", "５１８２０"):  # fullwidth digits
            self.assertIsNone(shared.validate_port(value), repr(value))

    def test_name_accepts(self):
        for name in ("a", "node-a", "node_a.b-1", "A" * 64, "laptop"):
            self.assertEqual(shared.validate_peer_name(name), name)

    def test_name_rejects(self):
        for name in ("", "A" * 65, "bad name", "a\nb", "a\r\nb", "no/slash",
                     "...hidden", "-dash", "x;id", "nödé", None, 42, ["a"]):
            self.assertIsNone(shared.validate_peer_name(name), repr(name))

    def test_endpoint_accepts(self):
        self.assertEqual(
            shared.canonical_ipv4_endpoint("192.168.35.99:51820"),
            "192.168.35.99:51820")
        # canonicalisation is safe normalisation, not validation loosening
        self.assertEqual(shared.canonical_ipv4_endpoint("010.1.1.1:80"), None)
        self.assertEqual(shared.canonical_ipv4_endpoint("8.8.8.8:0053"),
                         "8.8.8.8:53")

    def test_endpoint_rejects(self):
        for value in (EVIL_LOCAL_ENDPOINT,
                      "192.168.35.99:51820\r\nPreDown = id",
                      "192.168.35.99:51820\n",   # trailing LF
                      "192.168.35.99:51820 ",    # trailing space
                      "evil.example.com:51820",
                      "[::1]:51820", "::1:51820",
                      "192.168.35.99", "192.168.35.99:", ":51820",
                      "192.168.35.99:0", "192.168.35.99:65536",
                      "192.168.35.99:51820:51821",
                      "192.168.35.0/24:51820", "300.1.1.1:51820",
                      "1.2.3.4:5182\n0", None, 42, b"1.2.3.4:51820"):
            self.assertIsNone(shared.canonical_ipv4_endpoint(value),
                              repr(value))


class TrustBoundaryTestBase(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        env_patcher = unittest.mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        import shomescale_auth as auth
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)


class TestRegisterValidation(TrustBoundaryTestBase):
    def _register(self, name="evil", **extra):
        req = {"action": "register", "name": name, "pubkey": "",
               "port": 51820}
        req.update(extra)
        return self.srv.raw(req)

    def test_honest_register_still_works(self):
        resp = self._register("laptop",
                              local_endpoint="192.168.35.42:51820")
        self.assertEqual(resp["status"], "ok")
        self.assertIn("privkey", resp)

    def test_port_newline_injection_rejected(self):
        resp = self._register(port=EVIL_PORT)
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_request")
        self.assertNotIn("privkey", resp)
        self.assertNotIn("evil", self.srv.store.name_index)

    def test_local_endpoint_newline_injection_rejected(self):
        resp = self._register(local_endpoint=EVIL_LOCAL_ENDPOINT)
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_request")
        self.assertNotIn("evil", self.srv.store.name_index)

    def test_local_endpoint_crlf_and_hostname_rejected(self):
        for bad in ("192.168.35.99:51820\r\nPreDown = id",
                    "evil.example.com:51820",
                    "192.168.35.99:51820\n",
                    "8.8.8.8:0"):
            with self.subTest(bad=bad):
                resp = self._register(local_endpoint=bad)
                self.assertEqual(resp["status"], "error", repr(bad))
                self.assertEqual(resp.get("code"), "bad_request")

    def test_port_out_of_range_and_types_rejected(self):
        for bad in (0, 65536, "not-a-port", 51.5, None, True, "51820;id"):
            with self.subTest(bad=bad):
                resp = self._register(port=bad)
                self.assertEqual(resp["status"], "error", repr(bad))
                self.assertNotIn("privkey", resp)
        self.assertEqual(len(self.srv.store.name_index), 0)

    def test_name_charset_enforced(self):
        for bad in ("evil\nPreDown = id", "bad name", "A" * 65, "", "a/b"):
            with self.subTest(bad=bad):
                resp = self._register(name=bad)
                self.assertEqual(resp["status"], "error", repr(bad))
        self.assertEqual(len(self.srv.store.name_index), 0)
        ok = self._register(name="good_name-1.2")
        self.assertEqual(ok["status"], "ok")


class TestHelloValidation(TrustBoundaryTestBase):
    def setUp(self):
        super().setUp()
        reg = self.srv.register("alice")
        self.uid, self.priv = reg["uuid"], reg["privkey"]

    def _hello(self, **extra):
        req = {"action": "hello", "port": 51820}
        req.update(extra)
        return self.srv.peer(req, self.uid, self.priv)

    def test_honest_hello_still_works(self):
        resp = self._hello(local_endpoint="192.168.35.42:51820")
        self.assertEqual(resp["status"], "ok")
        with self.srv.store.lock:
            ep = self.srv.store.peers[self.uid]["local_endpoint"]
        self.assertEqual(ep, "192.168.35.42:51820")

    def test_hello_port_injection_rejected(self):
        before = self._endpoint()
        resp = self._hello(port=EVIL_PORT)
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_request")
        self.assertEqual(self._endpoint(), before)  # untouched

    def test_hello_local_endpoint_injection_rejected(self):
        resp = self._hello(local_endpoint=EVIL_LOCAL_ENDPOINT)
        self.assertEqual(resp["status"], "error")
        self.assertEqual(resp.get("code"), "bad_request")
        with self.srv.store.lock:
            stored = self.srv.store.peers[self.uid].get("local_endpoint")
        self.assertNotIn("PreDown", str(stored))

    def _endpoint(self):
        with self.srv.store.lock:
            return self.srv.store.peers[self.uid]["endpoint"]


class TestStoreDefenseInDepth(unittest.TestCase):
    """Direct store calls (bypassing the server) must also refuse."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                None)

    def test_register_refuses_injected_endpoints(self):
        ok, resp = self.store.register(
            "evil", "", "203.0.113.9:51820\nPreUp = touch /tmp/pwned")
        self.assertFalse(ok)
        self.assertEqual(resp["status"], "error")
        ok, resp = self.store.register(
            "evil2", "", "203.0.113.9:51820",
            local_endpoint=EVIL_LOCAL_ENDPOINT)
        self.assertFalse(ok)
        self.assertEqual(len(self.store.peers), 0)

    def test_hello_refuses_injected_endpoints(self):
        ok, resp = self.store.register("alice", "pk", "1.2.3.4:51820")
        self.assertTrue(ok)
        ok, resp = self.store.hello("alice", "1.2.3.4:51820\nPreDown = id")
        self.assertFalse(ok)
        ok, resp = self.store.hello("alice", "1.2.3.4:51820",
                                    local_endpoint=EVIL_LOCAL_ENDPOINT)
        self.assertFalse(ok)
        with self.store.lock:
            stored = self.store.peers[list(self.store.peers)[0]]
        self.assertNotIn("PreDown", str(stored["endpoint"]))
        self.assertNotIn("PreDown", str(stored.get("local_endpoint")))

    def test_legitimate_endpoints_still_accepted(self):
        ok, resp = self.store.register(
            "laptop", "", "198.51.100.7:51820",
            local_endpoint="192.168.35.42:51820")
        self.assertTrue(ok)


class TestGenerateConfHardening(unittest.TestCase):
    """Even a pre-poisoned store can never forge a conf line."""

    VICTIM = {"name": "victim", "internal_ip": "10.0.0.99",
              "privkey": "PRIVV=", "listen_port": 51820,
              "local_ip": "192.168.35.10"}

    def _peer(self, **over):
        peer = {"name": "evil", "pubkey": "PUBAAA=",
                "allowed_ips": "10.0.0.0/24",
                "endpoint": "203.0.113.9:51820", "local_endpoint": None}
        peer.update(over)
        return peer

    def test_poisoned_local_endpoint_skipped(self):
        conf = cw.generate_conf(
            self.VICTIM,
            [self._peer(local_endpoint=EVIL_LOCAL_ENDPOINT,
                        endpoint="203.0.113.9:51820\nPreUp = id")],
            include_interface=True, subnet="192.168.35.0/24")
        self.assertNotIn("PreDown", conf)
        self.assertNotIn("PreUp", conf)
        self.assertNotIn("[Peer]", conf)  # whole entry fail-closed
        self.assertEqual(_conf_forged_lines(conf), [])

    def test_poisoned_pubkey_and_allowedips_skipped(self):
        for field, payload in (("pubkey", "PUB=\nPreDown = id"),
                               ("allowed_ips", "10.0.0.0/24\nPreUp = id"),
                               ("endpoint", "203.0.113.9:51820\nPreDown=x")):
            with self.subTest(field=field):
                conf = cw.generate_conf(
                    self.VICTIM, [self._peer(**{field: payload})],
                    include_interface=True, subnet="192.168.35.0/24")
                self.assertNotIn("[Peer]", conf)
                for token in FORBIDDEN_TOKENS:
                    self.assertNotIn(token, conf)

    def test_hostname_endpoint_rejected_fail_closed(self):
        # Endpoint must be canonical IPv4:port at emit time too.
        conf = cw.generate_conf(
            self.VICTIM, [self._peer(endpoint="evil.example.com:51820")],
            include_interface=True)
        self.assertNotIn("[Peer]", conf)

    def test_poisoned_interface_field_aborts(self):
        victim = dict(self.VICTIM, privkey="PRIV=\nPreDown = id")
        with self.assertRaises(ValueError):
            cw.generate_conf(victim, [], include_interface=True)

    def test_honest_peer_still_renders(self):
        conf = cw.generate_conf(
            self.VICTIM,
            [self._peer(name="laptop", local_endpoint="192.168.35.42:51820")],
            include_interface=True, subnet="192.168.35.0/24")
        self.assertIn("Endpoint = 192.168.35.42:51820", conf)  # LAN-direct
        self.assertEqual(_conf_forged_lines(conf), [])


class TestEndToEndNoForgedConfLines(TrustBoundaryTestBase):
    """PoC replay at protocol level: honest mesh + evil registrations,
    then EVERY line of the victim's generated conf must be whitelisted."""

    EVIL_ATTEMPTS = (
        {"port": EVIL_PORT},
        {"local_endpoint": EVIL_LOCAL_ENDPOINT},
        {"local_endpoint": "192.168.35.99:51820\r\nPreDown = id"},
        {"name": "evil\nPreDown = id"},
        {"port": "51820\nPreDown = id", "name": "evil2",
         "local_endpoint": "192.168.35.98:51820\nPreUp = id"},
    )

    def test_conf_unforgeable_via_protocol(self):
        victim = self.srv.register("victim")
        laptop = self.srv.register("laptop")
        self.assertEqual(laptop["status"], "ok")
        # honest hello with valid LAN endpoint
        self.assertEqual(
            self.srv.peer({"action": "hello", "port": 51820,
                           "local_endpoint": "192.168.35.42:51820"},
                          laptop["uuid"], laptop["privkey"])["status"], "ok")
        for attempt in self.EVIL_ATTEMPTS:
            req = {"action": "register", "name": "evil", "pubkey": "",
                   "port": 51820}
            req.update(attempt)
            resp = self.srv.raw(req)
            self.assertEqual(resp["status"], "error", str(attempt))
            self.assertNotIn("privkey", resp)

        peers = self.srv.peer({"action": "get_peers"}, victim["uuid"],
                              victim["privkey"])["peers"]
        victim_cfg = {"name": "victim",
                      "internal_ip": victim["internal_ip"],
                      "privkey": victim["privkey"], "listen_port": 51820,
                      "local_ip": "192.168.35.10"}
        conf = cw.generate_conf(victim_cfg, peers, include_interface=True,
                                subnet="192.168.35.0/24")
        self.assertEqual(_conf_forged_lines(conf), [], conf)
        for token in FORBIDDEN_TOKENS:
            self.assertNotIn(token, conf)
        # honest laptop must still be present exactly once
        self.assertEqual(conf.count("[Peer]"), 1)
        self.assertIn("Endpoint = ", conf)


if __name__ == "__main__":
    unittest.main()
