"""R2.1: TLS + pinned server identity on the coordination plane.

Covers the card's required matrix:
  * certificate pinning mismatch rejected (and CLI exits non-zero)
  * TLS 1.2 rejected (server is TLS 1.3 minimum)
  * plaintext rejected by default; accepted only under --allow-plaintext
    with a DEPRECATED log line
  * ALPN mismatch rejected
  * shomescale-auth-v1 challenge/response still passes INSIDE TLS
  * 50 concurrent TLS connections
  * malformed TLS records do not crash the server (and do not leak the
    connection limiter)
"""

import logging
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_auth as auth
import shomescale_transport as transport
import server as server_mod
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# ---------------------------------------------------------------------------
# Module fixtures: one self-signed cert for the whole module
# ---------------------------------------------------------------------------

_CERT_DIR = None
_CERT = None   # {"cert": path, "key": path, "fp": hex}


def setUpModule():
    global _CERT_DIR, _CERT
    _CERT_DIR = tempfile.mkdtemp(prefix="shome-tls-test-")
    cert = os.path.join(_CERT_DIR, "server.crt")
    key = os.path.join(_CERT_DIR, "server.key")
    fp = transport.generate_self_signed(
        cert, key,
        dns_names=["tls-test-server", "tls-test-server.shomescale",
                   "localhost"],
        ip_addrs=["127.0.0.1"])
    _CERT = {"cert": cert, "key": key, "fp": fp}


def _tls_connect(port, pin=None, timeout=10):
    return transport.connect("127.0.0.1", port, timeout=timeout, pin=pin)


class TlsServerHarness:
    """REAL accept_loop + handle_client behind the R2.1 TLS gate."""

    def __init__(self, allow_plaintext=False):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                None)
        self.admins = auth.AdminEngine(
            os.path.join(self.tmp.name, auth.ADMINS_FILE))
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self.server_ctx = transport.server_context(_CERT["cert"],
                                                   _CERT["key"])
        self.allow_plaintext = allow_plaintext
        self.thread = threading.Thread(
            target=server_mod.accept_loop,
            args=(self.srv, self.store,
                  server_mod.ConnLimiter(shared_limit()),
                  None, None, self.server_ctx, allow_plaintext),
            daemon=True)
        self.thread.start()

    def stop(self):
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(timeout=5)


def shared_limit():
    import shared
    return shared.MAX_CONCURRENT_CLIENTS


def _register(port, name, pin=None):
    sock, _fp = _tls_connect(port, pin=pin)
    try:
        send_json(sock, {"action": "register", "name": name,
                         "pubkey": "", "port": 51820})
        return recv_json(sock)
    finally:
        sock.close()


# ---------------------------------------------------------------------------

class TransportBasics(unittest.TestCase):

    def test_server_context_policy(self):
        ctx = transport.server_context(_CERT["cert"], _CERT["key"])
        self.assertIs(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertTrue(ctx.options & ssl.OP_NO_COMPRESSION)

    def test_cert_fingerprint_matches_file(self):
        self.assertEqual(transport.fingerprint_of_cert(_CERT["cert"]),
                         _CERT["fp"])

    def test_client_refuses_server_without_alpn(self):
        # Mirror direction of the ALPN requirement: a server that negotiates
        # TLS 1.3 but NOT shomescale/2 must be refused by transport.connect.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(_CERT["cert"], _CERT["key"])  # NO ALPN set
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", 0))
        ls.listen(2)
        port = ls.getsockname()[1]

        def once():
            try:
                conn, _addr = ls.accept()
                tls = ctx.wrap_socket(conn, server_side=True)
                tls.recv(16)
                tls.close()
            except OSError:
                pass

        t = threading.Thread(target=once, daemon=True)
        t.start()
        try:
            with self.assertRaises(transport.TransportError) as cm:
                transport.connect("127.0.0.1", port, timeout=5,
                                  pin=_CERT["fp"])
            self.assertEqual(cm.exception.code, transport.CODE_ALPN)
        finally:
            ls.close()
            t.join(timeout=5)

    def test_generated_key_is_0600(self):
        mode = os.stat(_CERT["key"]).st_mode & 0o777
        self.assertEqual(mode, 0o600)


class TlsEnforcement(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.h = TlsServerHarness(allow_plaintext=False)

    @classmethod
    def tearDownClass(cls):
        cls.h.stop()

    def test_tofu_returns_fingerprint_then_pin_accepted(self):
        sock, fp = _tls_connect(self.h.port)
        sock.close()
        self.assertEqual(fp, _CERT["fp"])
        # A later connection pinned to the TOFU value must succeed.
        sock2, fp2 = _tls_connect(self.h.port, pin=fp)
        sock2.close()
        self.assertEqual(fp2, fp)

    def test_pinned_cert_mismatch_rejected(self):
        wrong = "ab" * 32
        with self.assertRaises(transport.TransportError) as cm:
            _tls_connect(self.h.port, pin=wrong)
        self.assertEqual(cm.exception.code, transport.CODE_PIN_MISMATCH)

    def test_sha256_prefix_pin_accepted(self):
        sock, _fp = _tls_connect(self.h.port,
                                 pin="sha256/" + _CERT["fp"])
        sock.close()

    def test_tls12_rejected(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols([transport.ALPN_PROTOCOL])
        raw = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            ctx.wrap_socket(raw, server_hostname="tls-test-server")

    def test_plaintext_rejected_by_default(self):
        raw = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        send_json(raw, {"action": "hello", "uuid": "x"})
        raw.settimeout(5)
        with self.assertRaises((ConnectionError, OSError)):
            recv_json(raw)  # server closed without answering
        raw.close()
        # The listener is unharmed: a TLS client still gets service.
        resp = _register(self.h.port, "afterplaintext")
        self.assertEqual(resp["status"], "ok")

    def test_alpn_mismatch_rejected(self):
        # OpenSSL tolerates ALPN non-overlap at the protocol level (proceeds
        # without ALPN); the shomescale policy REQUIRES shomescale/2 and
        # drops the connection before any request is answered.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["shomescale/1"])
        raw = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        try:
            tls = ctx.wrap_socket(raw, server_hostname="tls-test-server")
        except (ssl.SSLError, ConnectionError, OSError):
            return  # rejected at handshake: also correct
        try:
            send_json(tls, {"action": "hello", "uuid": "x"})
            with self.assertRaises((ConnectionError, OSError, ssl.SSLError)):
                recv_json(tls)
        finally:
            try:
                tls.close()
            except OSError:
                pass
        # And the client-side mirror: transport.connect must refuse a server
        # that did not negotiate ALPN (server without ALPN configured).

    def test_alpn_absent_rejected(self):
        # TLS 1.3 without ALPN would otherwise hand us a bare connection;
        # policy requires ALPN on BOTH sides.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        raw = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        tls = ctx.wrap_socket(raw, server_hostname="tls-test-server")
        try:
            with self.assertRaises((ConnectionError, OSError, ssl.SSLError)):
                recv_json(tls)  # server closed the ALPN-less connection
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def test_malformed_tls_record_does_not_crash_server(self):
        for _ in range(10):  # also proves rejected conns release the limiter
            raw = socket.create_connection(("127.0.0.1", self.h.port),
                                           timeout=5)
            # Claims a TLS handshake record, carries garbage.
            raw.sendall(b"\x16\x03\x03\x00\x32" + os.urandom(50))
            raw.close()
        resp = _register(self.h.port, "aftergarbage")
        self.assertEqual(resp["status"], "ok")

    def test_auth_v1_handshake_still_passes_over_tls(self):
        # Register over TLS to obtain real credentials...
        sock, fp = _tls_connect(self.h.port)
        send_json(sock, {"action": "register", "name": "authovertls",
                         "pubkey": "", "port": 51820})
        reg = recv_json(sock)
        sock.close()
        self.assertEqual(reg["status"], "ok")
        peer = {"uuid": reg["uuid"], "privkey": reg["privkey"]}

        # ...then run the FULL auth-v1 challenge/response inside TLS.
        resp = auth.authed_request(
            "127.0.0.1", self.h.port, {"action": "get_peers"}, peer=peer,
            connect=lambda: _tls_connect(self.h.port, pin=fp)[0])
        self.assertEqual(resp["status"], "ok")
        self.assertIn("peers", resp)

    def test_concurrent_50_tls_connections(self):
        results = []
        barrier = threading.Barrier(50)

        def worker(i):
            try:
                barrier.wait(timeout=10)
                resp = _register(self.h.port, f"bulk{i:02d}",
                                 pin=_CERT["fp"])
                results.append(resp["status"] == "ok")
            except Exception as e:  # noqa: BLE001 - recorded for assertion
                results.append(f"err:{e}")

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(len(results), 50)
        self.assertEqual(results, [True] * 50,
                         f"failures: {[r for r in results if r is not True]}")
        # Still healthy afterwards
        self.assertEqual(_register(self.h.port, "afterbulk")["status"], "ok")


class PlaintextHatch(unittest.TestCase):

    def test_allow_plaintext_accepts_and_logs_deprecation(self):
        h = TlsServerHarness(allow_plaintext=True)
        try:
            with self.assertLogs("shomescale-transport",
                                 level=logging.WARNING) as logs:
                raw = socket.create_connection(("127.0.0.1", h.port),
                                               timeout=5)
                send_json(raw, {"action": "register", "name": "legacypiy",
                                "pubkey": "", "port": 51820})
                resp = recv_json(raw)
                raw.close()
            self.assertEqual(resp["status"], "ok")
            self.assertTrue(any("DEPRECATED" in m for m in logs.output),
                            logs.output)
            # TLS side-by-side still works on the same port.
            self.assertEqual(_register(h.port, "mixedtlsonly")["status"],
                             "ok")
        finally:
            h.stop()


class CliSurface(unittest.TestCase):

    def test_cert_show_prints_fingerprint(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "server.py"),
             "cert", "show", "--cert", _CERT["cert"], "--key", _CERT["key"]],
            capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(_CERT["fp"], proc.stdout)
        self.assertIn("sha256:", proc.stdout)

    def test_wrong_pin_cli_exits_nonzero_with_code(self):
        h = TlsServerHarness()
        try:
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "server.py"),
                 "revoke", "somepeer",
                 "--host", "127.0.0.1", "--port", str(h.port),
                 "--admin-id", "does-not-matter",
                 "--admin-secret", "does-not-matter",
                 "--server-fingerprint", "00" * 32],
                capture_output=True, text=True, timeout=60, cwd=ROOT)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(transport.CODE_PIN_MISMATCH,
                          proc.stdout + proc.stderr)
        finally:
            h.stop()


if __name__ == "__main__":
    unittest.main()
