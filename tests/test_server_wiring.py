"""P1-5: the REAL ``start_server`` path must be the bounded, timeout-aware one.

E's hardening suite drives ``accept_loop`` in isolation; nothing there
detects an orphaned limiter if ``start_server`` keeps an inline
``accept(); Thread(...)`` loop. These tests pin the actual wiring:

* ``start_server`` -> ``accept_loop`` with a ``ConnLimiter`` sized to
  ``shared.MAX_CONCURRENT_CLIENTS`` and the admin engine threaded through;
* the slowloris case (stalled client, server-side SOCKET_TIMEOUT closes
  the connection end-to-end through the real start path). On the
  integration branch this case could only be xfail-marked — the inline
  accept loop ignored both the cap and the deadline; wiring the pick
  flips it to a passing regression test, so it lives here unmarked.
"""

import socket
import threading
import time

import server as server_mod
import shared
from shomescale_protocol import recv_json, send_json


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_kwargs(tmp_path, port):
    return dict(host="127.0.0.1", port=port, bg=False, log_file=None,
                pid_file=str(tmp_path / "srv.pid"),
                peers_file=str(tmp_path / "peers.json"),
                web_port=0, dns_port=0, acls_file=None)


def _wait_listening(port, deadline=5.0):
    t0 = time.time()
    while time.time() - t0 < deadline:
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=1)
            conn.close()
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("start_server never accepted connections")


class TestStartServerWiring:
    def test_start_server_uses_bounded_accept_loop(self, tmp_path, monkeypatch):
        """Structural pin: start_server must hand the listening socket to
        accept_loop with a ConnLimiter(MAX_CONCURRENT_CLIENTS) and admins.

        If someone restores an inline `accept(); Thread(handle_client)`
        loop, the stub below is never called and this test fails — even
        though every accept_loop unit test would still pass (the exact
        silent-drop scenario P1-5 warns about)."""
        monkeypatch.delenv("SHOMESCALE_ENROLL_TOKEN", raising=False)
        captured = {}

        def fake_accept_loop(sock, store, limiter, admins=None,
                             observer_token=None, server_ctx=None,
                             allow_plaintext=False, audit=None,
                             api_ctx=None):
            captured["sock"] = sock
            captured["store"] = store
            captured["limiter"] = limiter
            captured["admins"] = admins
            captured["observer_token"] = observer_token
            captured["server_ctx"] = server_ctx
            captured["allow_plaintext"] = allow_plaintext
            captured["audit"] = audit
            captured["api_ctx"] = api_ctx

        monkeypatch.setattr(server_mod, "accept_loop", fake_accept_loop)
        port = _free_port()
        server_mod.start_server(**_start_kwargs(tmp_path, port))

        assert captured, "start_server never called accept_loop"
        assert isinstance(captured["limiter"], server_mod.ConnLimiter)
        assert captured["limiter"].limit == shared.MAX_CONCURRENT_CLIENTS
        assert captured["admins"] is not None, "admin engine not threaded to accept loop"
        assert captured["store"] is not None
        # R2.1: the real start path must hand accept_loop a TLS context
        # (TLS 1.3 server), and plaintext stays OFF unless asked for.
        assert captured["server_ctx"] is not None, \
            "start_server did not wire the TLS server context"
        assert captured["allow_plaintext"] is False
        # P5: the /api/v1 route group must be threaded to the accept loop
        # (it is served ONLY through this single bounded loop).
        assert captured["api_ctx"] is not None, \
            "start_server did not wire the /api/v1 api context"

    def test_handle_client_applies_socket_timeout(self, tmp_path, monkeypatch):
        """handle_client must set the read deadline: with the peer silent,
        the handler returns when the deadline fires instead of blocking
        forever (without settimeout this call would hang on `b`)."""
        monkeypatch.setattr(shared, "SOCKET_READ_TIMEOUT_SECONDS", 0.3)
        monkeypatch.delenv("SHOMESCALE_ENROLL_TOKEN", raising=False)

        store = server_mod.PeersStore(str(tmp_path / "peers.json"))
        a, b = socket.socketpair()
        try:
            t0 = time.time()
            server_mod.handle_client(a, ("127.0.0.1", 55555), store)
            assert time.time() - t0 < 2.0, \
                "handle_client did not enforce shared.SOCKET_READ_TIMEOUT_SECONDS"
        finally:
            a.close()
            b.close()


class TestSlowlorisThroughRealStart:
    """Slowloris regression via the actual start_server path (xfail flipped).

    A stalled connection must be reaped by the server-side deadline and
    its limiter slot released — end to end, not via accept_loop directly.
    """

    def _serve(self, tmp_path, monkeypatch, timeout, allow_plaintext=False):
        # The deadline a stalled coordination client actually waits on is
        # the read-path constant (applied at accept); SOCKET_TIMEOUT still
        # bounds the TLS handshake. Patch both so this helper's `timeout`
        # parameter keeps its meaning on either path.
        monkeypatch.setattr(shared, "SOCKET_TIMEOUT", timeout)
        monkeypatch.setattr(shared, "SOCKET_READ_TIMEOUT_SECONDS", timeout)
        monkeypatch.delenv("SHOMESCALE_ENROLL_TOKEN", raising=False)
        port = _free_port()
        kwargs = _start_kwargs(tmp_path, port)
        # R2.1: these wiring tests speak PLAINTEXT to pin the limiter /
        # deadline behaviour of the real start path; the TLS transport of
        # the same path is covered end-to-end in tests/test_transport.py.
        kwargs["allow_plaintext"] = allow_plaintext
        th = threading.Thread(
            target=server_mod.start_server,
            kwargs=kwargs,
            daemon=True,
        )
        th.start()
        _wait_listening(port)
        return port

    def test_stalled_connection_is_reaped(self, tmp_path, monkeypatch):
        port = self._serve(tmp_path, monkeypatch, timeout=0.5)
        conn = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            conn.settimeout(10)
            t0 = time.time()
            # Send nothing. The server-side read deadline fires and the
            # handler closes the socket: we see EOF, quickly.
            assert conn.recv(1) == b""
            assert time.time() - t0 < 5
        finally:
            conn.close()

    def test_cap_enforced_and_register_works_through_wired_path(self, tmp_path,
                                                                monkeypatch):
        """Positive control + cap: through real start_server, MAX slots are
        bounded (excess closed immediately) and a real request still
        round-trips once slots free."""
        monkeypatch.setattr(shared, "MAX_CONCURRENT_CLIENTS", 2)
        port = self._serve(tmp_path, monkeypatch, timeout=4.0,
                           allow_plaintext=True)

        stalled = [socket.create_connection(("127.0.0.1", port), timeout=10)
                   for _ in range(2)]
        time.sleep(0.3)  # let both handlers hold their slots
        try:
            overflow = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                overflow.settimeout(5)
                assert overflow.recv(1) == b"", \
                    "connection beyond cap was not rejected"
            finally:
                overflow.close()
        finally:
            for c in stalled:
                c.close()
        time.sleep(0.3)  # handlers exit on EOF, release both slots

        # Positive control: the wired path serves real traffic.
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            conn.settimeout(5)
            send_json(conn, {"action": "register", "name": "wired-peer",
                             "pubkey": "A" * 43 + "=", "port": 51820})
            resp = recv_json(conn)
            assert resp["status"] == "ok", resp
            assert resp.get("privkey"), "register must hand keypair to owner"
        finally:
            conn.close()
