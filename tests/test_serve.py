"""Integration + unit tests for shomescale_serve (R2.8 L1, card t_b654dff2).

Real TLS sockets (internal CA -> OpenSSL verify path), a real policy v3
engine, a real loopback backend. The coordinator wire is injected —
L2 owns the CLI/transport wiring.
"""
import base64
import http.server
import json
import os
import socket
import ssl
import threading

import pytest

import shomescale_ca
import shomescale_serve
from shomescale_serve import (MAX_BODY, PeerIdentity, PolicyGate, ServeError,
                              ServeProxy, build_identity_table, check_backend,
                              identity_headers, install_ca_cert,
                              install_node_cert, load_or_create_node_tls_key,
                              load_serve_config, upsert_service,
                              validate_service)

NODE = "node-a"
TAILNET = "home"
HOSTNAME = "%s.%s.shomescale" % (NODE, TAILNET)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# --------------------------------------------------------------------------
# backend + proxy harnesses
# --------------------------------------------------------------------------

class _BackendHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _handle(self):
        srv = self.server
        srv.hits += 1
        cl = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(cl) if cl else b""
        echo = {"method": self.command, "path": self.path,
                "headers": dict(self.headers),
                "body_b64": base64.b64encode(body).decode()}
        srv.last = echo
        mode = getattr(srv, "mode", "echo")
        if mode == "redirect":
            payload = b"moved"
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif mode == "huge":
            payload = b"x" * (MAX_BODY + 4096)
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            payload = json.dumps(echo).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _handle


@pytest.fixture()
def backend():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    srv.hits = 0
    srv.mode = "echo"
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def enrolled(tmp_path):
    """State dir with CA-issued node TLS material + pinned CA."""
    state = str(tmp_path / "state")
    os.makedirs(state)
    ca = shomescale_ca.CertAuthority(state, tailnet=TAILNET)
    ca.init()
    _, pub = load_or_create_node_tls_key(state)
    res = ca.issue(NODE, pub)
    install_node_cert(state, res["cert_pem"], res["not_before"],
                      res["not_after"])
    install_ca_cert(state, ca.ca_cert_pem())
    return state, ca


DEVICES = [
    {"name": "serve-node", "internal_ip": "100.64.0.9"},
    {"name": "alice-laptop", "owner": "alice@example.com",
     "internal_ip": "100.64.0.10"},
    {"name": "ci-runner", "tags": ["svc"], "internal_ip": "100.64.0.11"},
]

ALICE = PeerIdentity("alice-laptop", "DEV-ALICE", [], "alice@example.com",
                     True)
CI = PeerIdentity("ci-runner", "DEV-CI", ["svc"], "", True)
GHOST = PeerIdentity("ghost", "DEV-GHOST", [], "mallory@example.com", False)


def policy_doc(port, src_selectors):
    doc = {"version": 3, "grants": [{"src": src_selectors,
                                     "dst": ["serve-node"],
                                     "ip": ["tcp:%d" % port]}]}
    if any(s.startswith("tag:") for s in src_selectors):
        doc["tagOwners"] = {"svc": ["alice@example.com"]}
    return json.dumps(doc)


def deny_doc():
    return json.dumps({"version": 3, "grants": []})


def static_provider(text):
    def provider():
        return text, "h1", list(DEVICES)
    return provider


ALLOW_ALICE = lambda port: policy_doc(port, ["user:alice@example.com"])


class _Harness:
    """Proxy on a fresh ephemeral tailnet port; policy is port-aware.

    policy:   text_fn(port) -> str  (static doc for the bound port)
    provider: factory(port) -> callable() -> (text, hash, devices)
    """

    def __init__(self, enrolled, backend, table=None, policy=None,
                 provider=None):
        state, ca = enrolled
        self.ca = ca
        self.backend = backend
        self.port = port = free_port()
        if provider is None:
            text_fn = policy or (lambda p: deny_doc())

            def provider():
                return text_fn(self.port), "h1", list(DEVICES)
        else:
            provider = provider(port)
        self.proxy = ServeProxy(
            {"name": "demo", "local_port": backend.server_address[1],
             "tailnet_port": self.port},
            tailnet_ip="127.0.0.1", state_dir=state,
            identity_table=lambda: dict(table or {}),
            gate=PolicyGate("serve-node", provider))
        self.proxy.start()

    def stop(self):
        self.proxy.stop()


@pytest.fixture()
def make_proxy(enrolled, backend):
    started = []

    def _make(**kw):
        h = _Harness(enrolled, backend, **kw)
        started.append(h)
        return h
    yield _make
    for h in started:
        h.stop()


def tls_request(h, raw=None, method="GET", path="/hello", headers=None,
                body=None, cafile=None, hostname=HOSTNAME):
    ctx = ssl.create_default_context(cafile=cafile or h.ca.cert_file)
    sock = ctx.wrap_socket(
        socket.create_connection(("127.0.0.1", h.proxy.port), timeout=10),
        server_hostname=hostname)
    try:
        if raw is None:
            lines = ["%s %s HTTP/1.1" % (method, path), "Host: %s" % hostname]
            for k, v in (headers or {}).items():
                lines.append("%s: %s" % (k, v))
            data = body if body is not None else b""
            lines.append("Content-Length: %d" % len(data))
            raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + data
        sock.sendall(raw)
        chunks = []
        while True:
            b = sock.recv(65536)
            if not b:
                break
            chunks.append(b)
    finally:
        sock.close()
    blob = b"".join(chunks)
    head, _, resp_body = blob.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, resp_body


def backend_headers_lower(backend):
    return {k.lower(): v for k, v in backend.last["headers"].items()}


# --------------------------------------------------------------------------
# TLS termination + trust
# --------------------------------------------------------------------------

class TestTLSTermination:
    def test_handshake_and_proxy(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        status, hdrs, body = tls_request(h)
        assert status == 200, body
        assert json.loads(body)["path"] == "/hello"
        assert hdrs["content-type"] == "application/json"
        assert backend.hits == 1

    def test_unknown_ca_rejected(self, make_proxy, backend, tmp_path):
        h = make_proxy(table={"127.0.0.1": ALICE})
        other = shomescale_ca.CertAuthority(str(tmp_path / "other"))
        other.init()
        with pytest.raises(ssl.SSLCertVerificationError):
            tls_request(h, cafile=other.cert_file)

    def test_hostname_must_match_san(self, make_proxy, backend):
        h = make_proxy(table={"127.0.0.1": ALICE})
        with pytest.raises(ssl.SSLCertVerificationError):
            tls_request(h, hostname="evil.home.shomescale")

    def test_plaintext_get_not_served(self, make_proxy, backend):
        h = make_proxy(table={"127.0.0.1": ALICE})
        s = socket.create_connection(("127.0.0.1", h.proxy.port), timeout=5)
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
        s.settimeout(5)
        try:
            data = s.recv(4096)
        except (ConnectionResetError, socket.timeout):
            data = b""
        s.close()
        assert b"HTTP/1.1 200" not in data
        assert backend.hits == 0


# --------------------------------------------------------------------------
# identity headers
# --------------------------------------------------------------------------

class TestHeaders:
    def test_forged_stripped_and_real_injected(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        status, _, body = tls_request(
            h, headers={"Shomescale-User-Id": "evil",
                        "Shomescale-Device-Id": "evil-dev",
                        "Shomescale-Device-Tags": "evil"})
        assert status == 200, body
        got = backend_headers_lower(backend)
        assert got["shomescale-user-id"] == "alice@example.com"
        assert got["shomescale-device-id"] == "DEV-ALICE"
        assert "shomescale-device-tags" not in got  # user device: no tags
        assert "evil" not in json.dumps(got)
        assert got["x-forwarded-proto"] == "https"

    def test_tagged_device_gets_tags_only(self, make_proxy, backend):
        h = make_proxy(policy=lambda p: policy_doc(p, ["tag:svc"]),
                       table={"127.0.0.1": CI})
        status, _, body = tls_request(h)
        assert status == 200, body
        got = backend_headers_lower(backend)
        assert got["shomescale-device-tags"] == "svc"
        assert "shomescale-user-id" not in got
        assert "shomescale-device-id" not in got

    def test_unproven_identity_is_anonymous_403(self, make_proxy, backend):
        # Even with an ALLOW policy for "ghost", the record sig failed ->
        # anonymous source -> refuse (fail-closed provenance).
        h = make_proxy(policy=lambda p: policy_doc(p, ["ghost"]),
                       table={"127.0.0.1": GHOST})
        status, _, body = tls_request(h)
        assert status == 403
        err = json.loads(body)
        assert err["error"] == "acl_denied"
        assert err["reason"] == "anonymous_source"
        assert backend.hits == 0


# --------------------------------------------------------------------------
# policy edge (deny before backend bytes)
# --------------------------------------------------------------------------

class TestPolicyEdge:
    def test_acl_deny_403_before_backend_bytes(self, make_proxy, backend):
        h = make_proxy(table={"127.0.0.1": ALICE})  # default: deny-all
        status, _, body = tls_request(h)
        assert status == 403
        err = json.loads(body)
        assert err["error"] == "acl_denied"
        assert err["reason"] == "no_matching_grant"
        assert backend.hits == 0, "denied request must not reach backend"

    def test_anonymous_source_denied(self, make_proxy, backend):
        h = make_proxy(table={})
        status, _, body = tls_request(h)
        assert status == 403
        assert json.loads(body)["reason"] == "anonymous_source"
        assert backend.hits == 0

    def test_policy_provider_failure_denies(self, make_proxy, backend):
        def boom():
            raise RuntimeError("coordinator down")
        h = make_proxy(provider=lambda port: boom,
                       table={"127.0.0.1": ALICE})
        status, _, body = tls_request(h)
        assert status == 403
        assert json.loads(body)["reason"] == "policy_unavailable"
        assert backend.hits == 0

    def test_invalid_policy_denies(self, make_proxy, backend):
        h = make_proxy(policy=lambda p: "this is { not policy",
                       table={"127.0.0.1": ALICE})
        status, _, body = tls_request(h)
        assert status == 403
        assert json.loads(body)["reason"] == "policy_invalid"
        assert backend.hits == 0

    def test_policy_change_takes_effect(self, make_proxy, backend):
        state = {"text": deny_doc(), "hash": "h1"}

        def make_provider(port):
            def provider():
                return state["text"], state["hash"], list(DEVICES)
            return provider
        h = make_proxy(provider=make_provider, table={"127.0.0.1": ALICE})
        status, _, _ = tls_request(h)
        assert status == 403
        state["text"] = policy_doc(h.port, ["user:alice@example.com"])
        state["hash"] = "h2"          # new hash -> cache key changes
        status, _, _ = tls_request(h)
        assert status == 200
        assert backend.hits == 1

    def test_decision_cache_ttl_5s(self, monkeypatch):
        """Cached decision reused <=5 s, recomputed after."""
        class FakeTime:
            t = 1000.0

            @staticmethod
            def time():
                return FakeTime.t
        monkeypatch.setattr(shomescale_serve, "time", FakeTime)
        gate = PolicyGate("serve-node",
                          static_provider(policy_doc(8443,
                          ["user:alice@example.com"])))
        d1 = gate.check(ALICE, 8443)
        assert d1.allowed
        FakeTime.t += 4.9
        assert gate.check(ALICE, 8443) is d1      # cache hit: same object
        FakeTime.t += 0.2
        d2 = gate.check(ALICE, 8443)
        assert d2 is not d1                       # TTL expired: recomputed
        assert d2.allowed


# --------------------------------------------------------------------------
# framing hygiene / caps
# --------------------------------------------------------------------------

class TestFraming:
    def test_transfer_encoding_refused_400(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        raw = (b"POST /up HTTP/1.1\r\nHost: x\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
        status, _, body = tls_request(h, raw=raw)
        assert status == 400
        err = json.loads(body)
        assert err["error"] == "bad_framing"
        assert err["reason"] == "transfer_encoding_refused"
        assert backend.hits == 0

    def test_declared_body_over_1mib_refused_413(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        raw = (b"POST /big HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
               b"tiny" % (MAX_BODY + 1))
        status, _, body = tls_request(h, raw=raw)
        assert status == 413
        err = json.loads(body)
        assert err["error"] == "body_too_large"
        assert err["reason"] == "exceeds_1mib_cap"
        assert backend.hits == 0

    def test_body_under_cap_roundtrips(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        payload = os.urandom(64 * 1024)
        status, _, body = tls_request(h, method="POST", path="/up",
                                      body=payload)
        assert status == 200
        assert base64.b64decode(json.loads(body)["body_b64"]) == payload

    def test_backend_response_over_cap_502(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        backend.mode = "huge"
        try:
            status, _, body = tls_request(h)
        finally:
            backend.mode = "echo"
        assert status == 502
        assert json.loads(body)["error"] == "backend_response_too_large"

    def test_redirect_relayed_not_followed(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        backend.mode = "redirect"
        try:
            status, hdrs, _ = tls_request(h)
        finally:
            backend.mode = "echo"
        assert status == 302
        assert hdrs["location"] == "http://127.0.0.1:9/elsewhere"
        assert backend.hits == 1, "proxy must not follow redirects"


# --------------------------------------------------------------------------
# bind policy + backend audit
# --------------------------------------------------------------------------

class TestBindPolicy:
    def test_wildcard_bind_refused(self, enrolled, backend):
        state, _ = enrolled
        for bad in ("0.0.0.0", "::", ""):
            proxy = ServeProxy(
                {"name": "demo", "local_port": backend.server_address[1],
                 "tailnet_port": free_port()},
                tailnet_ip=bad, state_dir=state,
                identity_table=lambda: {},
                gate=PolicyGate("serve-node", static_provider(deny_doc())))
            with pytest.raises(ServeError, match="tailnet"):
                proxy.start()

    def test_check_backend_ok_for_loopback(self, backend):
        check_backend(backend.server_address[1], allow_public=False)

    def test_check_backend_refuses_wildcard_listener(self):
        srv = socket.socket()
        srv.bind(("0.0.0.0", free_port()))
        srv.listen(1)
        try:
            port = srv.getsockname()[1]
            with pytest.raises(ServeError, match="WILDCARD"):
                check_backend(port, allow_public=False)
            # deliberate override passes
            check_backend(port, allow_public=True)
        finally:
            srv.close()

    def test_check_backend_refuses_unreachable(self):
        with pytest.raises(ServeError, match="not reachable"):
            check_backend(free_port(), allow_public=False)


class TestGracefulShutdown:
    def test_stop_joins_and_frees_port(self, make_proxy, backend):
        h = make_proxy(policy=ALLOW_ALICE, table={"127.0.0.1": ALICE})
        port = h.proxy.port
        tls_request(h)                     # exercise the worker thread first
        h.proxy.stop()
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=2)
        s = socket.socket()                # port is really released
        # SO_REUSEADDR is not a workaround: the LISTEN socket must be gone
        # (proven by ECONNREFUSED above); the leftover TIME_WAIT entries
        # from our own client connection would otherwise hold the port for
        # ~60 s on Linux and raise EADDRINUSE on the plain bind (py3.9 legs
        # hit this when thread-join timing let the TW entries age in).
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.close()


# --------------------------------------------------------------------------
# serve.json config
# --------------------------------------------------------------------------

class TestServeConfig:
    def test_validate_service_rules(self):
        ok = validate_service({"name": "web", "local_port": 8080,
                               "tailnet_port": 8443})
        assert ok["policy_app"] == "web"
        for bad in ({"name": "Web!", "local_port": 1, "tailnet_port": 2},
                    {"name": "ok", "local_port": 0, "tailnet_port": 2},
                    {"name": "ok", "local_port": 1, "tailnet_port": 70000},
                    {"name": "", "local_port": 1, "tailnet_port": 2}):
            with pytest.raises(ServeError):
                validate_service(bad)

    def test_upsert_replaces_by_name(self, tmp_path):
        d = str(tmp_path)
        upsert_service(d, {"name": "a", "local_port": 1, "tailnet_port": 2})
        upsert_service(d, {"name": "b", "local_port": 3, "tailnet_port": 4})
        upsert_service(d, {"name": "a", "local_port": 5, "tailnet_port": 6})
        cfg = load_serve_config(d)
        by_name = {s["name"]: s for s in cfg["services"]}
        assert set(by_name) == {"a", "b"}
        assert by_name["a"]["local_port"] == 5


# --------------------------------------------------------------------------
# identity table construction (signed device records)
# --------------------------------------------------------------------------

class TestIdentityTable:
    def _signed_rec(self, tmp_path, name="alice-laptop",
                    owner="alice@example.com", tags=()):
        from shomescale_identity import (ServerSigningKey,
                                         ed25519_pub_from_seed)
        signer = ServerSigningKey(str(tmp_path / "sign.key"))
        device_pub = base64.b64encode(
            ed25519_pub_from_seed(os.urandom(32))).decode()
        body = {"device_id": "DEV-1", "node_pub": "NODEPUB",
                "device_pub": device_pub, "name": name,
                "tags": list(tags), "owner": owner,
                "not_before": 0, "not_after": 0}
        rec = dict(body)
        rec["sig"] = signer.sign("device-record", body)
        return rec, signer.public

    def test_signed_record_is_proven(self, tmp_path):
        rec, pub = self._signed_rec(tmp_path)
        peers = [{"internal_ip": "100.64.0.10", "name": "old-name",
                  "device_record": rec}]
        table = build_identity_table(peers, pub)
        ident = table["100.64.0.10"]
        assert ident.proven and ident.name == "alice-laptop"
        hdrs = identity_headers(ident)
        assert hdrs["Shomescale-User-Id"] == "alice@example.com"
        assert hdrs["Shomescale-Device-Id"] == "DEV-1"

    def test_tampered_record_fails_closed(self, tmp_path):
        rec, pub = self._signed_rec(tmp_path)
        rec["owner"] = "mallory@example.com"       # tamper after signing
        table = build_identity_table(
            [{"internal_ip": "100.64.0.10", "device_record": rec}], pub)
        ident = table["100.64.0.10"]
        assert not ident.proven
        assert identity_headers(ident) == {}

    def test_no_server_pub_never_proven(self, tmp_path):
        rec, _pub = self._signed_rec(tmp_path)
        table = build_identity_table(
            [{"internal_ip": "100.64.0.10", "device_record": rec}], None)
        assert not table["100.64.0.10"].proven

    def test_identity_header_rules(self):
        assert identity_headers(None) == {}
        assert identity_headers(GHOST) == {}
        tagged = PeerIdentity("ci", "DEV", ["a", "b"], "", True)
        assert identity_headers(tagged) == {"Shomescale-Device-Tags": "a,b"}


# --------------------------------------------------------------------------
# coordinator policy provider (transport mocked)
# --------------------------------------------------------------------------

class TestCoordinatorProvider:
    def test_fetch_and_5s_cache(self, monkeypatch):
        import shomescale_auth
        calls = []

        def fake_authed_request(host, port, req, peer=None, timeout=None):
            calls.append(req)
            return {"status": "ok", "policy_text": "T", "policy_hash": "h",
                    "devices": [{"name": "x"}]}
        monkeypatch.setattr(shomescale_auth, "authed_request",
                            fake_authed_request)
        provider = shomescale_serve.make_coordinator_policy_provider(
            "h", 1, {"uuid": "u"})
        assert provider() == ("T", "h", [{"name": "x"}])
        assert provider() == ("T", "h", [{"name": "x"}])
        assert len(calls) == 1, "provider must cache for 5 s"

    def test_refusal_raises(self, monkeypatch):
        import shomescale_auth

        def fake_authed_request(host, port, req, peer=None, timeout=None):
            return {"status": "error", "msg": "nope"}
        monkeypatch.setattr(shomescale_auth, "authed_request",
                            fake_authed_request)
        provider = shomescale_serve.make_coordinator_policy_provider(
            "h", 1, {"uuid": "u"})
        with pytest.raises(ServeError, match="get_policy refused"):
            provider()

    def test_callable_host_follows_active_server(self, monkeypatch):
        """R8-P1C: a daemon-passed resolver must be consulted PER REQUEST
        so policy fetches land on the ACTIVE coordinator after failover —
        never the CLI-start address the gate was built with."""
        import shomescale_auth
        targets = []

        def fake_authed_request(host, port, req, peer=None, timeout=None):
            targets.append((host, port))
            if targets[0] == ("primary", 1) and len(targets) == 1:
                return {"status": "error", "msg": "down"}  # nothing cached
            return {"status": "ok", "policy_text": "T", "policy_hash": "h",
                    "devices": []}
        monkeypatch.setattr(shomescale_auth, "authed_request",
                            fake_authed_request)
        active = {"server": ("primary", 1)}
        provider = shomescale_serve.make_coordinator_policy_provider(
            lambda: active["server"], 0, {"uuid": "u"})
        with pytest.raises(ServeError):
            provider()                       # primary answered, refused
        active["server"] = ("secondary", 2)  # failover happens
        provider()
        assert targets == [("primary", 1), ("secondary", 2)]
        # a plain str keeps the old (host, port) behaviour
        provider2 = shomescale_serve.make_coordinator_policy_provider(
            "static", 9, {"uuid": "u"})
        provider2()
        assert targets[-1] == ("static", 9)
