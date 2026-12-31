"""P5 acceptance: authenticated /api/v1 with scoped credentials.

Covers the card's L1 matrix:
  * endpoint x scope: unauth -> 401; missing scope -> 403 NAMING the scope;
    a dns:read token reads DNS and nothing else
  * get_keys for ANOTHER node is refused on the coordination wire; private
    key material never appears in any API response (negative test + a grep
    gate over the API source and every captured response body — G1)
  * expired key (clock advanced) fails; revoked key fails within 1 s; both
    appear in the token listing
  * webhook delivery carries X-Shomescale-Signature + X-Shomescale-Event-Id;
    a replayed body with a tampered field fails verification
  * exactly one audit record per mutating endpoint, enumerated from the
    ROUTER TABLE (ROUTES), not a hand-written list (G8)
  * ONE TLS listener, two route groups: the API is reachable ONLY over the
    R2.1 TLS gate via ALPN shomescale-api/1; plaintext and unknown ALPN get
    no API answer (G4/G2)
  * admin-hmac bootstrap channel mints the first API key (api:admin scope)
"""

import base64
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_api as api
import shomescale_audit
import shomescale_auth as auth
import shomescale_transport as transport
import server as server_mod
from test_auth import ServerHarness, fake_generate_keypair
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

_PUB = base64.b64encode(b"\x00" * 31 + b"\x01").decode()
_PUB_B = base64.b64encode(b"\x00" * 31 + b"\x02").decode()


def _tls_http(tls, method, path, body=None, token=None):
    data = b"" if body is None else json.dumps(body).encode()
    head = f"{method} {path} HTTP/1.1\r\nHost: api\r\n"
    if token:
        head += f"Authorization: Bearer {token}\r\n"
    head += f"Content-Length: {len(data)}\r\n\r\n"
    tls.sendall(head.encode() + data)
    buf = b""
    while True:
        c = tls.recv(65536)
        if not c:
            break
        buf += c
    h, _, bodyb = buf.partition(b"\r\n\r\n")
    status = int(h.split(b" ")[1])
    return status, (json.loads(bodyb) if bodyb else {})


class ApiHarness:
    """ApiContext + PeersStore over socketpair-driven handle_api_connection.

    The dispatcher is exercised exactly as connection_worker routes it:
    one connection, one request, one close.
    """

    def __init__(self, with_acls=True, start_dispatcher=False, acls_doc=None):
        # acls_doc (bytes/str/dict) replaces the default legacy
        # {"groups":{},"isolate":[]} boot document — used to start a
        # POLICY-V3 server (engine selection is boot-only, so a v3 file
        # at construction is what builds a PolicyManager).
        self.tmp = tempfile.TemporaryDirectory()
        self.acls_file = None
        if with_acls:
            self.acls_file = os.path.join(self.tmp.name, "acls.json")
            doc = acls_doc if acls_doc is not None \
                else {"groups": {}, "isolate": []}
            with open(self.acls_file, "wb"
                      if isinstance(doc, (bytes, bytearray)) else "w") as f:
                if isinstance(doc, (bytes, bytearray)):
                    f.write(doc)
                elif isinstance(doc, str):
                    f.write(doc)
                else:
                    json.dump(doc, f)
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                self.acls_file)
        self.ctx = api.ApiContext(get_store=lambda: self.store,
                                  data_dir=self.tmp.name)
        if start_dispatcher:
            self.ctx.dispatcher.start()
            self.addCleanupThread = self.ctx.dispatcher.stop
        self.uid_a = self._register("node-a", _PUB)
        self.uid_b = self._register("node-b", _PUB_B)
        self.uid_del = self._register("node-del",
                                      base64.b64encode(
                                          b"\x00" * 31 + b"\x03").decode())
        _, self.master = self.ctx.tokens.create("master",
                                                sorted(api.ALL_SCOPES), 30)

    def _register(self, name, pubkey):
        ok, resp = self.store.register(name, pubkey, "10.0.0.1:51820")
        assert ok, resp
        return resp["uuid"]

    def call(self, method, path, body=None, token=None, extra_headers=None):
        a, b = socket.socketpair()
        threading.Thread(
            target=api.handle_api_connection,
            args=(a, self.ctx, ("127.0.0.1", 4321)), daemon=True).start()
        data = b"" if body is None else json.dumps(body).encode()
        head = f"{method} {path} HTTP/1.1\r\nHost: api\r\n"
        if token:
            head += f"Authorization: Bearer {token}\r\n"
        for k, v in (extra_headers or {}).items():
            head += f"{k}: {v}\r\n"
        head += f"Content-Length: {len(data)}\r\n\r\n"
        b.sendall(head.encode() + data)
        b.settimeout(15)
        buf = b""
        while True:
            c = b.recv(65536)
            if not c:
                break
            buf += c
        b.close()
        h, _, bodyb = buf.partition(b"\r\n\r\n")
        status = int(h.split(b" ")[1])
        return status, (json.loads(bodyb) if bodyb else {})

    def stop(self):
        self.ctx.dispatcher.stop()
        self.tmp.cleanup()


class ApiTestBase(unittest.TestCase):
    def setUp(self):
        self.h = ApiHarness()
        self.addCleanup(self.h.stop)


def _fixture_tables(h):
    """Pre-provisioned targets for parametrised routes + bodies for each
    mutating route. SINGLE source shared by the matrix and the audit
    completeness tests."""
    tok_rec, _ = h.ctx.tokens.create("rev-me", ["logs:read"], 1)
    rot_rec, _ = h.ctx.tokens.create("rot-me", ["logs:read"], 1)
    cli_rec, _ = h.ctx.clients.create("rev-cli", ["logs:read"])
    wh_rec, _ = h.ctx.webhooks.add("http://127.0.0.1:9/audit", ["none"],
                                   "audit")
    tok_id, cli_id, wh_id = tok_rec["id"], cli_rec["id"], wh_rec["id"]
    rot_id = rot_rec["id"]
    # P6 revert fixture: snapshot the live policy document so the revert
    # target exists (restoring it byte-identically is the AC we gate on).
    store = h.ctx.get_store()
    h.ctx.policy_versions.snapshot_file(
        store.acls.acls_file,
        {"type": "console", "id": "fixture", "name": "fixture"},
        "fixture-baseline")
    revert_version = h.ctx.policy_versions.list(1, 0)[0][0]["id"]
    # S3-B: the exit approval routes must be AUTHORIZED in the G8 sweep
    # (a 4xx refusal writes no audit record), so make node-a a live
    # advertiser. The policy OFFERING gate is stubbed here — the fixture
    # carries the legacy acls flavor with no autoApprovers block; the real
    # gate is covered end-to-end in tests/test_exit_server_s3b.py.
    ok_ad, _ad = store.advertise_exit(h.uid_a, True)
    assert ok_ad, _ad
    with store.lock:
        store.peers[h.uid_a]["online"] = True
        store._save_unlocked()
    store._policy_may_offer_exit = lambda name: True
    ids = {
        ("GET", "/devices/{id}"): h.uid_a,
        ("GET", "/devices/{id}/diagnostics"): h.uid_a,
        ("PATCH", "/devices/{id}"): h.uid_a,
        ("DELETE", "/devices/{id}"): h.uid_del,
        ("PUT", "/devices/{id}/dns"): h.uid_a,
        ("POST", "/devices/{id}/approve"): h.uid_a,
        ("POST", "/devices/{id}/exit/approve"): h.uid_a,
        ("POST", "/devices/{id}/exit/revoke"): h.uid_a,
        ("POST", "/tokens/{id}/revoke"): tok_id,
        ("POST", "/tokens/{id}/rotate"): rot_id,
        ("POST", "/oauth/clients/{id}/revoke"): cli_id,
        ("DELETE", "/webhooks/{id}"): wh_id,
    }
    bodies = {
        ("PATCH", "/devices/{id}"): {"name": "node-a-renamed"},
        ("PUT", "/dns"): {"nameservers": ["100.64.0.53"],
                          "search_paths": ["lab.example"]},
        ("PUT", "/devices/{id}/dns"): {"search_paths": ["dev.example"]},
        ("PUT", "/policy"): {"groups": {}, "isolate": []},
        ("POST", "/tokens"): {"name": "audit-tok",
                              "scopes": ["logs:read"], "days": 1},
        ("POST", "/oauth/clients"): {"name": "audit-cli",
                                     "scopes": ["logs:read"]},
        ("POST", "/webhooks"): {"url": "http://127.0.0.1:9/none",
                                "events": ["device.*"]},
        # Revoke endpoints ignore the body; {} keeps the completeness
        # fixture table total over the router table.
        ("POST", "/tokens/{id}/revoke"): {},
        ("POST", "/tokens/{id}/rotate"): {},
        ("POST", "/devices/{id}/approve"): {},
        # S3-B exit approvals: authorized via the advertiser pre-provision
        # above; empty body suffices (target identity comes from the path).
        ("POST", "/devices/{id}/exit/approve"): {},
        ("POST", "/devices/{id}/exit/revoke"): {},
        ("POST", "/policy/revert"): {"version": revert_version},
        ("POST", "/oauth/clients/{id}/revoke"): {},
    }
    return ids, bodies


def _real_path(route, ids):
    path = route.path
    if "{id}" in path:
        path = path.replace("{id}", ids[(route.method, route.path)])
    return api.API_PREFIX + path


class TestScopeMatrix(ApiTestBase):
    """Endpoint x scope matrix driven by the ROUTER TABLE."""

    def setUp(self):
        super().setUp()
        self.ids, self.bodies = _fixture_tables(self.h)

    # -- unauthenticated ----------------------------------------------------

    def test_every_nonpublic_route_401_without_credentials(self):
        for r in api.ROUTES:
            if r.public:
                continue
            s, b = self.h.call(r.method, _real_path(r, self.ids),
                               body=self.bodies.get((r.method, r.path)))
            self.assertEqual(s, 401, f"{r.method} {r.path} -> {s} {b}")
            self.assertEqual(b["error"], "unauthorized")

    def test_unauthenticated_unknown_path_401_before_404(self):
        s, _ = self.h.call("GET", "/api/v1/definitely-not-a-route")
        self.assertEqual(s, 401)

    def test_oauth_token_endpoint_is_public_but_validated(self):
        s, b = self.h.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "password"})
        self.assertNotEqual(s, 401)   # public: answers without credentials
        self.assertEqual((s, b["error"]), (400, "unsupported_grant_type"))

    # -- wrong scope ----------------------------------------------------------

    def test_missing_scope_403_names_the_scope(self):
        _, logs_only = self.h.ctx.tokens.create("logs", ["logs:read"], 7)
        for r in api.ROUTES:
            if r.public or r.scope == "logs:read":
                continue
            s, b = self.h.call(r.method, _real_path(r, self.ids),
                               body=self.bodies.get((r.method, r.path)),
                               token=logs_only)
            self.assertEqual(s, 403, f"{r.method} {r.path} -> {s}")
            self.assertEqual(b.get("required_scope"), r.scope,
                             f"{r.method} {r.path} must name '{r.scope}'")

    def test_logs_read_routes_answer(self):
        _, logs_only = self.h.ctx.tokens.create("logs2", ["logs:read"], 7)
        for path in ("/api/v1/logs", "/api/v1/logs/verify",
                     "/api/v1/webhooks"):
            s, _ = self.h.call("GET", path, token=logs_only)
            self.assertEqual(s, 200, path)

    def test_dns_read_reads_dns_and_nothing_else(self):
        _, dns_ro = self.h.ctx.tokens.create("dnsro", ["dns:read"], 7)
        s, b = self.h.call("GET", "/api/v1/dns", token=dns_ro)
        self.assertEqual(s, 200)
        for r in api.ROUTES:
            if r.public or r.scope == "dns:read":
                continue
            s, b = self.h.call(r.method, _real_path(r, self.ids),
                               body=self.bodies.get((r.method, r.path)),
                               token=dns_ro)
            self.assertEqual(s, 403, f"{r.method} {r.path} -> {s} {b}")
            self.assertEqual(b.get("required_scope"), r.scope)

    def test_malformed_token_401_reasons(self):
        for bad, reason in (("ssk_ak_dead_beef", "unknown_key"),
                            ("ssk_garbage", "malformed_key"),
                            ("sat1.notsignature", "malformed_token")):
            s, b = self.h.call("GET", "/api/v1/devices", token=bad)
            self.assertEqual(s, 401, bad)
            self.assertEqual(b["reason"], reason, bad)


class TestCredentialLifecycle(ApiTestBase):

    def _key_id(self, secret):
        rest = secret[len(api.API_KEY_PREFIX):]
        return "ak_" + rest.split("_")[1]

    def test_expired_key_fails_when_clock_advanced(self):
        _, secret = self.h.ctx.tokens.create("short", ["devices:read"], 1)
        s, _ = self.h.call("GET", "/api/v1/devices", token=secret)
        self.assertEqual(s, 200)
        future = time.time() + 2 * 86400 + 10
        with unittest.mock.patch.object(time, "time",
                                        return_value=future):
            s, b = self.h.call("GET", "/api/v1/devices", token=secret)
            self.assertEqual(s, 401)
            self.assertEqual(b["reason"], "expired_key")
            # Listing under the advanced clock: EXPIRED, still visible.
            s, b = self.h.call("GET", "/api/v1/tokens", token=self.h.master)
        status = {t["id"]: t["status"] for t in b["tokens"]}
        self.assertEqual(status[self._key_id(secret)], "expired")

    def test_days_bounds_enforced(self):
        s, b = self.h.call("POST", "/api/v1/tokens",
                           {"name": "x", "scopes": ["logs:read"],
                            "days": 120}, token=self.h.master)
        self.assertEqual(s, 400)
        s, b = self.h.call("POST", "/api/v1/tokens",
                           {"name": "x", "scopes": ["logs:read"],
                            "days": 0}, token=self.h.master)
        self.assertEqual(s, 400)

    def test_revoked_key_fails_within_one_second(self):
        _, secret = self.h.ctx.tokens.create("rev", ["devices:read"], 30)
        s, _ = self.h.call("GET", "/api/v1/devices", token=secret)
        self.assertEqual(s, 200)
        kid = self._key_id(secret)
        t0 = time.monotonic()
        s, _ = self.h.call("POST", f"/api/v1/tokens/{kid}/revoke", {},
                           token=self.h.master)
        self.assertEqual(s, 200)
        s, b = self.h.call("GET", "/api/v1/devices", token=secret)
        elapsed = time.monotonic() - t0
        self.assertEqual(s, 401)
        self.assertEqual(b["reason"], "revoked_key")
        self.assertLess(elapsed, 1.0, "revocation must bite within 1 s")
        # Both failure modes appear in the token listing.
        _, b = self.h.call("GET", "/api/v1/tokens", token=self.h.master)
        statuses = {t["id"]: t["status"] for t in b["tokens"]}
        self.assertEqual(statuses[kid], "revoked")
        self.assertNotIn("secret_hash", json.dumps(b))

    def test_sha256_at_rest(self):
        _, secret = self.h.ctx.tokens.create("hashme", ["logs:read"], 5)
        with open(os.path.join(self.h.ctx.tokens.path), "r",
                  encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn(secret, raw)
        self.assertIn("secret_hash", raw)

    def test_oauth_lifecycle(self):
        crec, csecret = self.h.ctx.clients.create("svc", ["metrics:read"])
        s, b = self.h.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "client_credentials",
                            "client_id": crec["id"],
                            "client_secret": csecret})
        self.assertEqual(s, 200)
        self.assertEqual(b["expires_in"], 3600)
        tok = b["access_token"]
        s, _ = self.h.call("GET", "/api/v1/metrics", token=tok)
        self.assertEqual(s, 200)
        s, b = self.h.call("GET", "/api/v1/devices", token=tok)
        self.assertEqual((s, b.get("required_scope")),
                         (403, "devices:read"))
        # narrowing grant
        s, b = self.h.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "client_credentials",
                            "client_id": crec["id"],
                            "client_secret": csecret,
                            "scope": "metrics:read logs:read"})
        self.assertEqual(s, 400)      # beyond client grants
        # tampered signature
        body, _, sig = tok[len(api.API_TOKEN_PREFIX):].partition(".")
        flipped = ("A" if sig[-1] != "A" else "B") + sig[:-1]
        s, b = self.h.call("GET", "/api/v1/metrics",
                           token=api.API_TOKEN_PREFIX + body + "." + flipped)
        self.assertEqual(s, 401)
        self.assertEqual(b["reason"], "bad_token_signature")
        # expiry (ttl minted in the past)
        expired, _ = self.h.ctx.engine.issue(crec["id"], ["metrics:read"],
                                             ttl=-5)
        s, b = self.h.call("GET", "/api/v1/metrics", token=expired)
        self.assertEqual((s, b["reason"]), (401, "expired_token"))
        # revoking the client stops NEW tokens immediately
        self.h.ctx.clients.revoke(crec["id"])
        s, b = self.h.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "client_credentials",
                            "client_id": crec["id"],
                            "client_secret": csecret})
        self.assertEqual(s, 401)


class TestKeyMaterialNeverLeaks(ApiTestBase):
    """G1: no private key in ANY API response, negative test + grep gate."""

    def test_api_never_returns_private_keys(self):
        # The harness registered LEGACY peers: real escrowed privkeys exist
        # server-side. None of it may cross the API boundary.
        priv_a = self.h.store.keys.get_keypair(self.h.uid_a)[0]
        self.assertTrue(priv_a, "fixture must hold an escrow privkey")
        _, b = self.h.call("GET", "/api/v1/devices", token=self.h.master)
        blobs = [json.dumps(b)]
        for path in ("/api/v1/dns", "/api/v1/policy", "/api/v1/logs",
                     "/api/v1/metrics", "/api/v1/version", "/api/v1/tokens",
                     "/api/v1/oauth/clients", "/api/v1/webhooks"):
            s, b2 = self.h.call("GET", path, token=self.h.master)
            self.assertEqual(s, 200, path)
            blobs.append(json.dumps(b2))
        for blob in blobs:
            self.assertNotIn("privkey", blob)
            self.assertNotIn(priv_a, blob)

    def test_api_source_has_no_privkey_surface(self):
        # Grep gate over the response-schema source itself.
        with open(os.path.join(ROOT, "shomescale_api.py"),
                  encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("privkey", src)
        self.assertNotIn("get_peer_keys", src)

    def test_device_view_schema_keys(self):
        _, b = self.h.call("GET", f"/api/v1/devices/{self.h.uid_a}",
                           token=self.h.master)
        self.assertNotIn("priv", " ".join(b.keys()))
        self.assertEqual(b["id"], self.h.uid_a)
        self.assertNotIn("privkey", b)


class TestGetKeysPeerGate(unittest.TestCase):
    """Coordination wire: get_keys for ANOTHER node is refused (card C9)."""

    def setUp(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)
        self.addCleanup(self._patcher.stop)
        self.a = self.srv.register("peer-a")
        self.b = self.srv.register("peer-b")

    def test_get_keys_other_node_forbidden(self):
        r = self.srv.peer({"action": "get_keys", "uuid": self.b["uuid"]},
                          self.a["uuid"], self.a["privkey"])
        self.assertEqual(r["status"], "error")
        self.assertIn(r.get("code"), ("forbidden", "forbidden_scope"))
        self.assertNotIn("keys", r)
        self.assertNotIn("privkey", json.dumps(r))

    def test_get_keys_own_node_only_own(self):
        r = self.srv.peer({"action": "get_keys", "uuid": self.a["uuid"]},
                          self.a["uuid"], self.a["privkey"])
        self.assertEqual(r["status"], "ok")
        keys = r.get("keys") or {}
        # Own keys may be served (legacy escrow); NEVER another's. The
        # fake keypair fixture is deterministic, so identity is proven by
        # comparing against what A itself was issued at register.
        if "privkey" in keys:
            self.assertEqual(keys["privkey"], self.a["privkey"])


class TestAuditCompleteness(ApiTestBase):
    """G8: EXACTLY ONE audit record per mutating endpoint in the ROUTER
    TABLE — enumeration, not a hand-written list."""

    def setUp(self):
        super().setUp()
        self.ids, self.bodies = _fixture_tables(self.h)

    def test_router_table_mutations_each_audit_once(self):
        mutating = [r for r in api.ROUTES if r.mutating]
        # Drift guard: the fixture table MUST cover EVERY mutating route
        # in the router table (this is the G8 "enumeration, not a
        # hand-written list" property).
        self.assertTrue(mutating, "router table has no mutations?")
        for r in mutating:
            key = (r.method, r.path)
            if "{id}" in r.path:
                self.assertIn(key, self.ids,
                              f"no id fixture for {key}")
            if r.method != "DELETE":
                self.assertIn(key, self.bodies,
                              f"no body fixture for {key}")
        before = self.h.ctx.audit.tail(5000)
        before_seq = before[0]["seq"] if before else 0

        # Device delete must run LAST (it revokes its target).
        order = [r for r in mutating
                 if (r.method, r.path) != ("DELETE", "/devices/{id}")]
        order += [r for r in mutating
                  if (r.method, r.path) == ("DELETE", "/devices/{id}")]
        for r in order:
            s, b = self.h.call(r.method, _real_path(r, self.ids),
                               body=self.bodies.get((r.method, r.path)),
                               token=self.h.master)
            self.assertLess(s, 500, f"{r.method} {r.path}: {s} {b}")

        after = self.h.ctx.audit.tail(5000)
        new = [rec for rec in reversed(after) if rec["seq"] > before_seq]
        self.assertEqual(len(new), len(mutating),
                         "exactly one audit record per mutating route")
        self.assertEqual({rec["action"] for rec in new},
                         {r.audit for r in mutating})
        ok, bad = self.h.ctx.audit.verify()
        self.assertTrue(ok, f"chain broken at seq {bad}")

    def test_read_routes_write_no_audit(self):
        before = self.h.ctx.audit.tail(1)
        before_seq = before[0]["seq"] if before else 0
        for r in api.ROUTES:
            if r.mutating:
                continue
            if r.public:
                continue
            self.h.call(r.method, api.API_PREFIX + r.path.replace(
                "{id}", self.h.uid_a), token=self.h.master)
        after = self.h.ctx.audit.tail(1)
        after_seq = after[0]["seq"] if after else 0
        self.assertEqual(after_seq, before_seq)

    def test_every_mutating_route_yields_typed_event(self):
        # Regression: _audit_event_type once stripped API_PREFIX a SECOND
        # time (callers pass the already-prefix-free ROUTE path), so every
        # event type degraded to ".verb" and no subscription could match.
        # Event types must be "<resource>.<verb>" and matchable by
        # "<resource>.*" for EVERY mutating route.
        seen_resources = set()
        for r in api.ROUTES:
            if not r.mutating:
                continue
            etype = api._audit_event_type(r.method, r.path)
            res, sep, verb = etype.partition(".")
            self.assertTrue(sep and res and verb,
                            f"untyped event '{etype}' for "
                            f"{r.method} {r.path}")
            self.assertEqual(verb, r.method.lower())
            self.assertTrue(api._event_matches(etype, res + ".*"),
                            f"subscription '{res}.*' cannot match "
                            f"'{etype}'")
            seen_resources.add(res)
        self.assertIn("dns", seen_resources)
        self.assertIn("device", seen_resources)
        self.assertIn("policy", seen_resources)


class TestAuditChainIntegrity(unittest.TestCase):

    def test_tampering_detected(self):
        tmp = tempfile.mkdtemp(prefix="audit-chain-")
        path = os.path.join(tmp, shomescale_audit.AUDIT_FILENAME)
        chain = shomescale_audit.AuditChain(path)
        for i in range(3):
            chain.append({"action": f"a{i}", "target": str(i)})
        ok, _ = chain.verify()
        self.assertTrue(ok)
        with open(path, "r+", encoding="utf-8") as f:
            lines = f.readlines()
            rec = json.loads(lines[1])
            rec["result"] = "tampered"
            lines[1] = json.dumps(rec, sort_keys=True) + "\n"
            f.seek(0)
            f.truncate()
            f.writelines(lines)
        ok, bad = shomescale_audit.AuditChain(path).verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 2)


class _SinkHandler(BaseHTTPRequestHandler):
    received = []
    lock = threading.Lock()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        with _SinkHandler.lock:
            _SinkHandler.received.append(
                (dict(self.headers), body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):  # silence
        pass


class TestWebhooks(unittest.TestCase):

    def setUp(self):
        _SinkHandler.received = []
        self.sink = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
        threading.Thread(target=self.sink.serve_forever,
                         daemon=True).start()
        self.h = ApiHarness(start_dispatcher=True)
        self.addCleanup(lambda: (self.sink.shutdown(), self.h.stop()))

    def _drain_for(self, event_id, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with _SinkHandler.lock:
                for headers, body in _SinkHandler.received:
                    if headers.get(api.EVENT_ID_HEADER) == event_id:
                        return headers, body
            time.sleep(0.05)
        with _SinkHandler.lock:
            seen = [h.get(api.EVENT_ID_HEADER)
                    for h, _ in _SinkHandler.received]
        self.fail(f"no delivery for {event_id}; sink saw {seen}")

    def _drain(self, want=1, timeout=8.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with _SinkHandler.lock:
                if len(_SinkHandler.received) >= want:
                    return list(_SinkHandler.received)
            time.sleep(0.05)
        import inspect
        diag = {
            "api_file": api.__file__,
            "deliver_src": "_event_matches" in inspect.getsource(
                api.WebhookDispatcher._deliver),
            "sink_got": len(_SinkHandler.received),
            "hooks": self.h.ctx.webhooks.list(),
            "secret_present": bool(self.h.ctx.webhooks._secret_for(
                self.h.ctx.webhooks.list()[0]["id"])),
            "match": api._event_matches("dns.put", "dns.*"),
            "events_total": self.h.ctx.webhook_events_total,
            "queue": len(self.h.ctx.dispatcher._q),
            "deliver_calls": getattr(self, "_deliver_calls", []),
            "thread_alive": (self.h.ctx.dispatcher._thread is not None
                             and self.h.ctx.dispatcher._thread.is_alive()),
            "audit_tail": [r["action"] for r in self.h.ctx.audit.tail(5)],
        }
        self.fail(f"webhook deliveries missing: {diag}")

    def test_signed_delivery_tamper_and_replay(self):
        url = f"http://127.0.0.1:{self.sink.server_address[1]}/hook"
        s, b = self.h.call("POST", "/api/v1/webhooks",
                           {"url": url, "events": ["dns.*"], "name": "sink"},
                           token=self.h.master)
        self.assertEqual(s, 201)
        secret = b["secret"]
        self.h.ctx.dispatcher.start()
        s, _ = self.h.call("PUT", "/api/v1/dns",
                           {"nameservers": ["100.64.0.53"]},
                           token=self.h.master)
        self.assertEqual(s, 200)
        # Deterministic: the audit record names THE event id for this
        # mutation; wait for exactly that delivery.
        mutation_eid = self.h.ctx.audit.tail(1)[0]["event_id"]
        headers, body = self._drain_for(mutation_eid)
        sig = headers[api.SIGNATURE_HEADER]
        eid = headers[api.EVENT_ID_HEADER]
        self.assertTrue(sig.startswith("v1="))
        self.assertTrue(eid.startswith("evt_"))
        # The delivery's event id is the audit record's event id (one
        # event, one id).
        self.assertEqual(eid, mutation_eid)
        # Genuine delivery verifies.
        self.assertTrue(api.verify_delivery(secret, headers, body))
        # REPLAY of the same body with ONE tampered field fails.
        tampered = body.replace(b"100.64.0.53", b"9.9.9.9")
        self.assertNotEqual(tampered, body)
        self.assertFalse(api.verify_delivery(secret, headers, tampered))
        # Same body, new event id, old signature: fails too.
        h2 = dict(headers)
        h2[api.EVENT_ID_HEADER] = "evt_" + "ab" * 12
        self.assertFalse(api.verify_delivery(secret, h2, body))
        # Consumer-side dedupe by event id.
        guard = api.ReplayGuard()
        self.assertTrue(guard.accept(eid))
        self.assertFalse(guard.accept(eid))

    def test_delivery_loop_survives_poisoned_event(self):
        # Regression: one raising _deliver used to kill the dispatcher
        # thread silently; every later event then queued forever.
        url = f"http://127.0.0.1:{self.sink.server_address[1]}/hook"
        s, b = self.h.call("POST", "/api/v1/webhooks",
                           {"url": url, "events": ["dns.*"], "name": "sink"},
                           token=self.h.master)
        self.assertEqual(s, 201)
        disp = self.h.ctx.dispatcher
        orig = disp._deliver
        attempts = []

        def flaky(eid, etype, data):
            attempts.append(eid)
            if eid == "evt_poison_000000":
                raise RuntimeError("simulated delivery crash")
            return orig(eid, etype, data)

        disp._deliver = flaky
        disp.enqueue("evt_poison_000000", "dns.put", {})
        time.sleep(0.3)                      # let the loop consume it
        s, _ = self.h.call("PUT", "/api/v1/dns",
                           {"nameservers": ["100.64.0.53"]},
                           token=self.h.master)
        self.assertEqual(s, 200)
        mutation_eid = self.h.ctx.audit.tail(1)[0]["event_id"]
        # _drain_for fails the test if the loop died on the poison event.
        headers, _ = self._drain_for(mutation_eid)
        self.assertIn("evt_poison_000000", attempts)
        self.assertEqual(headers.get(api.EVENT_ID_HEADER), mutation_eid)

    def test_payload_carries_redacted_body_snapshot(self):
        # Webhook payload must carry the mutation's request body (so the
        # HMAC covers WHAT changed, not just that something did) with
        # secret-looking keys redacted; same snapshot in the audit record.
        url = f"http://127.0.0.1:{self.sink.server_address[1]}/hook"
        s, b = self.h.call("POST", "/api/v1/webhooks",
                           {"url": url, "events": ["dns.*"], "name": "sink"},
                           token=self.h.master)
        self.assertEqual(s, 201)
        s, _ = self.h.call("PUT", "/api/v1/dns",
                           {"nameservers": ["100.64.0.53"],
                            "client_secret": "supers3cr3t-not-for-payload"},
                           token=self.h.master)
        self.assertEqual(s, 200)
        mutation_eid = self.h.ctx.audit.tail(1)[0]["event_id"]
        headers, body = self._drain_for(mutation_eid)
        self.assertTrue(api.verify_delivery(b["secret"], headers, body))
        payload = json.loads(body)
        self.assertEqual(payload["data"]["body"]["nameservers"],
                         ["100.64.0.53"])
        self.assertEqual(payload["data"]["body"]["client_secret"],
                         "[redacted]")
        self.assertNotIn(b"supers3cr3t", body)
        rec = self.h.ctx.audit.tail(1)[0]
        self.assertEqual(rec["detail"]["body"]["client_secret"],
                         "[redacted]")
        self.assertNotIn("supers3cr3t", json.dumps(rec))

    def test_sign_verify_tolerance_window(self):
        secret = "whsec_x"
        ts = str(int(time.time()))
        body = b"{}"
        sig = api.sign_delivery(secret, ts, "evt_1", body)
        good = {api.SIGNATURE_HEADER: sig, api.EVENT_ID_HEADER: "evt_1",
                api.TIMESTAMP_HEADER: ts}
        self.assertTrue(api.verify_delivery(secret, good, body))
        self.assertFalse(api.verify_delivery("other", good, body))
        self.assertFalse(api.verify_delivery(
            secret, good, body, now=time.time() + 10 * 60))


class TestAdminBootstrapChannel(unittest.TestCase):
    """api:admin over admin-hmac: mints the FIRST API key (bootstrap),
    mutations audited into the same chain."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                None)
        self.admins = auth.AdminEngine(
            os.path.join(self.tmp.name, auth.ADMINS_FILE))
        self.ctx = api.ApiContext(get_store=lambda: self.store,
                                  data_dir=self.tmp.name)
        self.limiter = auth.AuthRateLimiter(max_fails=1000, window=60)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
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
                    kwargs={"api_ctx": self.ctx}, daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(lambda: (self._stop.set(), self.srv.close(),
                                 self.tmp.cleanup()))
        self.admin_id, self.secret = self.admins.create(
            "ops", [auth.SCOPE_API_ADMIN])

    def _admin(self, req, admin_id=None, secret=None):
        client_nonce = auth.new_nonce()
        admin_id = admin_id or self.admin_id
        secret = secret or self.secret
        r1 = dict(req)
        r1["auth"] = {"method": "admin-hmac", "admin_id": admin_id,
                      "client_nonce": client_nonce}
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            send_json(s, r1)
            ch = recv_json(s)
            if ch.get("status") != "challenge":
                return ch
            r2 = dict(r1)
            r2["auth"] = dict(r1["auth"])
            r2["auth"].update({
                "server_nonce": ch["server_nonce"],
                "proof": auth.admin_proof(secret, client_nonce,
                                          ch["server_nonce"], admin_id)})
            send_json(s, r2)
            return recv_json(s)
        finally:
            s.close()

    def test_bootstrap_create_use_revoke(self):
        r = self._admin({"action": "api_token_create", "name": "first",
                         "scopes": ["devices:read"], "days": 7})
        self.assertEqual(r["status"], "ok", r)
        key = r["api_key"]
        # The minted key works against the API route group immediately.
        a, b = socket.socketpair()
        threading.Thread(target=api.handle_api_connection,
                         args=(a, self.ctx, ("127.0.0.1", 77)),
                         daemon=True).start()
        req = (f"GET /api/v1/devices HTTP/1.1\r\nHost: x\r\n"
               f"Authorization: Bearer {key}\r\nContent-Length: 0\r\n\r\n")
        b.sendall(req.encode())
        buf = b""
        while True:
            c = b.recv(65536)
            if not c:
                break
            buf += c
        b.close()
        self.assertIn(b"200 OK", buf.split(b"\r\n")[0])

        r = self._admin({"action": "api_token_list"})
        self.assertEqual(r["status"], "ok")
        kid = r["tokens"][0]["id"]
        r = self._admin({"action": "api_token_revoke", "id": kid})
        self.assertEqual(r["status"], "ok")
        r = self._admin({"action": "api_token_list"})
        self.assertEqual(r["tokens"][0]["status"], "revoked")

    def test_wrong_scope_refused(self):
        aid, sec = self.admins.create("viewer", [auth.SCOPE_STATUS_READ])
        r = self._admin({"action": "api_token_create", "name": "x",
                         "scopes": ["logs:read"], "days": 7}, aid, sec)
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["code"], "forbidden_scope")

    def test_bad_request_error_no_raw_traceback(self):
        r = self._admin({"action": "api_token_create", "name": "",
                         "scopes": ["bogus:scope"], "days": 7})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r.get("error"), "bad_request")
        # Failure audited too (mutations on the admin channel join the chain)
        self.assertTrue(any(rec["action"] == "admin.api_token_create"
                            and str(rec["result"]).startswith("http_")
                            for rec in self.ctx.audit.tail(50)))


# ---------------------------------------------------------------------------
# G4/G2 integration: ONE TLS listener, two route groups
# ---------------------------------------------------------------------------

_CERT_DIR = None
_CERT = None


def setUpModule():
    global _CERT_DIR, _CERT
    _CERT_DIR = tempfile.mkdtemp(prefix="shome-p5-tls-")
    cert = os.path.join(_CERT_DIR, "server.crt")
    key = os.path.join(_CERT_DIR, "server.key")
    fp = transport.generate_self_signed(
        cert, key,
        dns_names=["p5-test-server", "p5-test-server.shomescale",
                   "localhost"],
        ip_addrs=["127.0.0.1"])
    _CERT = {"cert": cert, "key": key, "fp": fp}


class SingleListenerHarness:
    """The PRODUCTION path: accept_loop + connection_worker + R2.1 TLS
    gate; the API route group shares the port via ALPN (no second bind)."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                None)
        self.admins = auth.AdminEngine(
            os.path.join(self.tmp.name, auth.ADMINS_FILE))
        self.ctx = api.ApiContext(get_store=lambda: self.store,
                                  data_dir=self.tmp.name)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self.server_ctx = transport.server_context(_CERT["cert"],
                                                   _CERT["key"])
        threading.Thread(
            target=server_mod.accept_loop,
            args=(self.srv, self.store,
                  server_mod.ConnLimiter(64), self.admins, None,
                  self.server_ctx, False, self.ctx),
            daemon=True).start()

    def stop(self):
        self.srv.close()
        self.tmp.cleanup()


class TestSingleListener(unittest.TestCase):

    def setUp(self):
        self.h = SingleListenerHarness()
        self.addCleanup(self.h.stop)
        _, self.token = self.h.ctx.tokens.create("tls", ["devices:read"], 7)

    def api_conn(self):
        return transport.api_connect("127.0.0.1", self.h.port,
                                     pin=_CERT["fp"])

    def test_api_served_over_tls_alpn(self):
        tls, _ = self.api_conn()
        s, b = _tls_http(tls, "GET", "/api/v1/devices")
        tls.close()
        self.assertEqual(s, 401, b)          # TLS is NOT authorisation
        tls, _ = self.api_conn()
        s, b = _tls_http(tls, "GET", "/api/v1/devices", token=self.token)
        tls.close()
        self.assertEqual(s, 200, b)

    def test_coordination_route_group_unaffected(self):
        tls, fp = transport.connect("127.0.0.1", self.h.port,
                                    pin=_CERT["fp"])
        send_json(tls, {"action": "register", "name": "coord-ok",
                        "pubkey": _PUB, "port": 51820})
        resp = recv_json(tls)
        tls.close()
        self.assertEqual(resp["status"], "ok", resp)

    def test_http_over_plaintext_gets_no_answer(self):
        # G4: the API route group exists ONLY behind the TLS gate. Even
        # with the plaintext hatch open, HTTP is never answered there.
        s = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        s.sendall(b"GET /api/v1/devices HTTP/1.1\r\nHost: x\r\n\r\n")
        s.settimeout(3)
        try:
            data = s.recv(4096)
        except (socket.timeout, ConnectionResetError):
            data = b""   # RST without a single response byte = no answer
        s.close()
        self.assertEqual(data, b"")   # closed without an API response

    def test_unknown_alpn_refused(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        tls = ctx.wrap_socket(raw, server_hostname="localhost")
        tls.settimeout(3)
        try:
            data = tls.recv(4096)
        except (socket.timeout, ssl.SSLError, OSError):
            data = b""
        tls.close()
        self.assertEqual(data, b"")

    def test_api_pin_mismatch(self):
        with self.assertRaises(transport.TransportError) as cm:
            transport.api_connect("127.0.0.1", self.h.port, pin="00" * 32)
        self.assertEqual(cm.exception.code, transport.CODE_PIN_MISMATCH)


# ---------------------------------------------------------------------------
# R10 (card t_7b620ded, decision t_073f28ef option (a)): engine
# compatibility on the policy PUT/revert funnel. A legacy-started server
# (AclEngine serving, no PolicyManager — file-started OR PG store) must
# REJECT any candidate carrying sections outside {groups, rules,
# isolate} with 409 engine_mismatch, leaving bytes/snapshots/epoch
# untouched: AclEngine silently ignores unknown sections, so accepting
# such a document answered 200 while the live plane kept enforcing
# allow-all (the poison-file mirror class). The inverse combination is
# ALLOWED: a legacy candidate on a v3-started server is auto-migrated
# live by PolicyManager.apply (200, deny semantics applied). Pure-legacy
# candidates keep the R9 contract (AclEngine.validate_text pre-swap,
# 400 policy_rejected on invalid) and the 500 policy_reload_failed
# rollback stays untouched as defense-in-depth.
# ---------------------------------------------------------------------------

_POLICY_V3_FIXTURE = os.path.join(ROOT, "tests", "fixtures",
                                  "policy_v3_10nodes.json")

# Valid legacy document with a real deny, shared by the 200-path rows.
LEGACY_DENY_DOC = {
    "groups": {"a": ["node-a"], "b": ["node-b"]},
    "isolate": [{"group_a": "a", "group_b": "b"}],
}


def _v3_doc():
    with open(_POLICY_V3_FIXTURE, "rb") as f:
        return json.loads(f.read())


def _policy_tok(h, name="eng-guard"):
    _, secret = h.ctx.tokens.create(name, ["policy:write"], 30)
    return secret


def _live_policy_bytes(h):
    with open(h.acls_file, "rb") as f:
        return f.read()


class PolicyEngineMismatchTest(unittest.TestCase):
    """Legacy-started ApiHarness: 409 engine_mismatch, zero side effects."""

    def setUp(self):
        self.h = ApiHarness()
        self.addCleanup(self.h.stop)
        self.tok = _policy_tok(self.h)

    def _assert_engine_mismatch(self, doc, offenders, method="PUT",
                                path="/api/v1/policy"):
        before = _live_policy_bytes(self.h)
        epoch0 = self.h.store.epoch
        snaps0 = self.h.ctx.policy_versions.list(500, 0)[1]
        code, body = self.h.call(method, path, doc, token=self.tok)
        self.assertEqual(code, 409, body)
        self.assertEqual(body["error"], "engine_mismatch", body)
        self.assertEqual(body["offending_sections"], offenders, body)
        for section in offenders:
            self.assertIn(section, body["msg"])
        self.assertIn("restarting", body["msg"])   # restart adoption path
        self.assertEqual(_live_policy_bytes(self.h), before,
                         "409 must leave the live file byte-identical")
        self.assertEqual(self.h.store.epoch, epoch0,
                         "409 must not churn the epoch")
        self.assertEqual(self.h.ctx.policy_versions.list(500, 0)[1], snaps0,
                         "409 must not snapshot anything")
        self.assertIsNone(getattr(self.h.store, "policy_manager", None))
        self.assertIsInstance(self.h.store.acls, api.AclEngine)

    def test_v3_fixture_on_legacy_engine_is_409(self):
        # The card's repro: valid v3 document -> legacy server. Before
        # the guard this returned 200 {updated:true} while AclEngine
        # parsed the v3 bytes as an all-sections-absent legacy document
        # and kept serving allow-all.
        self._assert_engine_mismatch(_v3_doc(),
                                     ["grants", "tests", "version"])

    def test_version_stripped_grants_doc_is_409(self):
        # Same class without the version key: the section set, not
        # version==3, defines the bug class.
        doc = {k: v for k, v in _v3_doc().items() if k != "version"}
        self._assert_engine_mismatch(doc, ["grants", "tests"])

    def test_groups_grants_hybrid_is_409(self):
        doc = {"groups": {"a": ["node-a"]},
               "grants": [{"src": ["group:a"], "dst": ["group:a"],
                           "ip": ["*"]}]}
        self._assert_engine_mismatch(doc, ["grants"])

    def test_foreign_junk_key_is_409(self):
        # Any key outside {groups, rules, isolate} (incl. version:2,
        # junk keys) is meaning the legacy plane will not honor.
        doc = {"groups": {}, "isolate": [], "acme_extension": {"on": True}}
        self._assert_engine_mismatch(doc, ["acme_extension"])

    def test_revert_of_stored_v3_blob_is_409(self):
        # Revert shares _commit_policy_document, so stored v3 history
        # bytes cannot be re-adopted on a legacy-started server either.
        v3_bytes = (json.dumps(_v3_doc(), indent=2) + "\n").encode()
        entry = self.h.ctx.policy_versions.snapshot_bytes(
            v3_bytes, {"type": "test", "name": "inject"}, "test-inject")
        self._assert_engine_mismatch({"version": entry["id"]},
                                     ["grants", "tests", "version"],
                                     method="POST",
                                     path="/api/v1/policy/revert")

    def test_engine_mismatch_dominates_invalid_v3_content(self):
        # Ordering (decision note): on a legacy server the plan is
        # impossible regardless of doc validity -> 409, not 422.
        doc = _v3_doc()
        doc["grants"] = "not-a-list"
        self._assert_engine_mismatch(doc, ["grants", "tests", "version"])

    def test_pure_legacy_candidate_still_200_and_applied_live(self):
        # R9 contract unchanged for pure-legacy docs on the legacy plane.
        epoch0 = self.h.store.epoch
        code, body = self.h.call("PUT", "/api/v1/policy", LEGACY_DENY_DOC,
                                 token=self.tok)
        self.assertEqual(code, 200, body)
        self.assertTrue(body["updated"])
        self.assertEqual(self.h.store.epoch, epoch0 + 1)
        # applied live: the isolate deny is in force
        self.assertIs(self.h.store.acls.is_allowed("node-a", "node-b"),
                      False)
        self.assertIs(self.h.store.acls.is_allowed("node-a", "node-a"),
                      True)

    def test_invalid_legacy_candidate_still_400(self):
        # R9: AclEngine.validate_text pre-swap; NOT swept into 409.
        bad = {"groups": {}, "isolate": [["bogus", "pair"]]}
        code, body = self.h.call("PUT", "/api/v1/policy", bad,
                                 token=self.tok)
        self.assertEqual(code, 400, body)
        self.assertEqual(body["error"], "policy_rejected", body)

    def test_rollback_still_500_policy_reload_failed(self):
        # Defense-in-depth preserved verbatim: a candidate the validator
        # accepts but the engine then refuses on reload is rolled back to
        # the previous bytes and answered 500 policy_reload_failed.
        before = _live_policy_bytes(self.h)
        epoch0 = self.h.store.epoch
        with unittest.mock.patch.object(
                self.h.store, "try_reload_acls",
                return_value=(False, "probe: engine refused")):
            code, body = self.h.call("PUT", "/api/v1/policy",
                                     LEGACY_DENY_DOC, token=self.tok)
        self.assertEqual(code, 500, body)
        self.assertEqual(body["error"], "policy_reload_failed", body)
        self.assertEqual(_live_policy_bytes(self.h), before,
                         "rollback must restore the previous bytes")
        self.assertEqual(self.h.store.epoch, epoch0)


class PolicyLegacyCandidateOnV3EngineTest(unittest.TestCase):
    """Inverse combination (ALLOWED by the decision): a pure-legacy
    candidate on a v3-started server stays 200 and is auto-migrated and
    applied live by PolicyManager.apply."""

    def setUp(self):
        with open(_POLICY_V3_FIXTURE, "rb") as f:
            self.h = ApiHarness(acls_doc=f.read())
        self.addCleanup(self.h.stop)
        self.assertIsNotNone(getattr(self.h.store, "policy_manager", None),
                             "fixture must boot the v3 plane")
        self.tok = _policy_tok(self.h, "eng-inverse")

    def test_legacy_candidate_200_with_live_auto_migration(self):
        code, body = self.h.call("PUT", "/api/v1/policy", LEGACY_DENY_DOC,
                                 token=self.tok)
        self.assertEqual(code, 200, body)
        self.assertTrue(body["updated"])
        # Legacy deny semantics applied live through migrate_legacy:
        self.assertIs(self.h.store.acls.is_allowed("node-a", "node-b"),
                      False)
        self.assertIs(self.h.store.acls.is_allowed("node-b", "node-a"),
                      False)


if __name__ == "__main__":
    unittest.main()
