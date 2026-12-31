"""P6 acceptance: authenticated console with audited actions.

L1 matrix (card t_974540ab):
  * anonymous GET to ANY console or API route -> 401/302, never data
    (route table enumerated, not hand-written)
  * foreign Host: header rejected (DNS-rebinding defence), allowlisted
    names accepted, absolute-form request targets refused
  * no endpoint returns private key material; pubkey appears ONLY with
    the devices:keys scope (JSON-schema snapshot of the device view)
  * reverting policy from the audit log restores the prior document
    BYTE-IDENTICALLY and itself produces an audit entry (chain verifies)
  * 500 devices paginate instead of truncating, with a real server-time
    measurement — lab-verified on orange-pi01: worst page ~15-19 ms,
    full 10-page sweep of 500 devices ~131-137 ms (replaces the card's
    [unverified: 2 s] placeholder)
  * console actions round-trip: approve / remove / rename / token
    rotate+revoke / DNS edit / audit view / policy revert
"""

import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_api as api
import shomescale_web as web
from shomescale_store import PeersStore

TOKEN = "p6-console-token-0123456789abcdef"
PUB = "AAAA" + "A" * 40  # 44-char wg-key shape


class ConsoleHarness:
    """Real PeersStore + ApiContext + console HTTP server on loopback."""

    def __init__(self, allowed_hosts=None, with_acls=True):
        self.tmp = tempfile.TemporaryDirectory()
        self.acls_file = None
        if with_acls:
            self.acls_file = os.path.join(self.tmp.name, "acls.json")
            with open(self.acls_file, "w") as f:
                json.dump({"groups": {}, "isolate": []}, f)
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                self.acls_file)
        self.ctx = api.ApiContext(get_store=lambda: self.store,
                                  data_dir=self.tmp.name)
        self.srv = web.make_server(self.store, port=0, host="127.0.0.1",
                                   token=TOKEN, api_ctx=self.ctx,
                                   allowed_hosts=allowed_hosts)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    # -- HTTP helpers (http.client: NEVER follows redirects silently) ----
    def req(self, method, path, body=None, cookie=None, bearer=None,
            host=None, console_header=False, accept=None, raw_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        if host:
            headers["Host"] = host
        if cookie:
            headers["Cookie"] = cookie
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if console_header:
            headers[web.CONSOLE_HEADER] = "1"
        if accept:
            headers["Accept"] = accept
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if raw_headers:
            headers.update(raw_headers)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read().decode(errors="replace")
            return resp.status, dict(resp.headers), payload
        finally:
            conn.close()

    def login(self):
        code, hdrs, _ = self.req("GET", f"/login?token={TOKEN}")
        assert code == 200, code
        return hdrs["Set-Cookie"].split(";")[0]

    def api(self, method, path, body=None, cookie=None, header=True):
        cookie = cookie or self.cookie
        code, _, payload = self.req(method, path, body=body, cookie=cookie,
                                    console_header=header)
        try:
            data = json.loads(payload)
        except ValueError:
            data = None
        return code, data, payload


class ConsoleCase(unittest.TestCase):
    allowed_hosts = None

    def setUp(self):
        self.h = ConsoleHarness(allowed_hosts=self.allowed_hosts)
        self.h.cookie = self.h.login()
        self.addCleanup(self.h.close)


# ---------------------------------------------------------------------------
# AC-1: anonymous route sweep -> 401/302, never data
# ---------------------------------------------------------------------------

def _all_api_paths(sample_id="ghost"):
    """Every ROUTES template, params filled — enumerated from the router
    table (same discipline as P5's G8), never a hand-written list."""
    out = []
    for r in api.ROUTES:
        path = api.API_PREFIX + r.path.replace("{id}", sample_id)
        out.append((r.method, path, r.public))
    return out


class TestAnonymousSweep(ConsoleCase):

    def test_every_api_route_denies_anonymous(self):
        for method, path, public in _all_api_paths():
            code, hdrs, body = self.h.req(method, path,
                                          body={} if method not in
                                          ("GET", "HEAD") else None)
            if public:
                # The OAuth token endpoint is the single designed public
                # route; it still must not carry console data.
                self.assertIn(code, (400, 401), path)
                self.assertNotIn("peers", body, path)
                continue
            self.assertIn(code, (401, 302), f"{method} {path} -> {code}")
            if code == 302:
                self.assertEqual(hdrs.get("Location"), "/login")
                self.assertEqual(body, "")
            else:
                self.assertIn("WWW-Authenticate", hdrs, path)
                self.assertNotIn("privkey", body)
        # console pages
        for path in ("/", "/app.js", "/api/v1", "/api/v1/",
                     "/api/v1/nope", "/api/status", "/api/topology"):
            code, _, _ = self.h.req("GET", path)
            self.assertIn(code, (401, 302, 404), path)
        # static login assets are markup-only and public by design
        code, _, body = self.h.req("GET", "/login")
        self.assertEqual(code, 200)
        self.assertNotIn("uuid", body)
        self.assertNotIn("pubkey", body)
        code, _, _ = self.h.req("GET", "/style.css")
        self.assertEqual(code, 200)
        code, _, _ = self.h.req("GET", "/login.js")
        self.assertEqual(code, 200)

    def test_html_navigation_redirects_but_api_says_401(self):
        code, hdrs, _ = self.h.req("GET", "/", accept="text/html,*/*")
        self.assertEqual(code, 302)
        self.assertEqual(hdrs["Location"], "/login")
        code, _, _ = self.h.req("GET", "/", accept="application/json")
        self.assertEqual(code, 401)

    def test_legacy_private_read_paths_are_gone(self):
        for path in ("/api/status", "/api/topology"):
            code, _, body = self.h.req("GET", path,
                                       bearer=TOKEN)
            self.assertEqual(code, 404, path)
            self.assertIn("gone", body)

    def test_no_private_mutation_path_outside_api(self):
        code, _, body = self.h.req("POST", "/approve", cookie=self.h.cookie,
                                   body={}, console_header=True)
        self.assertEqual(code, 405)
        self.assertIn("/api/v1", body)


# ---------------------------------------------------------------------------
# AC-2: Host-header allowlist + rebinding defence
# ---------------------------------------------------------------------------

class TestHostDefence(ConsoleCase):

    def test_foreign_host_rejected_everywhere(self):
        for method, path in (("GET", "/"), ("GET", "/login"),
                             ("GET", "/style.css"),
                             ("GET", "/api/v1/devices"),
                             ("POST", "/api/v1/tokens")):
            code, _, body = self.h.req(method, path, body={},
                                       cookie=self.h.cookie,
                                       host="evil.example")
            self.assertEqual(code, 400, f"{method} {path}")
            self.assertIn("bad_host", body)

    def test_foreign_host_rejected_even_with_valid_session(self):
        # The whole point: the browser would send valid cookies + the
        # attacker's Host after DNS rebinding. Session must not save it.
        code, _, body = self.h.req("GET", "/api/v1/devices",
                                   cookie=self.h.cookie,
                                   host="evil.example")
        self.assertEqual(code, 400)
        self.assertIn("bad_host", body)

    def test_bind_address_and_localhost_accepted(self):
        code, _, _ = self.h.req("GET", "/login",
                                host=f"127.0.0.1:{self.h.port}")
        self.assertEqual(code, 200)
        code, _, _ = self.h.req("GET", "/login", host="localhost")
        self.assertEqual(code, 200)

    def test_wrong_port_on_bind_address_rejected(self):
        code, _, _ = self.h.req("GET", "/login",
                                host=f"127.0.0.1:{self.h.port + 1}")
        self.assertEqual(code, 400)

    def test_absolute_form_request_target_rejected(self):
        s = socket.create_connection(("127.0.0.1", self.h.port), timeout=5)
        try:
            s.sendall(b"GET http://evil.example/ HTTP/1.1\r\n"
                      b"Host: evil.example\r\n\r\n")
            data = s.recv(4096).decode()
        finally:
            s.close()
        self.assertIn("400", data.splitlines()[0])

    def test_operator_allowlisted_name_passes_on_proxy_port(self):
        h = ConsoleHarness(allowed_hosts=["mesh.example"])
        try:
            code, _, _ = h.req("GET", "/login", host="mesh.example:443")
            self.assertEqual(code, 200)
        finally:
            h.close()


# ---------------------------------------------------------------------------
# AC-3: key material never leaks; pubkey scope-gated (schema snapshot)
# ---------------------------------------------------------------------------

DEVICE_VIEW_KEYS = {
    "id", "device_id", "name", "internal_ip", "endpoint", "online",
    "revoked", "legacy_escrow", "tags", "registered_at", "last_seen",
    # R7-T1 telemetry fields (client self-reports + last-seen diag)
    "paths", "paths_updated", "netcheck", "netcheck_updated",
    "observed_endpoint", "observed_last_seen",
    # R7-T4 hello telemetry self-report (bounded v1 whitelist)
    "telemetry", "telemetry_updated",
}


class TestKeyMaterial(ConsoleCase):

    def setUp(self):
        super().setUp()
        ok, resp = self.h.store.register("kv-kiosk", PUB, "1.2.3.4:51820")
        self.assertTrue(ok)
        self.uid = resp["uuid"]

    def _full_access_cookie(self):
        return self.h.cookie

    def test_device_view_schema_snapshot_without_keys_scope(self):
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        d = data["devices"][0]
        self.assertEqual(set(d.keys()), DEVICE_VIEW_KEYS)
        self.assertNotIn("pubkey", d)
        code, one, _ = self.h.api("GET",
                                  f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertEqual(set(one.keys()), DEVICE_VIEW_KEYS)

    def test_pubkey_only_with_devices_keys_scope(self):
        # Console session never holds devices:keys (asserted in
        # test_console_session_has_no_keys_scope); an API key WITH the
        # scope does see pubkey.
        # R8-P0B: the console can no longer MINT a devices:keys credential
        # (that WAS the scope-escalation finding) — the keys-admin key is
        # bootstrapped directly in the store, as an operator bootstrap
        # path would, and the redaction contract below is unchanged.
        _rec, key = self.h.ctx.tokens.create(
            "keys-admin", [api.KEYS_SCOPE, "devices:read"], 1)
        code, _, listed = self.h.req(
            "GET", "/api/v1/devices", bearer=key)
        self.assertEqual(code, 200)
        d = json.loads(listed)["devices"][0]
        self.assertIn("pubkey", d)
        self.assertEqual(d["pubkey"], self.h.store.peers[self.uid]
                         ["pubkey"])

    def test_console_session_has_no_keys_scope(self):
        self.assertNotIn(api.KEYS_SCOPE, web.CONSOLE_SCOPES)
        self.assertIn(api.KEYS_SCOPE, api.ALL_SCOPES)
        # R8-P0B: and the console session cannot MINT that scope either —
        # the token-creation endpoint enforces requested <= principal.
        code, body, _ = self.h.api(
            "POST", "/api/v1/tokens",
            {"name": "escalation", "scopes": [api.KEYS_SCOPE]})
        self.assertEqual(code, 403)
        self.assertEqual(body["error"], "insufficient_scope")
        self.assertIn(api.KEYS_SCOPE, body["missing_scopes"])

    def test_no_response_anywhere_carries_private_key_material(self):
        # Walk every GET route (plus device routes) with the console
        # session and grep the payloads for private-key-shaped fields.
        bad = ("privkey", "private_key", "secret_hash", "privatekey")
        for method, path, _public in _all_api_paths(self.uid):
            if method != "GET":
                continue
            code, _, body = self.h.req(method, path,
                                       cookie=self.h.cookie)
            self.assertNotIn("privkey", body, path)
            for needle in bad:
                self.assertNotIn(needle, body.lower(),
                                 f"{path} leaked {needle}")


# ---------------------------------------------------------------------------
# AC-4: policy revert byte-identical + audited (+ audit linkage)
# ---------------------------------------------------------------------------

class TestPolicyRevert(ConsoleCase):

    DOC_A = {"groups": {"lab": ["a", "b"]}, "isolate": []}
    DOC_B = {"groups": {"lab": ["a"]},
             "isolate": [{"group_a": "lab", "group_b": "dmz",
                          "members_a": ["a"], "members_b": ["z"]}]}

    def _read_policy_bytes(self):
        with open(self.h.acls_file, "rb") as f:
            return f.read()

    def test_revert_restores_bytes_and_audits_itself(self):
        # genesis doc G is the harness-written acls.json
        genesis_bytes = self._read_policy_bytes()
        code, r1, _ = self.h.api("PUT", "/api/v1/policy", self.DOC_A)
        self.assertEqual(code, 200)
        bytes_a = self._read_policy_bytes()
        v_genesis = r1["superseded_version"]
        self.assertIsNotNone(v_genesis)
        code, r2, _ = self.h.api("PUT", "/api/v1/policy", self.DOC_B)
        self.assertEqual(code, 200)
        v_a = r2["superseded_version"]

        # history lists both superseded docs
        code, hist, _ = self.h.api("GET", "/api/v1/policy/history")
        self.assertEqual(code, 200)
        ids = [v["id"] for v in hist["versions"]]
        self.assertEqual(ids[0], v_a)   # newest first
        self.assertIn(v_genesis, ids)

        n_audit_before = len(self.h.ctx.audit.tail(5000))
        code, rev, _ = self.h.api("POST", "/api/v1/policy/revert",
                                  {"version": v_a})
        self.assertEqual(code, 200)
        # BYTE-IDENTICAL restore
        self.assertEqual(self._read_policy_bytes(), bytes_a)

        # ...and the revert ITSELF produced exactly one new audit entry
        tail = self.h.ctx.audit.tail(5)
        self.assertEqual(len(self.h.ctx.audit.tail(5000)),
                         n_audit_before + 1)
        rec = tail[0]
        self.assertEqual(rec["action"], "PUT /policy/revert"
                         .replace("PUT ", "POST "))
        self.assertEqual(rec["detail"]["audit_detail"]["restored_version"],
                         v_a)
        ok, bad = self.h.ctx.audit.verify()
        self.assertTrue(ok, f"chain broken at {bad}")

        # The displaced DOC_B also entered history: revert is reversible.
        code, hist2, _ = self.h.api("GET", "/api/v1/policy/history")
        self.assertEqual(hist2["versions"][0]["cause"],
                         "replaced-by-revert")

        # revert back to genesis byte-exact
        code, rev2, _ = self.h.api("POST", "/api/v1/policy/revert",
                                   {"version": v_genesis})
        self.assertEqual(code, 200)
        self.assertEqual(self._read_policy_bytes(), genesis_bytes)

    def test_audit_log_links_policy_put_to_superseded_version(self):
        code, r, _ = self.h.api("PUT", "/api/v1/policy", self.DOC_A)
        v = r["superseded_version"]
        code, logs, _ = self.h.api("GET", "/api/v1/logs?action=policy.put")
        self.assertEqual(code, 200)
        hits = [e for e in logs["events"]
                if e["detail"]["audit_detail"].get("superseded_version")
                == v]
        self.assertTrue(hits, "audit entry not linked to its version")
        # The console's 'undo to here' flow: revert using THAT version id.
        code, rev, _ = self.h.api("POST", "/api/v1/policy/revert",
                                  {"version": v})
        self.assertEqual(code, 200)

    def test_revert_unknown_version_404(self):
        code, data, _ = self.h.api("POST", "/api/v1/policy/revert",
                                   {"version": "pv_deadbeefdeadbeef"})
        self.assertEqual(code, 404)
        self.assertEqual(data["error"], "version_not_found")


# ---------------------------------------------------------------------------
# AC-5: 500 devices paginate, measured server time
# ---------------------------------------------------------------------------

class TestScale(ConsoleCase):

    def setUp(self):
        super().setUp()
        # The /24 lab pool holds 254 addresses; scale tests need 500+.
        # Override the store's allocator to hand out unique CGNAT addrs
        # across the /24 boundary (the JSON store's octet math stops at
        # .254 by design).
        store = self.h.store
        counter = [0]

        def wide_alloc():
            counter[0] += 1
            n = counter[0]
            return "100.64.%d.%d" % (n // 253, n % 253 + 1)

        store._allocate_ip_unlocked = wide_alloc

    @classmethod
    def setUpClass(cls):
        pass

    def _seed(self, n=500):
        t0 = time.time()
        for i in range(n):
            ok, _ = self.h.store.register(f"scale-{i:03d}", PUB,
                                          f"10.9.{i // 250}.{i % 250 + 1}"
                                          f":51820")
            self.assertTrue(ok, f"register {i} failed")
        self.seed_secs = time.time() - t0

    def test_500_devices_paginate_with_measurement(self):
        self._seed(500)
        timings = []
        collected = []
        offset = 0
        page = 50
        while True:
            t0 = time.perf_counter()
            code, data, _ = self.h.api("GET",
                                       f"/api/v1/devices?limit={page}"
                                       f"&offset={offset}")
            timings.append(time.perf_counter() - t0)
            self.assertEqual(code, 200)
            self.assertEqual(data["total"], 500)
            collected.extend(d["id"] for d in data["devices"])
            offset += page
            if offset >= data["total"]:
                break
        # paginate rather than truncate: all 500 unique ids reachable
        self.assertEqual(len(set(collected)), 500)
        # a big page also returns everything (no silent 500-row cap)
        code, data, _ = self.h.api("GET", "/api/v1/devices?limit=2000")
        self.assertEqual(len(data["devices"]), 500)
        worst = max(timings)
        total = sum(timings)
        print(f"\n[P6-LAB] 500 devices, 10 pages of 50 via console "
              f"proxy: worst page {worst * 1000:.1f} ms, "
              f"all pages {total * 1000:.1f} ms "
              f"(seed 500 registrations {self.seed_secs:.1f} s)")
        # Lab measurement (2026-12-22, orange-pi01, 3 runs): worst page
        # 14.9/18.7/15.3 ms, all-pages sweep 130.6/137.3/133.2 ms. That
        # replaces the card's [unverified: 2 s] placeholder; the 2 s
        # assert remains as a generous CI upper bound (~15x headroom).
        self.assertLess(worst, 2.0)
        self.assertLess(total, 2.0)

    def test_filtering_and_paging_together(self):
        self._seed(500)
        code, data, _ = self.h.api("GET",
                                   "/api/v1/devices?q=scale-04&limit=200")
        self.assertEqual(code, 200)
        self.assertEqual(data["total"], 10)  # scale-040..scale-049 only
                                             # (names are zero-padded to
                                             # 3 digits; no 'scale-04')
        code, data, _ = self.h.api("GET",
                                   "/api/v1/devices?online=false")
        self.assertEqual(data["total"], 0)
        code, data, _ = self.h.api("GET",
                                   "/api/v1/devices?revoked=true")
        self.assertEqual(data["total"], 0)


# ---------------------------------------------------------------------------
# Console actions end-to-end (session cookie + console header)
# ---------------------------------------------------------------------------

class TestConsoleActions(ConsoleCase):

    def setUp(self):
        super().setUp()
        ok, resp = self.h.store.register("act-node", PUB, "9.9.9.9:51820")
        self.assertTrue(ok)
        self.uid = resp["uuid"]

    def test_rename_device(self):
        code, data, _ = self.h.api("PATCH", f"/api/v1/devices/{self.uid}",
                                   {"name": "renamed-box"})
        self.assertEqual(code, 200)
        self.assertEqual(data["device"]["name"], "renamed-box")
        self.assertEqual(self.h.store.peers[self.uid]["name"],
                         "renamed-box")

    def test_remove_then_approve_unrevokes(self):
        code, data, _ = self.h.api("DELETE", f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertTrue(self.h.store._is_revoked_unlocked(self.uid))
        code, data, _ = self.h.api(
            "POST", f"/api/v1/devices/{self.uid}/approve", {})
        self.assertEqual(code, 200)
        self.assertTrue(data["unrevoked"])
        self.assertFalse(self.h.store._is_revoked_unlocked(self.uid))

    def test_token_create_rotate_revoke_roundtrip(self):
        code, data, _ = self.h.api(
            "POST", "/api/v1/tokens",
            {"name": "ci", "scopes": ["devices:read"], "days": 7})
        self.assertEqual(code, 201)
        key = data["api_key"]
        tid = data["token"]["id"]
        # the key works on the API's own auth path
        code, _, body = self.h.req("GET", "/api/v1/devices", bearer=key)
        self.assertEqual(code, 200)
        code, rot, _ = self.h.api("POST",
                                  f"/api/v1/tokens/{tid}/rotate", {})
        self.assertEqual(code, 201)
        new_key = rot["api_key"]
        self.assertNotEqual(new_key, key)
        # old key dead immediately
        code, _, _ = self.h.req("GET", "/api/v1/devices", bearer=key)
        self.assertEqual(code, 401)
        code, _, _ = self.h.req("GET", "/api/v1/devices", bearer=new_key)
        self.assertEqual(code, 200)
        code, _, _ = self.h.api("POST", f"/api/v1/tokens/{tid}/revoke")
        self.assertEqual(code, 200)
        code, _, _ = self.h.req("GET", "/api/v1/devices", bearer=new_key)
        self.assertEqual(code, 401)

    def test_rotate_missing_token_404_and_dead_token_409(self):
        code, _, _ = self.h.api("POST", "/api/v1/tokens/nope/rotate", {})
        self.assertEqual(code, 404)
        code, data, _ = self.h.api(
            "POST", "/api/v1/tokens",
            {"name": "x", "scopes": ["logs:read"], "days": 1})
        tid = data["token"]["id"]
        self.h.api("POST", f"/api/v1/tokens/{tid}/revoke")
        code, _, _ = self.h.api("POST", f"/api/v1/tokens/{tid}/rotate", {})
        self.assertEqual(code, 409)

    def test_dns_edit_roundtrip(self):
        code, data, _ = self.h.api("GET", "/api/v1/dns")
        self.assertEqual(code, 200)
        code, data, _ = self.h.api("PUT", "/api/v1/dns",
                                   {"nameservers": ["1.1.1.1", "9.9.9.9"],
                                    "search_paths": ["lab"]})
        self.assertEqual(code, 200)
        code, data, _ = self.h.api("GET", "/api/v1/dns")
        self.assertIn("1.1.1.1", data["global"]["nameservers"]
                      if "global" in data else
                      data["nameservers"])

    def test_audit_log_view_and_verify(self):
        self.h.api("PATCH", f"/api/v1/devices/{self.uid}",
                   {"name": "audited-1"})
        code, data, _ = self.h.api("GET", "/api/v1/logs?limit=10")
        self.assertEqual(code, 200)
        self.assertTrue(any("PATCH" in e["action"]
                            for e in data["events"]))
        self.assertIn("next_before_seq", data)
        code, v, _ = self.h.api("GET", "/api/v1/logs/verify")
        self.assertTrue(v["chain_ok"])

    def test_cookie_mutation_requires_console_header(self):
        code, data, _ = self.h.api("PATCH", f"/api/v1/devices/{self.uid}",
                                   {"name": "no-header-1"}, header=False)
        self.assertEqual(code, 403)
        self.assertEqual(data["error"], "missing_console_header")

    def test_log_window_cursor_walk(self):
        for i in range(7):
            self.h.api("PATCH", f"/api/v1/devices/{self.uid}",
                       {"name": f"w{i:02d}"})
        code, p1, _ = self.h.api("GET", "/api/v1/logs?limit=3")
        seqs1 = [e["seq"] for e in p1["events"]]
        self.assertEqual(len(seqs1), 3)
        self.assertIsNotNone(p1["next_before_seq"])
        code, p2, _ = self.h.api(
            "GET", f"/api/v1/logs?limit=3&before_seq={p1['next_before_seq']}")
        seqs2 = [e["seq"] for e in p2["events"]]
        self.assertEqual(len(set(seqs1) & set(seqs2)), 0)
        self.assertTrue(all(b < a for a in seqs1 for b in seqs2))


class TestAuthPrimitives(unittest.TestCase):

    def test_tokenless_console_refused(self):
        tmp = tempfile.TemporaryDirectory()
        store = PeersStore(os.path.join(tmp.name, "p.json"), None)
        with self.assertRaises(ValueError):
            web.make_server(store, port=0, host="127.0.0.1")
        tmp.cleanup()

    def test_public_bind_requires_tls(self):
        tmp = tempfile.TemporaryDirectory()
        store = PeersStore(os.path.join(tmp.name, "p.json"), None)
        with self.assertRaises(ValueError):
            web.make_server(store, port=0, host="0.0.0.0",
                            allow_public=True, token=TOKEN)

        tmp.cleanup()
    def test_host_split_edge_cases(self):
        self.assertEqual(web.split_host_port("example.com"),
                         ("example.com", None))
        self.assertEqual(web.split_host_port("example.com:8443"),
                         ("example.com", 8443))
        self.assertEqual(web.split_host_port("[::1]:900"), ("::1", 900))
        self.assertEqual(web.split_host_port("::1"), ("::1", None))
        self.assertEqual(web.split_host_port("["), (None, None))
        self.assertEqual(web.split_host_port(""), (None, None))
        self.assertTrue(web.is_loopback("127.9.9.9"))
        self.assertFalse(web.is_loopback("100.64.0.2"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
