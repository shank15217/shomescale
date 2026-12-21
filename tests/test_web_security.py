"""shomescale test suite - dashboard security tests.

Covers the review findings for the web dashboard:
  * public bind without explicit opt-in (refused)
  * public bind without token (refused)
  * unauthorized access to API / assets when token auth is on
  * login cookie flags and forged/expired session rejection
  * security headers on all responses
  * stored-XSS: no innerHTML sink in the client, static page never embeds
    peer-controlled data
"""

import json
import sys
import os
import threading
import time
import unittest

import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_web
from shomescale_web import (
    DASHBOARD_CSS,
    DASHBOARD_HTML,
    DASHBOARD_JS,
    SESSION_TTL_SECONDS,
    is_loopback,
    make_server,
    make_session_cookie,
    session_cookie_valid,
)

TOKEN = "test-token-a1b2c3d4e5f6"
XSS_NAME = '<img src=x onerror="alert(\'xss\')">'
XSS_ENDPOINT = '"><script>alert(1)</script>'


class EvilStore:
    """Store whose peer/ACL data is attacker-controlled (stored-XSS payload)."""

    def __init__(self):
        self.now = time.time()

    def get_status(self):
        return {
            "uptime": 10, "total_peers": 1, "online": 1, "offline": 0,
            "peers": [{
                "name": XSS_NAME, "uuid": "u1", "internal_ip": "100.64.0.9",
                "endpoint": XSS_ENDPOINT, "online": True,
                "last_hello": self.now,
            }],
        }

    def get_topology(self):
        return {
            "nodes": [{"_k": "u1", "name": XSS_NAME, "uuid": "u1",
                       "internal_ip": "100.64.0.9", "online": True}],
            "edges": [],
            "rules": {
                "groups": {XSS_NAME: [XSS_ENDPOINT]},
                "isolations": [{
                    "group_a": XSS_NAME, "group_b": XSS_ENDPOINT,
                    "members_a": [XSS_NAME], "members_b": [XSS_ENDPOINT],
                }],
            },
        }


class _ServerCase(unittest.TestCase):
    """Helper: start a real dashboard server on loopback, random port."""

    token = None
    store = None

    def start(self, token=None, store=None):
        self.srv = make_server(store or EvilStore(), port=0,
                               host="127.0.0.1", token=token)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, headers=None, expect_error=False):
        url = f"http://127.0.0.1:{self.port}{path}"
        r = urllib.request.Request(url, headers=headers or {})
        try:
            resp = urllib.request.urlopen(r, timeout=5)
            return resp.status, dict(resp.headers), resp.read().decode()
        except urllib.error.HTTPError as e:
            if not expect_error:
                raise
            return e.code, dict(e.headers), e.read().decode()


# ---------------------------------------------------------------------------
# Bind policy
# ---------------------------------------------------------------------------

class TestBindPolicy(unittest.TestCase):

    def test_default_host_is_loopback(self):
        import inspect
        import shared
        self.assertEqual(shared.DEFAULT_WEB_HOST, "127.0.0.1")
        self.assertEqual(shomescale_web.DEFAULT_WEB_HOST, "127.0.0.1")
        sig = inspect.signature(shomescale_web.run_web_server)
        self.assertEqual(sig.parameters["host"].default, "127.0.0.1")
        sig2 = inspect.signature(shomescale_web.make_server)
        self.assertEqual(sig2.parameters["host"].default, "127.0.0.1")

    def test_public_bind_refused_without_flag(self):
        with self.assertRaises(ValueError):
            make_server(EvilStore(), port=0, host="0.0.0.0")

    def test_public_bind_refused_without_token(self):
        with self.assertRaises(ValueError):
            make_server(EvilStore(), port=0, host="0.0.0.0",
                        allow_public=True)

    def test_loopback_needs_no_flag(self):
        srv = make_server(EvilStore(), port=0, host="127.0.0.1")
        try:
            self.assertEqual(srv.server_address[0], "127.0.0.1")
        finally:
            srv.server_close()

    def test_is_loopback_classification(self):
        for h in ("127.0.0.1", "::1", "localhost", "127.5.5.5"):
            self.assertTrue(is_loopback(h), h)
        for h in ("0.0.0.0", "192.168.1.5", "100.64.0.1"):
            self.assertFalse(is_loopback(h), h)


# ---------------------------------------------------------------------------
# Unauthorized access
# ---------------------------------------------------------------------------

class TestUnauthorizedAccess(_ServerCase):

    def start_secured(self):
        self.start(token=TOKEN)

    def test_api_requires_auth(self):
        self.start_secured()
        for path in ("/api/status", "/api/topology"):
            code, hdrs, body = self.req(path, expect_error=True)
            self.assertEqual(code, 401, path)
            self.assertIn("WWW-Authenticate", hdrs)

    def test_page_and_assets_require_auth(self):
        self.start_secured()
        for path in ("/", "/app.js", "/style.css"):
            code, _, body = self.req(path, expect_error=True)
            self.assertEqual(code, 401, path)
            self.assertNotIn("shomescale</h1>", body)

    def test_bearer_token_grants_access(self):
        self.start_secured()
        code, _, body = self.req(
            "/api/status", headers={"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["total_peers"], 1)

    def test_wrong_bearer_token_rejected(self):
        self.start_secured()
        code, _, _ = self.req(
            "/api/status", headers={"Authorization": "***"},
            expect_error=True)
        self.assertEqual(code, 401)

    def test_login_wrong_token_no_cookie(self):
        self.start_secured()
        code, hdrs, _ = self.req("/login?token=***", expect_error=True)
        self.assertEqual(code, 401)
        self.assertNotIn("Set-Cookie", hdrs)

    def test_login_sets_hardened_cookie(self):
        self.start_secured()
        code, hdrs, _ = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)
        cookie = hdrs["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/", cookie)
        # Cookie value works on subsequent API calls
        value = cookie.split(";")[0]
        code2, _, body2 = self.req("/api/status", headers={"Cookie": value})
        self.assertEqual(code2, 200)

    def test_forged_cookie_rejected(self):
        self.start_secured()
        exp = int(time.time()) + SESSION_TTL_SECONDS
        forged = f"{exp}.{'0' * 64}"
        code, _, _ = self.req("/api/status",
                              headers={"Cookie": f"shomescale_session={forged}"},
                              expect_error=True)
        self.assertEqual(code, 401)

    def test_expired_cookie_rejected(self):
        self.start_secured()
        # A cookie signed with the right algorithm but a past expiry.
        past = int(time.time()) - 10
        mac = shomescale_web._session_mac(TOKEN, past)
        code, _, _ = self.req(
            "/api/status",
            headers={"Cookie": f"shomescale_session={past}.{mac}"},
            expect_error=True)
        self.assertEqual(code, 401)

    def test_non_ascii_credentials_rejected_not_crash(self):
        # compare_digest rejects non-ASCII str; handler must 401 cleanly.
        self.start_secured()
        code, _, _ = self.req(
            "/login?token=token-with-%C3%A9%C3%A8", expect_error=True)
        self.assertEqual(code, 401)
        code, _, _ = self.req("/api/status",
                              headers={"Authorization": "Bearer éè"},
                              expect_error=True)
        self.assertEqual(code, 401)

    def test_loopback_without_token_is_open(self):
        # Documented default: loopback bind with no token => local operator.
        self.start(token=None)
        code, _, body = self.req("/api/status")
        self.assertEqual(code, 200)

    def test_session_cookie_crypto(self):
        cookie = make_session_cookie(TOKEN)
        self.assertTrue(session_cookie_valid(TOKEN, cookie))
        self.assertFalse(session_cookie_valid("other-token", cookie))
        self.assertFalse(session_cookie_valid(TOKEN, "garbage"))
        self.assertFalse(session_cookie_valid(TOKEN, ""))
        self.assertFalse(session_cookie_valid(TOKEN, "9999999999.deadbeef"))


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

class TestSecurityHeaders(_ServerCase):

    def setUp(self):
        self.start(token=None)

    def _check(self, path, headers=None, expect_error=False):
        code, hdrs, _ = self.req(path, headers, expect_error)
        self.assertIn("X-Content-Type-Options", hdrs)
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        return code

    def test_headers_on_page(self):
        self._check("/")

    def test_headers_on_api(self):
        self._check("/api/status")

    def test_headers_on_404(self):
        self._check("/nope", expect_error=True)

    def test_headers_on_401(self):
        self.start_secured = None  # clarity only
        self.stop()
        self.start(token=TOKEN)
        self._check("/api/status", expect_error=True)


# ---------------------------------------------------------------------------
# Stored XSS
# ---------------------------------------------------------------------------

class TestStoredXss(unittest.TestCase):

    def test_client_js_has_no_html_sinks(self):
        for sink in ("innerHTML", "outerHTML", "document.write",
                     "insertAdjacentHTML", "eval("):
            self.assertNotIn(sink, DASHBOARD_JS, f"client JS uses {sink}")
        self.assertNotIn("onclick", DASHBOARD_HTML.lower())

    def test_page_is_static_no_inline_script(self):
        low = DASHBOARD_HTML.lower()
        self.assertNotIn("<script>", low)          # only <script src=...>
        self.assertIn('<script src="/app.js"', low)
        self.assertNotIn("onerror", low)
        self.assertNotIn("javascript:", low)

    def test_server_never_interpolates_peer_data_into_html(self):
        # The page is a constant; peer-controlled strings can only arrive via
        # the JSON API (application/json) and are rendered via textContent.
        self.assertNotIn(XSS_NAME, DASHBOARD_HTML)
        self.assertNotIn(XSS_NAME, DASHBOARD_CSS)
        self.assertNotIn(XSS_NAME, DASHBOARD_JS)

    def test_api_payloads_are_json_content_type(self):
        srv_case = _ServerCase()
        srv_case.start(token=None)
        try:
            for path in ("/api/status", "/api/topology"):
                code, hdrs, body = srv_case.req(path)
                self.assertEqual(code, 200)
                self.assertTrue(
                    hdrs["Content-Type"].startswith("application/json"),
                    hdrs["Content-Type"])
                json.loads(body)  # well-formed JSON, not HTML
        finally:
            srv_case.stop()

    def test_client_uses_textcontent_for_dynamic_fields(self):
        # The row/ACL renderers must go through el()/textContent, not string
        # HTML concatenation.
        self.assertIn("function el(tag,cls,text)", DASHBOARD_JS)
        self.assertIn("e.textContent=String(text)", DASHBOARD_JS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
