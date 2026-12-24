"""shomescale test suite - console security tests (P6 contract).

Covers the review findings re-verified against the P6 authenticated
console:
  * tokenless console refused at construction (P6: auth is unconditional)
  * public bind without explicit opt-in refused; public bind without TLS
    refused
  * unauthorized access to API / shell / assets when auth is on
  * login cookie flags and forged/expired session rejection
  * security headers on all responses
  * stored-XSS: no innerHTML sink in the client bundles, static pages
    never embed peer-controlled data
"""

import http.client
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_web
from shomescale_web import (
    CONSOLE_CSS,
    CONSOLE_HTML,
    CONSOLE_JS,
    COOKIE_NAME,
    LOGIN_HTML,
    LOGIN_JS,
    SESSION_TTL_SECONDS,
    is_loopback,
    make_server,
    make_session_cookie,
    session_cookie_valid,
)

TOKEN = "test-token-a1b2c3d4e5f6"
XSS_NAME = '<img src=x onerror="alert(\'xss\')">'
XSS_ENDPOINT = '"><script>alert(1)</script>'


class _ServerCase(unittest.TestCase):
    """Helper: start a real console server on loopback, random port."""

    def start(self, token=TOKEN):
        self.srv = make_server(None, port=0, host="127.0.0.1", token=token)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, dict(resp.headers), resp.read().decode(
                errors="replace")
        finally:
            conn.close()

    def login(self):
        code, hdrs, _ = self.req(f"/login?token={TOKEN}")
        assert code == 200, code
        return hdrs["Set-Cookie"].split(";")[0]


# ---------------------------------------------------------------------------
# Bind / construction policy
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

    def test_tokenless_console_refused(self):
        # P6 rule replacing the legacy "loopback without token is open":
        # a console without a token cannot even be constructed.
        with self.assertRaises(ValueError):
            make_server(None, port=0, host="127.0.0.1")

    def test_public_bind_refused_without_flag(self):
        with self.assertRaises(ValueError):
            make_server(None, port=0, host="0.0.0.0", token=TOKEN)

    def test_public_bind_refused_without_tls(self):
        with self.assertRaises(ValueError):
            make_server(None, port=0, host="0.0.0.0", token=TOKEN,
                        allow_public=True)

    def test_loopback_needs_no_flag(self):
        srv = make_server(None, port=0, host="127.0.0.1", token=TOKEN)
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

    def setUp(self):
        self.start()

    def test_api_requires_auth(self):
        for path in ("/api/v1/devices", "/api/v1/logs"):
            code, hdrs, _ = self.req(path)
            self.assertEqual(code, 401, path)
            self.assertIn("WWW-Authenticate", hdrs)

    def test_shell_and_assets_require_auth(self):
        for path in ("/", "/app.js"):
            code, _, body = self.req(path)
            self.assertEqual(code, 401, path)
            self.assertNotIn("<h1>shomescale console</h1>", body)

    def test_login_page_is_public(self):
        code, hdrs, body = self.req("/login")
        self.assertEqual(code, 200)
        self.assertIn("Console token", body)
        self.assertTrue(hdrs["Content-Type"].startswith("text/html"))

    def test_login_wrong_token_no_cookie(self):
        code, hdrs, _ = self.req("/login?token=***")
        self.assertEqual(code, 401)
        self.assertNotIn("Set-Cookie", hdrs)

    def test_login_sets_hardened_cookie(self):
        code, hdrs, _ = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)
        cookie = hdrs["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/", cookie)
        self.assertIn(f"Max-Age={SESSION_TTL_SECONDS}", cookie)
        # Cookie value works on subsequent API calls
        value = cookie.split(";")[0]
        code2, _, _ = self.req("/app.js", headers={"Cookie": value})
        self.assertEqual(code2, 200)

    def test_bearer_token_grants_console_asset_access(self):
        # Dashboard-token Bearer authenticates the console shell/assets.
        code, _, js = self.req("/app.js",
                               headers={"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(code, 200)
        self.assertIn("function el(", js)

    def test_wrong_bearer_token_rejected(self):
        code, _, _ = self.req(
            "/app.js",
            headers={"Authorization": "***"},
        )
        self.assertEqual(code, 401)

    def test_forged_cookie_rejected(self):
        exp = int(time.time()) + SESSION_TTL_SECONDS
        forged = f"{exp}.{'0' * 64}"
        code, _, _ = self.req("/api/v1/devices",
                              headers={"Cookie": f"{COOKIE_NAME}={forged}"})
        self.assertEqual(code, 401)

    def test_expired_cookie_rejected(self):
        # A cookie signed with the right algorithm but a past expiry.
        past = int(time.time()) - 10
        mac = shomescale_web._session_mac(TOKEN, past)
        code, _, _ = self.req(
            "/api/v1/devices",
            headers={"Cookie": f"{COOKIE_NAME}={past}.{mac}"})
        self.assertEqual(code, 401)

    def test_non_ascii_credentials_rejected_not_crash(self):
        # compare_digest rejects non-ASCII str; handler must 401 cleanly.
        code, _, _ = self.req("/login?token=token-with-%C3%A9%C3%A8")
        self.assertEqual(code, 401)
        code, _, _ = self.req("/app.js",
                              headers={"Authorization": "***"})
        self.assertEqual(code, 401)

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
        self.start()

    def _check(self, path, headers=None):
        code, hdrs, _ = self.req(path, headers)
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

    def test_headers_on_login_page(self):
        self._check("/login")

    def test_headers_on_console_page(self):
        self.assertEqual(self._check("/", {"Cookie": self.login()}), 200)

    def test_headers_on_404(self):
        self.assertEqual(self._check("/nope", {"Cookie": self.login()}), 404)

    def test_headers_on_401(self):
        self.assertEqual(self._check("/api/v1/devices"), 401)


# ---------------------------------------------------------------------------
# Stored XSS
# ---------------------------------------------------------------------------

class TestStoredXss(unittest.TestCase):

    def test_client_js_has_no_html_sinks(self):
        for bundle in (CONSOLE_JS, LOGIN_JS):
            for sink in ("innerHTML", "outerHTML", "document.write",
                         "insertAdjacentHTML", "eval("):
                self.assertNotIn(sink, bundle, f"client JS uses {sink}")

    def test_pages_have_no_inline_handlers_or_scripts(self):
        for page in (CONSOLE_HTML, LOGIN_HTML):
            low = page.lower()
            self.assertNotIn("<script>", low)      # only <script src=...>
            self.assertNotIn("onclick", low)
            self.assertNotIn("onerror", low)
            self.assertNotIn("javascript:", low)
        self.assertIn('<script src="/app.js"', CONSOLE_HTML.lower())
        self.assertIn('<script src="/login.js"', LOGIN_HTML.lower())

    def test_server_never_interpolates_peer_data_into_markup(self):
        # The shells are constants; peer-controlled strings can only
        # arrive via the JSON API and are rendered via textContent.
        for blob in (CONSOLE_HTML, CONSOLE_CSS, CONSOLE_JS,
                     LOGIN_HTML, LOGIN_JS):
            self.assertNotIn(XSS_NAME, blob)
            self.assertNotIn(XSS_ENDPOINT, blob)

    def test_client_uses_textcontent_for_dynamic_fields(self):
        # The row/audit/token renderers must go through el()/textContent,
        # not string HTML concatenation.
        self.assertIn("function el(tag,cls,text)", CONSOLE_JS)
        self.assertIn("e.textContent=String(text)", CONSOLE_JS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
