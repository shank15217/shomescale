"""P2-11: dashboard /login must be throttled per source address.

A dashboard exposed with --web-allow-public must not be brute-forceable
forever: after LOGIN_MAX_FAILS wrong tokens inside the window the server
answers 429 (token not even compared) and recovers when the window
drains. A successful login DECAYS (prunes out-of-window stamps) but
never clears the source's history - F-3 invariant, see THREAT_MODEL.
"""

import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_web
from shomescale_web import make_server, LOGIN_MAX_FAILS

TOKEN = "test-token-abc123"


class StubStore:
    def get_status(self):
        return {"peers": []}

    def get_topology(self):
        return {"nodes": [], "edges": []}


class LoginThrottleCase(unittest.TestCase):
    def setUp(self):
        self.srv = make_server(StubStore(), port=0, host="127.0.0.1",
                               token=TOKEN)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    @property
    def limiter(self):
        return self.srv.RequestHandlerClass.login_limiter

    def req(self, path):
        url = f"http://127.0.0.1:{self.port}{path}"
        try:
            resp = urllib.request.urlopen(url, timeout=5)
            return resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers)

    def test_wrong_tokens_401_then_429_lockout(self):
        for i in range(LOGIN_MAX_FAILS):
            code, _ = self.req("/login?token=wrong")
            self.assertEqual(code, 401, f"attempt {i + 1}")
        # Over the limit: even the CORRECT token is refused without
        # comparison - the point of the throttle.
        code, hdrs = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 429)
        self.assertIn("Retry-After", hdrs)

    def test_lockout_expires_with_window(self):
        for _ in range(LOGIN_MAX_FAILS):
            self.req("/login?token=wrong")
        self.assertEqual(self.req("/login?token=wrong")[0], 429)
        # Age the recorded failures past the window (same as waiting).
        for stamps in self.limiter.fails.values():
            stamps[:] = [time.time() - shomescale_web.LOGIN_WINDOW_SECONDS - 1]
        code, _ = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)

    def test_success_does_not_launder_failure_history(self):
        # F-3 invariant (THREAT_MODEL): a successful login DECAYS the
        # bucket (prunes only out-of-window stamps); recent failures
        # SURVIVE, so a co-located legit admin cannot hand an attacker a
        # fresh guessing budget.
        for _ in range(LOGIN_MAX_FAILS - 1):
            self.req("/login?token=wrong")
        code, _ = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)
        # In-window failures survived the success: ONE more wrong token
        # crosses the limit and the very next attempt is a 429.
        self.assertEqual(self.req("/login?token=wrong")[0], 401)
        self.assertEqual(self.req("/login?token=wrong")[0], 429)

    def test_success_prunes_stale_failures(self):
        # decay() half of the semantics: out-of-window stamps ARE pruned
        # on success, so a source with an aged-out history is not
        # permanently handicapped.
        for _ in range(LOGIN_MAX_FAILS - 1):
            self.req("/login?token=wrong")
        for stamps in self.limiter.fails.values():
            stamps[:] = [time.time() - shomescale_web.LOGIN_WINDOW_SECONDS - 1]
        code, _ = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)
        self.assertEqual(self.limiter.fails.get("127.0.0.1"), None)

    def test_good_login_works_within_budget(self):
        # Positive control: a single wrong attempt never trips the gate.
        self.req("/login?token=wrong")
        code, hdrs = self.req(f"/login?token={TOKEN}")
        self.assertEqual(code, 200)
        self.assertIn("Set-Cookie", hdrs)


if __name__ == "__main__":
    unittest.main()
