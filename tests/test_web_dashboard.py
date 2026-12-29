"""shomescale test suite - console dashboard tests (P6 console contract).

Ported from the legacy dashboard suite. Contract changes honoured here:
  * the private read endpoints /api/status and /api/topology are retired:
    they answer 404 "gone" and point at /api/v1 (Gone means GONE).
  * the console page is a STATIC authenticated shell; every device value
    renders client-side from the /api/v1 JSON API via textContent.
  * auth is unconditional: anonymous visitors get 401 (JSON callers) or
    302 -> /login (browsers), never data.
"""

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_api as api
import shomescale_web as web
from shomescale_store import PeersStore

TOKEN = "dash-t...3456"
PUB = "AAAA" + "A" * 40  # 44-char wg-key shape


class DashboardHarness:
    """Real PeersStore + ApiContext + console server on loopback."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        acls = os.path.join(self.tmp.name, "acls.json")
        with open(acls, "w") as f:
            json.dump({"groups": {}, "isolate": []}, f)
        self.store = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                                acls)
        self.ctx = api.ApiContext(get_store=lambda: self.store,
                                  data_dir=self.tmp.name)
        self.srv = web.make_server(self.store, port=0, host="127.0.0.1",
                                   token=TOKEN, api_ctx=self.ctx)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, cookie=None, accept=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        if cookie:
            headers["Cookie"] = cookie
        if accept:
            headers["Accept"] = accept
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            return resp.status, dict(resp.headers), resp.read().decode(
                errors="replace")
        finally:
            conn.close()

    def login(self):
        code, hdrs, _ = self.req("GET", f"/login?token={TOKEN}")
        assert code == 200, code
        return hdrs["Set-Cookie"].split(";")[0]

    def api(self, method, path, body=None):
        code, _, payload = self.req(method, path, body=body,
                                    cookie=self.cookie)
        try:
            data = json.loads(payload)
        except ValueError:
            data = None
        return code, data, payload


class DashboardCase(unittest.TestCase):

    def setUp(self):
        self.h = DashboardHarness()
        self.h.cookie = self.h.login()
        # two seeded devices replace the legacy MockPeersStore fixture
        ok_a, ra = self.h.store.register("node-a", PUB, "1.1.1.1:51820")
        ok_b, rb = self.h.store.register("node-b", PUB, "2.2.2.2:51820")
        self.assertTrue(ok_a and ok_b)
        self.addCleanup(self.h.close)

    # -- the shell itself ---------------------------------------------------

    def test_console_page_requires_auth(self):
        code, hdrs, _ = self.h.req("GET", "/", accept="text/html")
        self.assertEqual(code, 302)
        self.assertEqual(hdrs.get("Location"), "/login")
        code, _, _ = self.h.req("GET", "/")
        self.assertEqual(code, 401)

    def test_console_html_serves(self):
        code, _, html = self.h.req("GET", "/", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        self.assertIn("shomescale console", html)

    def test_console_has_tabs(self):
        code, _, html = self.h.req("GET", "/", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        for marker in ("Devices", "DNS", "Policy", "Audit", "Tokens",
                       "tab-devices"):
            self.assertIn(marker, html)

    def test_console_has_stats(self):
        code, _, html = self.h.req("GET", "/", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        for marker in ("Total Peers", "Online", "Uptime",
                       "totalPeers", "peerTable"):
            self.assertIn(marker, html)

    def test_console_page_is_static_no_device_data(self):
        # Devices exist in the store, yet the page never embeds them: data
        # can only arrive via the JSON API (stored-XSS defence).
        code, _, html = self.h.req("GET", "/", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        self.assertNotIn("node-a", html)
        self.assertNotIn("1.1.1.1", html)

    def test_appjs_requires_auth(self):
        code, _, _ = self.h.req("GET", "/app.js")
        self.assertEqual(code, 401)
        code, hdrs, js = self.h.req("GET", "/app.js", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        self.assertTrue(hdrs["Content-Type"].startswith(
            "application/javascript"), hdrs["Content-Type"])
        self.assertIn("loadDevices", js)

    def test_login_assets_are_public(self):
        for path, marker in (("/login", "Console token"),
                             ("/login.js", "encodeURIComponent"),
                             ("/style.css", "--bg")):
            code, _, body = self.h.req("GET", path)
            self.assertEqual(code, 200, path)
            self.assertIn(marker, body)

    # -- retired private endpoints -------------------------------------------

    def test_legacy_read_endpoints_are_gone(self):
        for path in ("/api/status", "/api/topology"):
            code, _, body = self.h.req("GET", path, cookie=self.h.cookie)
            self.assertEqual(code, 404, path)
            data = json.loads(body)
            self.assertEqual(data["error"], "gone")
            self.assertIn("/api/v1/devices", data["msg"])

    def test_unknown_path_returns_404(self):
        code, _, _ = self.h.req("GET", "/nonexistent",
                                cookie=self.h.cookie)
        self.assertEqual(code, 404)

    def test_no_private_mutation_paths(self):
        code, _, body = self.h.req("POST", "/approve",
                                   body={}, cookie=self.h.cookie)
        self.assertEqual(code, 405)
        self.assertIn("/api/v1", json.loads(body)["msg"])

    # -- the sanctioned data surface -----------------------------------------

    def test_devices_endpoint_lists_seeded(self):
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        self.assertEqual(data["total"], 2)
        names = sorted(d["name"] for d in data["devices"])
        self.assertEqual(names, ["node-a", "node-b"])

    def test_devices_have_required_fields(self):
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        for dev in data["devices"]:
            for field in ("name", "id", "internal_ip", "online"):
                self.assertIn(field, dev)

    def test_metrics_totals(self):
        code, data, _ = self.h.api("GET", "/api/v1/metrics")
        self.assertEqual(code, 200)
        self.assertEqual(data["peers"]["total"], 2)

    def test_device_view_carries_no_key_material(self):
        code, _, payload = self.h.req("GET", "/api/v1/devices",
                                      cookie=self.h.cookie)
        self.assertEqual(code, 200)
        low = payload.lower()
        for needle in ("privkey", "private_key", "psk", '"pubkey"'):
            self.assertNotIn(needle, low)


if __name__ == "__main__":
    unittest.main(verbosity=2)
