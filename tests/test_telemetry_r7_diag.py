"""R7-T3: "why is this pair relayed?" diagnostics surface.

Covers the three contracts of the card:

  * ANSWER: build_diagnostics() turns the R7-T1 telemetry fields (paths /
    netcheck self-reports) into a verdict, per-peer reasons, a NAT/netcheck
    summary and last-update ages — old clients that report nothing render
    as "unknown", never as an error.
  * AUTHZ + SECRETS: GET /api/v1/diagnostics and
    GET /api/v1/devices/{id}/diagnostics sit behind devices:read like every
    other status surface; the anonymous sweep of test_console_p6 picks them
    up automatically from ROUTES, and here we additionally prove the
    diagnostics payloads NEVER carry key material — not even for a caller
    holding the devices:keys scope.
  * CONSOLE: the P6 page ships an accessible Diagnostics tab (captioned
    table, scope=col headers, aria-live detail region) and its renderer is
    textContent-only (no innerHTML sink), so hostile telemetry strings can
    only ever render as text.
"""

import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_api as api

from test_console_p6 import PUB, ConsoleCase

NETCHECK_SYM = {"udp": True, "udp_blocked": False, "ipv6_supported": False,
                "mapping_varies_by_dest": True, "hairpin": False,
                "ipv4": "203.0.113.9:41000", "ipv6": None,
                "port_mapping": "none", "nat_type": "symmetric",
                "port_mapping_endpoint": None}


def _view(**over):
    """_device_public-shaped view with sane no-telemetry defaults."""
    view = {"id": "u-1", "name": "alice", "online": True, "revoked": False,
            "paths": {}, "paths_updated": 0, "netcheck": None,
            "netcheck_updated": 0, "observed_endpoint": None,
            "observed_last_seen": 0, "last_seen": 0}
    view.update(over)
    return view


def _snapshot(state, fails=0, cooldown=0.0, endpoint=None, hs_age=None):
    return {"state": state, "aim": state, "aim_endpoint": endpoint,
            "ladder": ["DIRECT_LAN", "DIRECT_WAN", "DERP_RELAY"],
            "fails": fails, "cooldown": cooldown,
            "evidence": {"tier": state, "assumed": False,
                         "last_handshake_age": hs_age, "rx_bytes": 123,
                         "endpoint": endpoint,
                         "consecutive_failures": fails},
            "last_transition": 1000.0}


def _walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, val in obj.items():
            yield str(key)
            yield from _walk_strings(val)
    elif isinstance(obj, (list, tuple)):
        for val in obj:
            yield from _walk_strings(val)


class TestBuildDiagnostics(unittest.TestCase):
    NOW = 10_000.0

    def _build(self, view):
        return api.build_diagnostics(view, now=self.NOW)

    def test_old_client_is_unknown_not_error(self):
        diag = self._build(_view())
        self.assertEqual(diag["verdict"], "unknown")
        self.assertEqual(diag["telemetry"], "absent")
        self.assertEqual(diag["peers"], [])
        self.assertEqual(diag["peers_reported"], 0)
        self.assertIsNone(diag["ages"]["paths"])
        self.assertIsNone(diag["ages"]["netcheck"])
        # every NAT field reads as unknown (None), nothing crashes
        for key, value in diag["nat"].items():
            self.assertIsNone(value, key)
        json.dumps(diag)  # must be JSON-serialisable as-is

    def test_missing_t1_keys_entirely_still_builds(self):
        # A control plane older than R7-T1 cannot produce these fields at
        # all; diagnostics must degrade to unknown, not KeyError.
        diag = self._build({"id": "u-9", "name": "ghosty"})
        self.assertEqual(diag["verdict"], "unknown")
        self.assertEqual(diag["telemetry"], "absent")

    def test_relayed_peer_with_symmetric_nat_explains_itself(self):
        diag = self._build(_view(
            paths={"bob": _snapshot("DERP_RELAY", fails=4, cooldown=55,
                                    endpoint="100.64.0.7:51820")},
            paths_updated=self.NOW - 30,
            netcheck=dict(NETCHECK_SYM), netcheck_updated=self.NOW - 60))
        self.assertEqual(diag["verdict"], "relay")
        self.assertEqual(diag["telemetry"], "full")
        self.assertEqual(diag["peers_relayed"], 1)
        peer = diag["peers"][0]
        self.assertTrue(peer["relay_in_use"])
        self.assertEqual(peer["state"], "DERP_RELAY")
        blob = " ".join(peer["reasons"]).lower()
        self.assertIn("mapping varies by destination", blob)
        self.assertIn("symmetric", blob)
        self.assertIn("hairpin", blob)
        self.assertIn("4 consecutive", blob)
        self.assertIn("cooldown", blob)
        self.assertEqual(diag["ages"]["paths"], 30.0)
        self.assertEqual(diag["ages"]["netcheck"], 60.0)

    def test_direct_peer_has_no_reasons(self):
        diag = self._build(_view(
            paths={"bob": _snapshot("DIRECT_WAN", endpoint="1.2.3.4:51820")},
            paths_updated=self.NOW, netcheck=dict(NETCHECK_SYM),
            netcheck_updated=self.NOW))
        self.assertEqual(diag["verdict"], "direct")
        self.assertEqual(diag["peers_relayed"], 0)
        self.assertEqual(diag["peers"][0]["reasons"], [])

    def test_blocked_and_unknown_peers_counted(self):
        diag = self._build(_view(paths={
            "bob": _snapshot("BLOCKED"),
            "legacy": {"state": "weird-old-value"},
            "carol": _snapshot("DIRECT_LAN")},
            paths_updated=self.NOW, netcheck=dict(NETCHECK_SYM),
            netcheck_updated=self.NOW))
        self.assertEqual(diag["verdict"], "blocked")
        self.assertEqual(diag["peers_unknown"], 1)
        blocked = next(p for p in diag["peers"] if p["peer"] == "bob")
        self.assertIn("BLOCKED", " ".join(blocked["reasons"]))
        legacy = next(p for p in diag["peers"] if p["peer"] == "legacy")
        self.assertEqual(legacy["verdict"], "unknown")
        blob = " ".join(legacy["reasons"])
        self.assertIn("not a known rung", blob)
        self.assertIn("weird-old-value", blob)

    def test_partial_telemetry_flagged(self):
        diag = self._build(_view(paths={"bob": _snapshot("DERP_RELAY")},
                                 paths_updated=self.NOW))
        self.assertEqual(diag["telemetry"], "partial")
        diag2 = self._build(_view(netcheck=dict(NETCHECK_SYM),
                                  netcheck_updated=self.NOW))
        self.assertEqual(diag2["telemetry"], "partial")

    def test_hostile_telemetry_degrades_to_none(self):
        evil = {
            "peername": {"state": "x" * 500, "aim": "a\r\nb",
                         "ladder": "not-a-list",
                         "fails": True, "cooldown": "55",
                         "last_transition": [1, 2],
                         "evidence": {"nested": {"deep": 1},
                                      "long": "y" * 300,
                                      "ok": 5,
                                      "crlf": "a\r\nb"}},
        }
        diag = self._build(_view(paths=evil, paths_updated="not-a-number",
                                 netcheck={"nat_type": "z" * 300,
                                           "hairpin": "yes"}))
        self.assertEqual(diag["verdict"], "unknown")  # evil state dropped
        peer = diag["peers"][0]
        self.assertIsNone(peer["state"])
        self.assertEqual(peer["ladder"], [])
        self.assertIsNone(peer["fails"])       # bool is not a number here
        self.assertIsNone(peer["cooldown"])
        self.assertEqual(peer["evidence"], {"ok": 5})
        self.assertIsNone(diag["nat"]["nat_type"])
        self.assertIsNone(diag["nat"]["hairpin"])
        self.assertIsNone(diag["ages"]["paths"])  # non-numeric ts -> never
        json.dumps(diag)

    def test_no_key_material_ever_in_output(self):
        diag = self._build(_view(
            paths={"bob": _snapshot("DERP_RELAY")},
            paths_updated=self.NOW))
        for text in _walk_strings(diag):
            for banned in ("privkey", "-----BEGIN", "seed"):
                self.assertNotIn(banned, text)

    def test_xss_shaped_peer_name_survives_as_data(self):
        evil_name = "<img src=x onerror=alert(1)>"
        diag = self._build(_view(
            paths={evil_name: _snapshot("PEER_RELAY")},
            paths_updated=self.NOW))
        # The name comes back as inert data; escaping is the console's job
        # (its renderer is textContent-only — asserted below).
        self.assertEqual(diag["peers"][0]["peer"], evil_name[:64])
        json.loads(json.dumps(diag))  # round-trips as valid JSON data


class TestDiagnosticsApi(ConsoleCase):
    """Authed console-session access to the two read-only routes."""

    def setUp(self):
        super().setUp()
        store = self.h.store
        ok, resp = store.register("alice", PUB, "1.2.3.4:51820")
        assert ok, resp
        self.uid = resp["uuid"]
        ok2, resp2 = store.register("legacy", "BBBB" + "B" * 40,
                                    "5.6.7.8:51820")
        assert ok2, resp2
        self.legacy_uid = resp2["uuid"]
        now = time.time()
        store.record_path(self.uid, {
            "bob": _snapshot("DERP_RELAY", fails=3, cooldown=20)})
        store.record_netcheck(self.uid, dict(NETCHECK_SYM))
        self.now = now

    def _get(self, path):
        code, data, raw = self.h.api("GET", path)
        return code, data, raw

    def test_overview_lists_devices_relayed_first(self):
        code, data, _ = self._get("/api/v1/diagnostics")
        self.assertEqual(code, 200)
        self.assertEqual(data["total"], 2)
        rows = {r["name"]: r for r in data["devices"]}
        self.assertEqual(rows["alice"]["verdict"], "relay")
        self.assertEqual(rows["alice"]["nat_type"], "symmetric")
        self.assertEqual(rows["legacy"]["verdict"], "unknown")
        self.assertEqual(rows["legacy"]["telemetry"], "absent")
        # sorted: relayed device before the unknown one
        self.assertEqual(data["devices"][0]["name"], "alice")
        self.assertLessEqual(data["devices"][0]["ages"]["paths"], 5.0)
        self.assertIsNone(data["devices"][1]["ages"]["paths"])

    def test_overview_filters_and_paging(self):
        code, data, _ = self._get("/api/v1/diagnostics?verdict=relay")
        self.assertEqual(code, 200)
        self.assertEqual([d["name"] for d in data["devices"]], ["alice"])
        code, data, _ = self._get("/api/v1/diagnostics?q=legacy")
        self.assertEqual([d["name"] for d in data["devices"]], ["legacy"])
        code, data, _ = self._get("/api/v1/diagnostics?limit=1&offset=1")
        self.assertEqual(len(data["devices"]), 1)
        self.assertEqual(data["total"], 2)

    def test_detail_by_uuid_and_by_name(self):
        for ident in (self.uid, "alice"):
            code, data, _ = self._get(
                f"/api/v1/devices/{ident}/diagnostics")
            self.assertEqual(code, 200, ident)
            self.assertEqual(data["verdict"], "relay")
            reasons = " ".join(data["peers"][0]["reasons"]).lower()
            self.assertIn("3 consecutive", reasons)
            self.assertEqual(data["nat"]["mapping_varies_by_dest"], True)

    def test_detail_legacy_client_is_clean_unknown(self):
        code, data, _ = self._get(
            f"/api/v1/devices/{self.legacy_uid}/diagnostics")
        self.assertEqual(code, 200)
        self.assertEqual(data["verdict"], "unknown")
        self.assertEqual(data["telemetry"], "absent")
        self.assertEqual(data["peers"], [])
        self.assertIsNone(data["nat"]["nat_type"])

    def test_detail_unknown_device_404(self):
        code, data, _ = self._get("/api/v1/devices/ghost/diagnostics")
        self.assertEqual(code, 404)

    def test_routes_reject_routes_without_scope(self):
        # devices:read is required — a logs-only token must be refused.
        _, secret = self.h.ctx.tokens.create("logs-only", ["logs:read"], 7)
        code, _, _ = self.h.req("GET", "/api/v1/diagnostics",
                                bearer=secret)
        self.assertEqual(code, 403)
        code, _, _ = self.h.req(
            "GET", f"/api/v1/devices/{self.uid}/diagnostics",
            bearer=secret)
        self.assertEqual(code, 403)

    def test_no_key_material_even_with_keys_scope(self):
        _, secret = self.h.ctx.tokens.create(
            "keys-scope", ["devices:read", "devices:keys"], 7)
        for path in ("/api/v1/diagnostics",
                     f"/api/v1/devices/{self.uid}/diagnostics"):
            code, _, raw = self.h.req("GET", path, bearer=secret)
            self.assertEqual(code, 200, path)
            self.assertNotIn("pubkey", raw)
            self.assertNotIn("privkey", raw)

    def test_overview_is_read_only_no_audit_entries(self):
        code, _, _ = self.h.api("GET", "/api/v1/diagnostics")
        self.assertEqual(code, 200)
        code, data, _ = self.h.api("GET", "/api/audit?limit=50")
        if code == 200:
            events = data.get("events") or []
            self.assertFalse([e for e in events
                              if "diagnostics" in str(e.get("action", ""))])


class TestConsoleSurface(ConsoleCase):
    def _console_page(self):
        code, hdrs, body = self.h.req("GET", "/", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        return body

    def test_diagnostics_tab_markup_is_accessible(self):
        page = self._console_page()
        self.assertIn('data-tab="diag"', page)
        self.assertIn('id="tab-diag"', page)
        self.assertIn('aria-label="Relay diagnostics"', page)
        self.assertIn('aria-live="polite"', page)
        self.assertIn('role="status"', page)
        self.assertIn("<caption", page)
        self.assertIn('scope="col"', page)
        self.assertIn("Why is this pair relayed?", page)

    def test_no_new_inline_handlers_in_console_html(self):
        page = self._console_page()
        self.assertNotIn("onclick", page)
        self.assertNotIn("onerror", page)
        # CSP serves /app.js from 'self'; the page must stay single-bundle
        self.assertEqual(page.count("<script"), 1)

    def test_app_js_renders_diagnostics_without_html_sinks(self):
        code, _, js = self.h.req("GET", "/app.js", cookie=self.h.cookie)
        self.assertEqual(code, 200)
        self.assertIn("renderDiagDetail", js)
        self.assertIn("/api/v1/diagnostics", js)
        self.assertIn("/diagnostics", js)
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                     "document.write"):
            self.assertNotIn(sink, js)
        self.assertIn("aria-label','Show relay diagnostics for ", js)

    def test_anonymous_never_sees_diagnostics_data(self):
        for path in ("/api/v1/diagnostics",
                     "/api/v1/devices/ghost/diagnostics"):
            code, hdrs, body = self.h.req("GET", path)
            self.assertIn(code, (401, 302), path)
            self.assertNotIn("verdict", body)
        code, _, body = self.h.req("GET", "/app.js")
        self.assertIn(code, (401, 302))


if __name__ == "__main__":
    unittest.main()
