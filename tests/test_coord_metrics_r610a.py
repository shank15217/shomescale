"""R6.10a — coordinator metrics + health object (L0/L1).

L0: family registry is a stable, documented contract; the collector is
pure and defensive. L1: real HTTP scrape surface with the restart
semantics — fresh 200, starting 503+Retry-After, last-known+staleness
marker after the store goes away, and a slow audit verify can never
stall a scrape.
"""

import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request

import shomescale_coord_metrics as cm
import shomescale_health
import shomescale_metrics as sm

COORD_FAMILIES = {
    "shomescale_coord_netmap_nodes",
    "shomescale_coord_known_nodes",
    "shomescale_coord_connected_nodes",
    "shomescale_coord_key_earliest_expiry_seconds",
    "shomescale_coord_keys_expiring",
    "shomescale_coord_pending_registrations",
    "shomescale_coord_pending_route_approvals",
    "shomescale_coord_lease_allocations",
    "shomescale_coord_audit_chain_length",
    "shomescale_coord_audit_chain_valid",
    "shomescale_coord_audit_last_verify_timestamp",
    "shomescale_coord_health_messages",
    "shomescale_coord_scrape_stale",
    "shomescale_coord_scrape_age_seconds",
    "shomescale_coord_scrapes_total",
}

DOCS = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                    "docs", "METRICS.md")


class FakeStore:
    def __init__(self, peers=None):
        self.peers = peers or {}


def sample_peers(now):
    return {
        "active1": {"online": True, "internal_ip": "100.64.0.5",
                    "key_expires_at": now + 3600,
                    "advertised_routes": [
                        {"prefix": "10.1.0.0/24", "approved": False},
                        {"prefix": "10.2.0.0/24", "approved": True}]},
        "active2": {"online": False, "internal_ip": "100.64.0.6",
                    "key_expires_at": now + 40 * 86400},
        "pending1": {"pending_approval": True, "internal_ip": "100.64.0.7"},
        "revoked1": {"revoked": True, "internal_ip": "100.64.0.8"},
        "noexp": {"online": True},
    }


# ---------------------------------------------------------------------------
# L0: contract + collector
# ---------------------------------------------------------------------------

class TestFamilyContract(unittest.TestCase):
    def test_families_registered_and_typed(self):
        for name in COORD_FAMILIES:
            self.assertIn(name, sm.FAMILIES, name)
            mtype, help_text, _labels = sm.FAMILIES[name]
            self.assertIn(mtype, ("gauge", "counter"))
            self.assertTrue(help_text.strip())

    def test_stable_name_set_pinned(self):
        """A rename/removal is a breaking change: pin the exact set."""
        actual = {n for n in sm.FAMILIES if n.startswith("shomescale_coord_")}
        self.assertEqual(actual, COORD_FAMILIES)

    def test_every_family_documented(self):
        with open(DOCS, encoding="utf-8") as f:
            docs = f.read()
        for name in COORD_FAMILIES:
            self.assertIn(name, docs, f"{name} missing from METRICS.md")

    def test_closed_label_sets_enforced(self):
        reg = sm.MetricsRegistry()
        with self.assertRaises(sm.MetricError):
            reg.set("shomescale_coord_keys_expiring", 1, {"window": "5m"})
        with self.assertRaises(sm.MetricError):
            reg.set("shomescale_coord_lease_allocations", 1,
                    {"kind": "mac_address"})
        with self.assertRaises(sm.MetricError):
            reg.inc("shomescale_coord_scrapes_total", {"result": "oops"})
        # valid members work
        reg.set("shomescale_coord_keys_expiring", 1, {"window": "24h"})
        reg.set("shomescale_coord_lease_allocations", 1, {"kind": "writer_ha"})


class TestCollector(unittest.TestCase):
    def test_counts_from_store(self):
        now = 1_000_000.0
        reg = sm.MetricsRegistry()
        cm.collect_coord_gauges(reg, FakeStore(sample_peers(now)), now=now)
        snap = reg.snapshot()
        self.assertEqual(
            snap["shomescale_coord_netmap_nodes"]["-"], 3)  # noexp too
        self.assertEqual(snap["shomescale_coord_known_nodes"]["-"], 4)
        self.assertEqual(snap["shomescale_coord_connected_nodes"]["-"], 2)
        self.assertEqual(
            snap["shomescale_coord_pending_registrations"]["-"], 1)
        self.assertEqual(
            snap["shomescale_coord_pending_route_approvals"]["-"], 1)
        self.assertEqual(
            snap["shomescale_coord_key_earliest_expiry_seconds"]["-"], 3600)
        exp = snap["shomescale_coord_keys_expiring"]
        self.assertEqual(exp['window="24h"'], 1)
        self.assertEqual(exp['window="7d"'], 1)
        self.assertEqual(exp['window="30d"'], 1)  # 40d is NOT within 30d
        self.assertEqual(
            snap["shomescale_coord_lease_allocations"]['kind="ip_address"'],
            3)  # revoked keeps no count; pending does allocate

    def test_defensive_never_raises(self):
        class Boom:
            @property
            def peers(self):
                raise RuntimeError("store exploded")

        reg = sm.MetricsRegistry()
        cm.collect_coord_gauges(reg, Boom())  # must not raise
        cm.collect_coord_gauges(reg, None)  # partially-init store

    def test_csv_store_shape_route_queue(self):
        reg = sm.MetricsRegistry()
        store = FakeStore({"a": {"advertised_routes": "10.0.0.0/24, 10.1.0.0/24",
                                 "approved_routes": "10.0.0.0/24"}})
        cm.collect_coord_gauges(reg, store, now=time.time())
        self.assertEqual(
            reg.snapshot()["shomescale_coord_pending_route_approvals"]["-"],
            1)

    def test_health_gauge_matches_messages(self):
        reg = sm.MetricsRegistry()
        health = shomescale_health.HealthRegistry()
        svc = cm.CoordinatorMetricsService(
            reg, lambda: FakeStore(sample_peers(time.time())),
            health=health)
        svc.collect()
        counts = health.count_by_type()
        snap = reg.snapshot().get("shomescale_coord_health_messages", {})
        for code, n in counts.items():
            self.assertEqual(snap.get(f'type="{code}"'), n)


# ---------------------------------------------------------------------------
# L1: HTTP scrape semantics
# ---------------------------------------------------------------------------

def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


class ScrapeCase(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore(sample_peers(time.time()))
        self.service = cm.CoordinatorMetricsService(
            sm.MetricsRegistry(), lambda: self.store)
        self.httpd = cm.CoordinatorMetricsHTTPServer(self.service)
        self.httpd.serve_in_thread()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestScrapeSemantics(ScrapeCase):
    def test_fresh_scrape_200(self):
        status, body, headers = _get(self.base + "/metrics")
        self.assertEqual(status, 200)
        self.assertIn("text/plain", headers["Content-Type"])
        self.assertIn("shomescale_coord_netmap_nodes 3", body)
        self.assertIn("shomescale_coord_scrape_stale 0", body)

    def test_starting_503_with_retry_after(self):
        svc = cm.CoordinatorMetricsService(
            sm.MetricsRegistry(), lambda: None)
        httpd = cm.CoordinatorMetricsHTTPServer(svc)
        httpd.serve_in_thread()
        try:
            status, body, headers = _get(
                f"http://127.0.0.1:{httpd.server_address[1]}/metrics")
            self.assertEqual(status, 503)
            self.assertEqual(headers.get("Retry-After"), "5")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_store_goes_away_last_known_plus_stale(self):
        ok = threading.Event()

        def getter():
            if ok.is_set():
                raise RuntimeError("coordinator restarting")
            return self.store

        svc = cm.CoordinatorMetricsService(sm.MetricsRegistry(), getter)
        httpd = cm.CoordinatorMetricsHTTPServer(svc)
        httpd.serve_in_thread()
        try:
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            status, body, _ = _get(base + "/metrics")
            self.assertEqual(status, 200)
            self.assertIn("shomescale_coord_netmap_nodes 3", body)
            ok.set()
            status, body, _ = _get(base + "/metrics")
            # never errors: 200 with last-known + explicit staleness
            self.assertEqual(status, 200)
            self.assertIn("shomescale_coord_scrape_stale 1", body)
            self.assertIn("shomescale_coord_netmap_nodes 3", body)
            self.assertRegex(body,
                             r"shomescale_coord_scrape_age_seconds \d+")
            self.assertIn("shomescale_coord_scrapes_total{"
                          "result=\"stale\"}", body)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_slow_audit_verify_cannot_stall_scrape(self):
        class SlowAudit:
            def head(self):
                return 42, "h" * 64

            def verify(self):
                time.sleep(1.5)
                raise AssertionError("unreachable in test window")

        svc = cm.CoordinatorMetricsService(
            sm.MetricsRegistry(), lambda: self.store, audit=SlowAudit())
        httpd = cm.CoordinatorMetricsHTTPServer(svc)
        httpd.serve_in_thread()
        try:
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            t0 = time.monotonic()
            status, body, _ = _get(base + "/metrics")
            elapsed = time.monotonic() - t0
            self.assertEqual(status, 200)
            self.assertLess(elapsed, 0.5,
                            "scrape must not run verify inline")
            self.assertIn("shomescale_coord_audit_chain_length 41", body)
            self.assertIn("shomescale_coord_audit_last_verify_timestamp 0",
                          body)  # never verified yet
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_healthz_object_closed_codes(self):
        status, body, headers = _get(self.base + "/healthz")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["Content-Type"])
        doc = json.loads(body)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(doc["messages"], [])
        # store down -> health message on BOTH surfaces (gauge == messages)
        _get(self.base + "/metrics")  # latch a fresh baseline first
        self.service.store_getter = lambda: (_ for _ in ()).throw(
            RuntimeError("coordinator restarting"))
        _get(self.base + "/metrics")
        doc = json.loads(_get(self.base + "/healthz")[1])
        self.assertEqual(doc["status"], "error")
        self.assertEqual([m["code"] for m in doc["messages"]],
                         ["store_unavailable"])
        _status, metrics_body, _h = _get(self.base + "/metrics")
        self.assertIn('shomescale_coord_health_messages{type='
                      '"store_unavailable"} 1', metrics_body)

    def test_bind_guard_refuses_public(self):
        with self.assertRaises(ValueError):
            cm.CoordinatorMetricsHTTPServer(self.service, host="0.0.0.0")
        with self.assertRaises(ValueError):
            cm.CoordinatorMetricsHTTPServer(self.service, host="8.8.8.8")
        # loopback and CGNAT-reserved are allowed
        h = cm.CoordinatorMetricsHTTPServer(self.service)
        h.server_close()


if __name__ == "__main__":
    unittest.main()
