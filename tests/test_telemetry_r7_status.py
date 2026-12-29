"""R7-T1: client self-reports (paths / netcheck) reach control surfaces.

record_path / record_netcheck already STORED the sanitized reports;
nothing READ them. This card exposes them, unchanged and without new
secrets, through:

  * PeersStore.get_status()           (dashboard + admin wire source)
  * admin action get_status           (SCOPE_STATUS_READ wire)
  * API /api/v1/devices + /devices/{id} (console / API consumers)

Invariant preserved (R1 D6): the reports stay OUT of get_peers() and
the netmap — these are separate serializers, asserted below.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_auth as auth
from shomescale_store import PeersStore

from test_console_p6 import ConsoleHarness

PUB = "AAAA" + "A" * 40

# Snapshot-shaped (client_path.state_snapshot): the store boundary now
# whitelists evidence as a scalar DICT (t_ddcb6284 PG parity), so the
# old bare-string evidence would be dropped — use the real shape.
PATHS = {"bob": {"state": "relayed", "evidence": {"reason": "no-hairpin"}},
         "carol": {"state": "direct", "evidence": {"reason": "spliced"}}}

NETCHECK = {"udp": True, "udp_blocked": False, "ipv6_supported": False,
            "mapping_varies_by_dest": True, "hairpin": None,
            "ipv4": "203.0.113.9:41000", "ipv6": None,
            "port_mapping": "pcp", "nat_type": "edm",
            "port_mapping_endpoint": "203.0.113.7:51821"}


def _store(tmp):
    return PeersStore(os.path.join(tmp, "peers.json"), None)


class TestStoreStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = _store(self.tmp.name)
        ok, resp = self.store.register("alice", PUB, "1.2.3.4:51820")
        self.assertTrue(ok, resp)
        self.uid = resp["uuid"]

    def _peer(self, status, name="alice"):
        return next(p for p in status["peers"] if p["name"] == name)

    def test_defaults_when_no_reports(self):
        p = self._peer(self.store.get_status())
        self.assertEqual(p["paths"], {})
        self.assertEqual(p["paths_updated"], 0)
        self.assertIsNone(p["netcheck"])
        self.assertEqual(p["netcheck_updated"], 0)

    def test_record_path_and_netcheck_appear_with_timestamps(self):
        assert self.store.record_path(self.uid, PATHS)
        assert self.store.record_netcheck(self.uid, NETCHECK)
        p = self._peer(self.store.get_status())
        self.assertEqual(p["paths"], PATHS)
        self.assertGreater(p["paths_updated"], 0)
        self.assertEqual(p["netcheck"]["nat_type"], "edm")
        self.assertEqual(p["netcheck"]["udp"], True)
        self.assertGreater(p["netcheck_updated"], 0)

    def test_status_returns_the_sanitized_stored_object(self):
        # Hostile extras must already be gone at READ time (record_
        # netcheck sanitized at WRITE time; status adds nothing).
        self.store.record_netcheck(self.uid, dict(
            NETCHECK, evidence={"huge": "x" * 100000},
            evil={"nested": [1, 2, 3]}, nat_type_bad="y" * 4000))
        p = self._peer(self.store.get_status())
        for bad in ("evidence", "evil", "nat_type_bad"):
            self.assertNotIn(bad, p["netcheck"])
        self.assertEqual(p["netcheck"]["nat_type"], "edm")

    def test_unknown_node_rejected(self):
        self.assertIs(self.store.record_path("ghost", PATHS), False)
        self.assertIs(self.store.record_netcheck("ghost",
                                                 {"udp": True}), False)
        names = [p["name"] for p in self.store.get_status()["peers"]]
        self.assertEqual(names, ["alice"])

    def test_last_seen_diagnostics_exposed(self):
        with self.store.lock:
            pubkey = self.store.peers[self.uid]["pubkey"]
        self.store.record_observed(pubkey, "9.9.9.9:51820", 1234.5)
        p = self._peer(self.store.get_status())
        self.assertEqual(p["observed_endpoint"], "9.9.9.9:51820")
        self.assertEqual(p["observed_last_seen"], 1234.5)
        self.assertGreaterEqual(p["last_seen"], 0)

    def test_reports_never_reach_peer_distribution(self):
        # R1 D6 invariant must survive the new readers.
        self.store.register("bob", "BBBB" + "B" * 40, "1.2.3.5:51820")
        self.store.record_path(self.uid, PATHS)
        self.store.record_netcheck(self.uid, NETCHECK)
        blob = json.dumps(self.store.get_peers(source_name="bob",
                                               all_peers=True,
                                               include_self=False))
        self.assertNotIn("netcheck", blob)
        self.assertNotIn("mapping_varies_by_dest", blob)

    def test_status_carries_no_new_secrets(self):
        self.store.record_path(self.uid, PATHS)
        blob = json.dumps(self.store.get_status()).lower()
        for needle in ("privkey", "private_key", "secret_hash"):
            self.assertNotIn(needle, blob)


class TestAdminWire(unittest.TestCase):
    """admin action get_status returns exactly store.get_status() —
    the telemetry must cross the wire intact."""

    def setUp(self):
        from unittest import mock
        from test_auth import ServerHarness, fake_generate_keypair
        patcher = mock.patch("shomescale_rotation.generate_keypair",
                             fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)
        reg = self.srv.register("alice")
        self.assertEqual(reg["status"], "ok")
        self.uid = reg["uuid"]

    def test_admin_get_status_includes_telemetry(self):
        self.srv.store.record_path(self.uid, PATHS)
        self.srv.store.record_netcheck(self.uid, NETCHECK)
        aid, secret = self.srv.admins.create("ops", [auth.SCOPE_STATUS_READ])
        resp = self.srv.admin({"action": "get_status"}, aid, secret)
        self.assertEqual(resp["status"], "ok")
        p = next(p for p in resp["data"]["peers"] if p["name"] == "alice")
        self.assertEqual(p["paths"], PATHS)
        self.assertGreater(p["paths_updated"], 0)
        self.assertEqual(p["netcheck"]["nat_type"], "edm")
        self.assertGreater(p["netcheck_updated"], 0)
        self.assertNotIn("privkey", json.dumps(resp))


class TestApiConsole(unittest.TestCase):
    """The API/console status consumers: /devices list, /devices/{id}
    and /metrics still work and now carry the telemetry."""

    def setUp(self):
        self.h = ConsoleHarness()
        self.h.cookie = self.h.login()
        self.addCleanup(self.h.close)
        ok, resp = self.h.store.register("kv-kiosk", PUB, "1.2.3.4:51820")
        self.assertTrue(ok, resp)
        self.uid = resp["uuid"]
        self.h.store.record_path(self.uid, PATHS)
        self.h.store.record_netcheck(self.uid, NETCHECK)

    def test_device_list_and_get_expose_telemetry(self):
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        d = data["devices"][0]
        self.assertEqual(d["paths"], PATHS)
        self.assertGreater(d["paths_updated"], 0)
        self.assertEqual(d["netcheck"]["port_mapping"], "pcp")
        self.assertGreater(d["netcheck_updated"], 0)
        code, one, _ = self.h.api("GET", f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertEqual(one["paths"], PATHS)
        self.assertEqual(one["netcheck"]["nat_type"], "edm")

    def test_metrics_consumer_still_works(self):
        # A freshly registered peer is online; assert the aggregate
        # shape matches store truth, not a hardcoded count.
        st = self.h.store.get_status()
        code, data, _ = self.h.api("GET", "/api/v1/metrics")
        self.assertEqual(code, 200)
        self.assertEqual(data["peers"], {"total": st["total_peers"],
                                         "online": st["online"],
                                         "revoked": st["revoked"]})
        self.assertIn("uptime_seconds", data)

    def test_device_view_leaks_no_key_material(self):
        code, _, body = self.h.api("GET", f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertNotIn("privkey", body)
        self.assertNotIn("pubkey", body)  # no devices:keys scope


if __name__ == "__main__":
    unittest.main()
