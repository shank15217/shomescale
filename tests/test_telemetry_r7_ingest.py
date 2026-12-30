"""R7-T4: telemetry self-report on the authenticated hello (ingestion).

Covers the v1 schema gate (shared.telemetry_sanitize), the server hello
handler, and the JSON PeersStore record/status surface:

  * the schema is a STRICT WHITELIST with netcheck-class bounds: unknown
    fields, oversized/newline strings, wrong types and out-of-range
    numbers are DROPPED (never stored, never log-injected, no growth);
  * absent telemetry, non-dict telemetry and unknown `version` are
    IGNORED — the hello succeeds exactly as before (old clients and
    future-version clients are untouched);
  * the sanitized payload round-trips through PeersStore.record_telemetry
    and appears in get_status() as telemetry + telemetry_updated;
  * telemetry never enters get_peers()/the netmap and never bumps
    netmap_seq (diagnosis metadata, R1 D6 class);
  * a STANDBY JSON store refuses the write (record_path class).
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shared
from shomescale_store import PeersStore

PUB = "AAAA" + "A" * 40

GOOD = {
    "version": 1,
    "client_version": "0.1.0",
    "commit": "1bc3f5f",
    "platform": "linux-x86_64",
    "uptime_s": 3600,
    "capabilities": ["path_report", "netcheck", "telemetry_v1"],
    "applied_netmap_seq": 41,
    "policy_epoch": 7,
    "last_control_ok_ts": 1730000000.5,
    "active_coordinator": "ctrl.example.net:443",
    "reconnect_count": 2,
    "counters": {"hello_sent": 120, "punch_attempts": 9},
    "last_errors": [{"code": "derp_connect_timeout", "count": 3,
                     "ts": 1730000050.0}],
}


def _store(tmp):
    return PeersStore(os.path.join(tmp, "peers.json"), None)


def _reject_constant(const):
    """Mimic browser JSON.parse: bare NaN/Infinity are syntax errors."""
    raise ValueError("strict-JSON violation: %s" % const)


class TestSchemaSanitizer(unittest.TestCase):
    """Pure-function gate: exact round-trip of well-formed v1, drops of
    everything adversarial, None for 'nothing recordable'."""

    def test_good_payload_round_trips_exactly(self):
        self.assertEqual(shared.telemetry_sanitize(dict(GOOD)), dict(GOOD))

    def test_non_finite_floats_rejected_at_every_numeric_field(self):
        # FINDING-R7-A: json.loads accepts the bare NaN/Infinity literals
        # on the wire, and NaN compares False against BOTH range bounds —
        # a range-only gate never rejects it. Pin every numeric field.
        nan, inf, ninf = float("nan"), float("inf"), float("-inf")
        for bad in (nan, inf, ninf):
            r = shared.telemetry_sanitize({"version": 1, "uptime_s": bad})
            self.assertTrue(r is None or "uptime_s" not in r, repr(bad))
            r = shared.telemetry_sanitize({"version": 1,
                                           "counters": {"a": bad, "ok": 1}})
            self.assertEqual((r or {}).get("counters"), {"ok": 1}, repr(bad))
            r = shared.telemetry_sanitize(
                {"version": 1,
                 "last_errors": [{"code": "c", "count": bad, "ts": bad}]})
            errs = (r or {}).get("last_errors") or [{}]
            self.assertTrue(all("count" not in e and "ts" not in e
                                for e in errs), repr(bad))
            r = shared.telemetry_sanitize({
                "version": 1, "last_control_ok_ts": bad,
                "applied_netmap_seq": bad, "policy_epoch": bad,
                "reconnect_count": bad})
            self.assertTrue(
                r is None or not ({"last_control_ok_ts", "applied_netmap_seq",
                                   "policy_epoch", "reconnect_count"} & set(r)),
                repr(bad))
        # finite floats still pass (no over-rejection)
        r = shared.telemetry_sanitize({"version": 1, "uptime_s": 1.5,
                                       "last_control_ok_ts": 1730000000.5})
        self.assertEqual(r["uptime_s"], 1.5)
        self.assertEqual(r["last_control_ok_ts"], 1730000000.5)

    def test_absent_or_malformed_envelope_is_none(self):
        for bad in (None, "telemetry", 42, [], {},
                    {"client_version": "0.1.0"},        # no version
                    {"version": 2, "client_version": "x"},   # unknown ver
                    {"version": "1", "client_version": "x"},  # str version
                    {"version": 1}):                     # version only
            self.assertIsNone(shared.telemetry_sanitize(bad), repr(bad))

    def test_unknown_fields_dropped_valid_subset_survives(self):
        evil = dict(GOOD)
        evil["secrets"] = {"privkey": "leak"}
        evil["blob"] = "x" * 100000
        clean = shared.telemetry_sanitize(evil)
        for bad in ("secrets", "blob"):
            self.assertNotIn(bad, clean)
        self.assertEqual(clean["client_version"], "0.1.0")
        self.assertEqual(clean["commit"], "1bc3f5f")

    def test_string_bounds_and_newlines_drop_field(self):
        raw = {"version": 1,
               "client_version": "x" * 65,          # oversized -> dropped
               "commit": "abc\nfake log line",       # LF -> dropped
               "platform": "win\rshome",             # CR -> dropped
               "active_coordinator": ["list"],       # wrong type -> dropped
               "reconnect_count": 0}                 # valid
        clean = shared.telemetry_sanitize(raw)
        for gone in ("client_version", "commit", "platform",
                     "active_coordinator"):
            self.assertNotIn(gone, clean)
        self.assertEqual(clean["reconnect_count"], 0)
        blob = json.dumps(clean)
        self.assertNotIn("\\n", blob)
        self.assertNotIn("\\r", blob)

    def test_number_bounds_and_types(self):
        raw = {"version": 1,
               "uptime_s": -5,                       # negative -> dropped
               "applied_netmap_seq": "41",           # str -> dropped
               "policy_epoch": True,                 # bool -> dropped
               "last_control_ok_ts": 1e13,           # implausible -> dropped
               "reconnect_count": 2}
        clean = shared.telemetry_sanitize(raw)
        for gone in ("uptime_s", "applied_netmap_seq", "policy_epoch",
                     "last_control_ok_ts"):
            self.assertNotIn(gone, clean)
        self.assertEqual(clean["reconnect_count"], 2)

    def test_zero_valued_numbers_survive(self):
        raw = {"version": 1, "uptime_s": 0, "reconnect_count": 0,
               "applied_netmap_seq": 0}
        clean = shared.telemetry_sanitize(raw)
        self.assertEqual(clean["uptime_s"], 0)
        self.assertEqual(clean["reconnect_count"], 0)

    def test_capabilities_bounded(self):
        raw = {"version": 1,
               "capabilities": [f"cap{i}" for i in range(50)]
                             + ["x" * 33, "evil\nname", 7, None]}
        clean = shared.telemetry_sanitize(raw)
        self.assertEqual(len(clean["capabilities"]),
                         shared.TELEMETRY_CAPS_MAX)
        for item in clean["capabilities"]:
            self.assertLessEqual(len(item), shared.TELEMETRY_CAP_MAX)
            self.assertNotIn("\n", item)

    def test_counters_bounded_sanitized_map(self):
        raw = {"version": 1,
               "counters": dict({"k" * 33: 1, "bad\nname": 2,
                                 "neg": -1, "truthy": True,
                                 "nested": {"x": 1}, "s": "no"},
                                **{f"c{i}": i for i in range(30)})}
        clean = shared.telemetry_sanitize(raw)
        self.assertLessEqual(len(clean["counters"]),
                             shared.TELEMETRY_COUNTERS_MAX)
        for key in clean["counters"]:
            self.assertLessEqual(len(key), shared.TELEMETRY_KEY_MAX)
            self.assertNotIn("\n", key)
        for gone in ("k" * 33, "bad\nname", "neg", "truthy", "nested", "s"):
            self.assertNotIn(gone, clean["counters"])
        blob = json.dumps(clean["counters"])
        self.assertNotIn("\\n", blob)

    def test_last_errors_bounded_sanitized_triples(self):
        raw = {"version": 1,
               "last_errors": [{"code": "ok_timeout", "count": 2,
                                "ts": 1730000000.0},
                               "not-a-dict",
                               {"code": "x" * 49},          # oversized code
                               {"code": "a\nb"},            # newline code
                               {"count": 3},                # no code, ok
                               {"code": "z", "count": -1,
                                "ts": "soon", "blob": "x" * 999},
                               ] + [{"code": f"e{i}"} for i in range(20)]}
        clean = shared.telemetry_sanitize(raw)
        self.assertLessEqual(len(clean["last_errors"]),
                             shared.TELEMETRY_ERRORS_MAX)
        for entry in clean["last_errors"]:
            self.assertIsInstance(entry, dict)
            self.assertLessEqual(set(entry), {"code", "count", "ts"})
            code = entry.get("code")
            if code is not None:
                self.assertLessEqual(len(code),
                                     shared.TELEMETRY_ERR_CODE_MAX)
                self.assertNotIn("\n", code)
        self.assertNotIn("blob", json.dumps(clean))


class TestStoreRecordTelemetry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = _store(self.tmp.name)
        ok, resp = self.store.register("alice", PUB, "1.2.3.4:51820")
        self.assertTrue(ok, resp)
        self.uid = resp["uuid"]

    def _peer(self, status, name="alice"):
        return next(p for p in status["peers"] if p["name"] == name)

    def test_defaults_when_no_telemetry(self):
        p = self._peer(self.store.get_status())
        self.assertIsNone(p["telemetry"])
        self.assertEqual(p["telemetry_updated"], 0)

    def test_record_round_trip_and_timestamp(self):
        assert self.store.record_telemetry(self.uid, dict(GOOD))
        p = self._peer(self.store.get_status())
        self.assertEqual(p["telemetry"], dict(GOOD))
        self.assertGreater(p["telemetry_updated"], 0)

    def test_name_based_resolution(self):
        assert self.store.record_telemetry("alice", {"version": 1,
                                                     "commit": "abc"})
        p = self._peer(self.store.get_status())
        self.assertEqual(p["telemetry"]["commit"], "abc")

    def test_unknown_node_and_bad_payload_rejected(self):
        self.assertIs(self.store.record_telemetry("ghost", dict(GOOD)),
                      False)
        self.assertIs(self.store.record_telemetry(None, dict(GOOD)), False)
        self.assertIs(self.store.record_telemetry(self.uid, "nope"), False)
        self.assertIs(self.store.record_telemetry(self.uid, {}), False)
        p = self._peer(self.store.get_status())
        self.assertIsNone(p["telemetry"])

    def test_survives_persistence_reload(self):
        assert self.store.record_telemetry(self.uid, dict(GOOD))
        self.store.release_writer_lease()
        s2 = _store(self.tmp.name)
        p = self._peer(s2.get_status())
        self.assertEqual(p["telemetry"], dict(GOOD))

    def test_no_seq_bump_and_never_reaches_peer_views(self):
        self.store.register("bob", "BBBB" + "B" * 40, "1.2.3.5:51820")
        seq0 = self.store.current_seq()
        assert self.store.record_telemetry(self.uid, dict(GOOD))
        self.assertEqual(self.store.current_seq(), seq0,
                         "telemetry must not bump netmap_seq")
        blob = json.dumps(self.store.get_peers(source_name="bob",
                                               all_peers=True,
                                               include_self=False))
        self.assertNotIn("active_coordinator", blob)
        self.assertNotIn("reconnect_count", blob)
        self.assertNotIn('"telemetry"', blob)

    def test_status_carries_no_new_secrets(self):
        self.store.record_telemetry(self.uid, dict(GOOD))
        blob = json.dumps(self.store.get_status()).lower()
        for needle in ("privkey", "private_key", "secret_hash"):
            self.assertNotIn(needle, blob)

    def test_standby_refuses_write(self):
        peer = self._peer(self.store.get_status())
        self.assertEqual(peer["telemetry_updated"], 0)
        # A second store on the same file cannot take the live lease:
        # it is STANDBY and must refuse the metadata write entirely.
        standby = PeersStore(os.path.join(self.tmp.name, "peers.json"),
                             None)
        self.addCleanup(standby.release_writer_lease)
        self.assertTrue(standby.is_standby)
        self.assertIs(standby.record_telemetry(self.uid, dict(GOOD)), False)
        peer = self._peer(self.store.get_status())
        self.assertIsNone(peer["telemetry"])
        self.assertEqual(peer["telemetry_updated"], 0)


class TestHelloWire(unittest.TestCase):
    """Server gate: telemetry on the authenticated hello."""

    def setUp(self):
        from test_auth import ServerHarness, fake_generate_keypair
        patcher = mock.patch("shomescale_rotation.generate_keypair",
                             fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("SHOMESCALE_ENROLL_TOKEN", None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)
        reg = self.srv.register("alice")
        self.assertEqual(reg["status"], "ok")
        self.uid = reg["uuid"]
        self.priv = reg["privkey"]

    def _hello(self, **extra):
        req = {"action": "hello", "port": 51820}
        req.update(extra)
        return self.srv.peer(req, self.uid, self.priv)

    def _telemetry(self):
        return self.srv.store.get_status()["peers"][0]

    def test_telemetry_stored_via_hello(self):
        resp = self._hello(telemetry=dict(GOOD))
        self.assertEqual(resp["status"], "ok")
        p = self._telemetry()
        self.assertEqual(p["telemetry"], dict(GOOD))
        self.assertGreater(p["telemetry_updated"], 0)

    def test_old_client_hello_unchanged(self):
        before = self._telemetry()
        self.assertIsNone(before["telemetry"])
        resp = self._hello()  # no telemetry field at all (old client)
        self.assertEqual(resp["status"], "ok")
        self.assertIn("epoch", resp)
        p = self._telemetry()
        self.assertIsNone(p["telemetry"])
        self.assertEqual(p["telemetry_updated"], 0)

    def test_unknown_version_ignored_not_rejected(self):
        resp = self._hello(telemetry=dict(GOOD, version=99))
        self.assertEqual(resp["status"], "ok")
        self.assertIsNone(self._telemetry()["telemetry"])

    def test_garbage_telemetry_ignored_not_rejected(self):
        for junk in ("telemetry-string", 42, [1, 2], {}, {"version": 1}):
            resp = self._hello(telemetry=junk)
            self.assertEqual(resp["status"], "ok", repr(junk))
        self.assertIsNone(self._telemetry()["telemetry"])

    def test_evil_payload_stores_only_clean_subset(self):
        evil = dict(GOOD)
        evil["evil"] = {"nested": "x" * 10000}
        evil["commit"] = "dead\nbeef"
        evil["counters"] = {"a\nb": 1, "ok": 5}
        resp = self._hello(telemetry=evil)
        self.assertEqual(resp["status"], "ok")
        stored = self._telemetry()["telemetry"]
        self.assertNotIn("evil", stored)
        self.assertNotIn("commit", stored)
        self.assertEqual(stored["counters"], {"ok": 5})

    def test_telemetry_does_not_bump_seq(self):
        seq0 = self.srv.store.current_seq()
        resp = self._hello(telemetry=dict(GOOD))
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(self.srv.store.current_seq(), seq0)

    def test_telemetry_not_echoed_to_peers(self):
        self._hello(telemetry=dict(GOOD))
        reg = self.srv.register("bob")
        resp = self.srv.peer({"action": "get_peers"}, reg["uuid"],
                             reg["privkey"])
        self.assertEqual(resp["status"], "ok")
        blob = json.dumps(resp)
        self.assertNotIn("active_coordinator", blob)
        self.assertNotIn("reconnect_count", blob)
        self.assertNotIn("telemetry", blob)

    def test_nan_on_wire_never_reaches_the_store_file(self):
        # FINDING-R7-A end-to-end pin: send_json dumps float('nan') as the
        # bare NaN literal, the server's recv_json/json.loads parses it
        # back — the gate must drop it, and the store file must stay
        # strict-JSON (a browser JSON.parse on peers.json must succeed).
        nan = float("nan")
        resp = self._hello(telemetry={
            "version": 1, "platform": "linux", "uptime_s": nan,
            "counters": {"ok": 5, "bad": nan},
            "last_errors": [{"code": "c", "ts": nan}]})
        self.assertEqual(resp["status"], "ok")
        stored = self._telemetry()["telemetry"]
        self.assertNotIn("uptime_s", stored)
        self.assertEqual(stored["counters"], {"ok": 5})
        self.assertTrue(all("ts" not in e for e in stored["last_errors"]))
        with open(self.srv.store.peers_file, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"NaN", raw)
        json.loads(raw.decode(), parse_constant=_reject_constant)


class TestApiConsole(unittest.TestCase):
    """API consumers (/api/v1/devices + /devices/{id}) expose the hello
    telemetry exactly like the other client self-reports (R7-T1 class)."""

    def setUp(self):
        from test_console_p6 import ConsoleHarness
        self.h = ConsoleHarness()
        self.h.cookie = self.h.login()
        self.addCleanup(self.h.close)
        ok, resp = self.h.store.register("kv-kiosk", PUB, "1.2.3.4:51820")
        self.assertTrue(ok, resp)
        self.uid = resp["uuid"]
        self.h.store.record_telemetry(self.uid, dict(GOOD))

    def test_device_list_and_get_expose_telemetry(self):
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        d = data["devices"][0]
        self.assertEqual(d["telemetry"], dict(GOOD))
        self.assertGreater(d["telemetry_updated"], 0)
        code, one, _ = self.h.api("GET", f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertEqual(one["telemetry"]["active_coordinator"],
                         "ctrl.example.net:443")
        self.assertEqual(one["telemetry"]["reconnect_count"], 2)

    def test_absent_telemetry_renders_as_null_defaults(self):
        ok, resp = self.h.store.register("old-client", "CCCC" + "C" * 40,
                                         "1.2.3.9:51820")
        self.assertTrue(ok, resp)
        code, data, _ = self.h.api("GET", "/api/v1/devices")
        self.assertEqual(code, 200)
        d = next(x for x in data["devices"] if x["name"] == "old-client")
        self.assertIsNone(d["telemetry"])
        self.assertEqual(d["telemetry_updated"], 0)

    def test_device_view_leaks_no_key_material(self):
        code, _, body = self.h.api("GET", f"/api/v1/devices/{self.uid}")
        self.assertEqual(code, 200)
        self.assertNotIn("privkey", body)
        self.assertNotIn("pubkey", body)  # no devices:keys scope

    def test_poisoned_store_responses_are_strict_json(self):
        # FINDING-R7-A read-boundary pin: the JSON backend stores path
        # payloads verbatim (S4), so a store written by an OLD build may
        # already contain bare NaN. Every API surface must still emit
        # strict JSON (browser JSON.parse must not throw).
        nan, inf = float("nan"), float("inf")
        self.h.store.record_path(self.uid, {"peer-a": {
            "state": "PEER_RELAY", "fails": nan, "cooldown": inf,
            "last_transition": nan,
            "evidence": {"x": nan, "consecutive_failures": nan,
                         "endpoint": "1.2.3.4:5"}}})
        for path in ("/api/v1/devices",
                     f"/api/v1/devices/{self.uid}",
                     f"/api/v1/devices/{self.uid}/diagnostics",
                     "/api/v1/diagnostics"):
            code, _, body = self.h.req("GET", path, cookie=self.h.cookie,
                                       console_header=True)
            self.assertEqual(code, 200, path)
            self.assertNotIn("NaN", body, path)
            self.assertNotIn("Infinity", body, path)
            json.loads(body, parse_constant=_reject_constant)
        # The legacy /api/status route is retired (P6): data-free 404.
        # Pin it strict-JSON too — a poisoned store must not resurrect it.
        code, _, body = self.h.req("GET", "/api/status",
                                   cookie=self.h.cookie,
                                   console_header=True)
        self.assertEqual(code, 404)
        self.assertNotIn("NaN", body)
        json.loads(body, parse_constant=_reject_constant)


if __name__ == "__main__":
    unittest.main()
