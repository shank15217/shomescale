"""R7-T7: bounded client diagnostic counters + last-errors ring.

Covers the four contracts the card names:
  * increments   — closed whitelist, saturation, reconnect fan-out;
  * ring         — bound, order, reset;
  * sanitization — one line, no control chars, <=128 msg, <=48 code,
                   wire payload byte-identical through telemetry_sanitize;
  * surfaces     — hello telemetry.counters / telemetry.last_errors,
                   diagnostics.json + shomescale diag, P7 metrics family.

Plus wiring-level source pins on the daemon (every failure site charges
exactly one counter) and failure-isolation pins (diagnostics may report
the failure path but never become it).
"""

import inspect
import json
import os
import re
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shared  # noqa: E402
import client_telemetry as ct  # noqa: E402


class CounterTests(unittest.TestCase):
    def test_bump_increments_only_whitelisted_names(self):
        d = ct.ClientDiagnostics()
        d.bump("dns_apply_failures")
        d.bump("dns_apply_failures")
        d.bump("route_apply_failures", 3)
        snap = d.counters_snapshot()
        self.assertEqual(snap["dns_apply_failures"], 2)
        self.assertEqual(snap["route_apply_failures"], 3)
        self.assertEqual(snap["control_request_failures"], 0)

    def test_unknown_name_is_noop_map_stays_closed(self):
        # Closed whitelist: a typo can never grow the counter map or
        # smuggle a name onto the wire/metrics label set.
        d = ct.ClientDiagnostics()
        d.bump("secrets_dumped")
        self.assertEqual(sorted(d.counters_snapshot()),
                         sorted(ct.DIAG_COUNTER_NAMES))
        self.assertLessEqual(len(ct.DIAG_COUNTER_NAMES),
                             shared.TELEMETRY_COUNTERS_MAX)

    def test_metrics_closed_set_matches_producer(self):
        import shomescale_metrics as sm
        self.assertEqual(tuple(sm.DIAG_COUNTERS), ct.DIAG_COUNTER_NAMES)

    def test_non_positive_and_garbage_steps_are_noops(self):
        d = ct.ClientDiagnostics()
        for junk in (0, -5, None, "x", object()):
            d.bump("path_failures", junk)
        self.assertEqual(d.counters_snapshot()["path_failures"], 0)

    def test_saturation_at_schema_ceiling(self):
        d = ct.ClientDiagnostics()
        d.bump("relay_fallbacks", int(shared.TELEMETRY_TS_MAX))
        d.bump("relay_fallbacks", 10 ** 9)
        self.assertEqual(d.counters_snapshot()["relay_fallbacks"],
                         int(shared.TELEMETRY_TS_MAX))

    def test_reconnect_fans_out_to_field_and_counter(self):
        t = ct.ClientTelemetry(now=1000.0)
        t.note_reconnect()
        t.note_reconnect()
        self.assertEqual(t.reconnect_count, 2)  # T5 field
        self.assertEqual(t.diag.counters_snapshot()["reconnect_count"], 2)


class RingTests(unittest.TestCase):
    def test_ring_bound_keeps_newest_oldest_first(self):
        d = ct.ClientDiagnostics(ring_size=5)
        for i in range(9):
            d.record_error("e%d" % i, "msg %d" % i, now=100.0 + i)
        errs = d.errors_snapshot()
        self.assertEqual(len(errs), 5)
        self.assertEqual([e["code"] for e in errs],
                         ["e4", "e5", "e6", "e7", "e8"])
        self.assertLess(errs[0]["ts"], errs[-1]["ts"])

    def test_default_ring_is_five_schema_cap_is_eight(self):
        self.assertEqual(ct.DIAG_RING_DEFAULT, 5)
        d = ct.ClientDiagnostics(ring_size=99)
        for i in range(20):
            d.record_error("c", None, now=1.0 + i)
        self.assertLessEqual(len(d.errors_snapshot()),
                             shared.TELEMETRY_ERRORS_MAX)
        small = ct.ClientDiagnostics(ring_size=-3)  # garbage -> still >=1
        small.record_error("c", None, now=1.0)
        self.assertEqual(len(small.errors_snapshot()), 1)

    def test_reset_clears_counters_and_ring(self):
        d = ct.ClientDiagnostics()
        d.bump("peer_fetch_failures", 4)
        d.record_error("peer_fetch", "nope", now=1.0)
        d.reset()
        self.assertEqual(set(d.counters_snapshot().values()), {0})
        self.assertEqual(d.errors_snapshot(), [])

    def test_snapshot_entries_are_copies(self):
        d = ct.ClientDiagnostics()
        d.record_error("c", "m", now=1.0)
        d.errors_snapshot()[0]["code"] = "tampered"
        self.assertEqual(d.errors_snapshot()[0]["code"], "c")


class SanitizationTests(unittest.TestCase):
    def test_control_chars_never_survive(self):
        d = ct.ClientDiagnostics()
        d.record_error("code", "line1\r\nFAKE LOG LINE\x00\x07tail",
                       now=1.0)
        msg = d.errors_snapshot()[0]["msg"]
        for ch in msg:
            self.assertTrue(ch.isprintable(), repr(ch))
        self.assertNotIn("\n", msg)
        self.assertNotIn("\r", msg)
        # no forged line: single logical line, collapsed whitespace
        self.assertEqual(msg, "line1 FAKE LOG LINE tail")

    def test_message_bounded_to_128_code_to_48(self):
        d = ct.ClientDiagnostics()
        d.record_error("c" * 200, "m" * 5000, now=1.0)
        err = d.errors_snapshot()[0]
        self.assertLessEqual(len(err["code"]),
                             shared.TELEMETRY_ERR_CODE_MAX)
        self.assertLessEqual(len(err["msg"]),
                             shared.TELEMETRY_ERR_MSG_MAX)

    def test_unsanitizable_code_falls_back(self):
        d = ct.ClientDiagnostics()
        d.record_error("bad\r\ncode", "kept", now=1.0)
        self.assertEqual(d.errors_snapshot()[0]["code"], "error")
        self.assertEqual(d.errors_snapshot()[0]["msg"], "kept")

    def test_missing_msg_and_nonfinite_ts_omit_the_field(self):
        d = ct.ClientDiagnostics()
        d.record_error("bare", None, now=1.0)
        d.record_error("nan", "m", now=float("nan"))
        errs = d.errors_snapshot()
        self.assertNotIn("msg", errs[0])
        self.assertNotIn("ts", errs[1])

    def test_total_under_garbage(self):
        d = ct.ClientDiagnostics()
        d.record_error(None, object(), now="not-a-time")   # must not raise
        d.bump(None)
        self.assertEqual(len(d.errors_snapshot()), 1)

    def test_error_storm_stays_bounded_and_json_safe(self):
        d = ct.ClientDiagnostics()
        for i in range(1000):
            d.bump("control_request_failures")
            d.record_error("storm" * 40, "x" * 4000 + "\n" + str(i),
                           now=1.0 + i)
        payload = json.dumps(d.to_payload())
        self.assertLess(len(payload), 2000)
        again = json.loads(payload)
        self.assertLessEqual(len(again["last_errors"]), 5)


class HeartbeatPayloadTests(unittest.TestCase):
    def _telemetry(self, diag):
        return ct.ClientTelemetry(features={"relay": True}, now=1000.0,
                                  commit="deadbee", client_version="9.9.9",
                                  diagnostics=diag)

    def test_snapshot_carries_counters_and_ring_and_passes_the_gate(self):
        d = ct.ClientDiagnostics()
        d.bump("route_apply_failures", 2)
        d.record_error("dns_apply", "ValueError", now=1001.0)
        t = self._telemetry(d)
        snap = t.snapshot(now=1010.0, coordinator=("ctrl.local", 9443))
        self.assertEqual(snap["counters"]["route_apply_failures"], 2)
        self.assertEqual(snap["last_errors"][0]["code"], "dns_apply")
        # BYTE-IDENTICAL through the server trust gate: the producer is
        # schema-compliant by construction, nothing is dropped or clamped.
        self.assertEqual(shared.telemetry_sanitize(snap), snap)

    def test_attach_adds_telemetry_never_secrets(self):
        d = ct.ClientDiagnostics()
        d.record_error("router_apply", "RouterApplyError: refused /32",
                       now=1002.0)
        t = self._telemetry(d)
        req = {"action": "hello", "uuid": "u", "port": 51820}
        payload = ct.attach_telemetry(req, t, now=1010.0,
                                      coordinator=("h", 1))
        self.assertIsNotNone(payload)
        self.assertIn("counters", req["telemetry"])
        self.assertIn("last_errors", req["telemetry"])
        blob = json.dumps(req["telemetry"])
        for leak in ("privkey", "token", "psk", "secret"):
            self.assertNotIn(leak, blob)
        # every string leaf bounded and single-line
        def walk(v):
            if isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
            elif isinstance(v, str):
                self.assertLessEqual(len(v), shared.TELEMETRY_ERR_MSG_MAX)
                self.assertNotIn("\n", v)
                self.assertNotIn("\r", v)
        walk(req["telemetry"])

    def test_empty_ring_omits_last_errors(self):
        t = self._telemetry(ct.ClientDiagnostics())
        snap = t.snapshot(now=1010.0)
        self.assertIn("counters", snap)          # counters always known
        self.assertNotIn("last_errors", snap)    # nothing happened yet

    def test_broken_diag_drops_only_its_fragment(self):
        t = self._telemetry(ct.ClientDiagnostics())

        class Boom:
            def to_payload(self):
                raise RuntimeError("diag exploded")

        t.diag = Boom()
        snap = t.snapshot(now=1010.0)
        self.assertIsNotNone(snap)
        self.assertNotIn("counters", snap)
        self.assertNotIn("last_errors", snap)
        self.assertEqual(snap["uptime_s"], 10)  # rest of telemetry intact
        # attach must stay total even with a hostile snapshot path
        req = {"action": "hello"}
        payload = ct.attach_telemetry(req, t, now=1010.0)
        self.assertIsNotNone(payload)  # degraded payload still attaches
        self.assertNotIn("counters", req["telemetry"])
        self.assertNotIn("last_errors", req["telemetry"])


class FileAndCliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cfg = os.path.join(self.dir, "config.json")
        with open(self.cfg, "w") as f:
            f.write("{}")
        self.dst = os.path.join(self.dir, "diagnostics.json")

    def test_write_creates_bounded_0600_snapshot(self):
        import client_daemon as cd
        d = ct.ClientDiagnostics()
        d.bump("dns_apply_failures")
        d.record_error("dns_apply", "OSError", now=123.0)
        cd._write_diagnostics(d, self.cfg, force=True)
        self.assertEqual(os.stat(self.dst).st_mode & 0o077, 0o000)
        snap = cd.load_diagnostics(self.dst)
        self.assertEqual(snap["counters"]["dns_apply_failures"], 1)
        self.assertEqual(snap["last_errors"][0]["code"], "dns_apply")

    def test_content_dedup_and_force(self):
        import client_daemon as cd
        d = ct.ClientDiagnostics()
        cd._write_diagnostics(d, self.cfg)
        m1 = os.stat(self.dst).st_mtime_ns
        cd._write_diagnostics(d, self.cfg)  # unchanged -> no rewrite
        self.assertEqual(os.stat(self.dst).st_mtime_ns, m1)
        d.bump("path_failures")
        cd._write_diagnostics(d, self.cfg)  # changed -> rewrite
        self.assertEqual(
            cd.load_diagnostics(self.dst)["counters"]["path_failures"], 1)

    def test_load_tolerates_missing_and_tampered(self):
        import client_daemon as cd
        self.assertIsNone(cd.load_diagnostics(
            os.path.join(self.dir, "nope.json")))
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "w") as f:
            f.write("{not json")
        self.assertIsNone(cd.load_diagnostics(bad))
        tampered = os.path.join(self.dir, "tampered.json")
        with open(tampered, "w") as f:
            json.dump({"counters": {"evil": 1},
                       "last_errors": [{"code": "c",
                                        "msg": "line1\nline2 " + "z" * 500}]},
                      f)
        snap = cd.load_diagnostics(tampered)
        # The reader keeps ANY sanitized counter name (forward-compat,
        # same rule as the wire gate); the injection rules are what must
        # bite: no multi-line, no over-long values, ever.
        self.assertTrue(snap["last_errors"])
        self.assertNotIn("\n", snap["last_errors"][0].get("msg", ""))
        self.assertLessEqual(len(snap["last_errors"][0].get("msg", "")),
                             shared.TELEMETRY_ERR_MSG_MAX)

    def test_format_lines(self):
        import client_daemon as cd
        lines = cd.format_diagnostics(None)
        self.assertTrue(any("no daemon diagnostics" in ln for ln in lines))
        d = ct.ClientDiagnostics()
        d.bump("peer_fetch_failures", 2)
        d.record_error("peer_fetch", "gone", now=time.time())
        lines = cd.format_diagnostics(d.to_payload())
        self.assertTrue(any(ln.startswith("counters:")
                            and '"peer_fetch_failures": 2' in ln
                            for ln in lines))
        self.assertTrue(any(ln.startswith("last_error:")
                            and "peer_fetch" in ln for ln in lines))

    def test_write_failure_is_swallowed(self):
        import client_daemon as cd
        d = ct.ClientDiagnostics()
        # Unwritable directory: debug-log + return, never raise.
        cd._write_diagnostics(d, "/nonexistent-root-dir/x/config.json",
                              force=True)


class MetricsBridgeTests(unittest.TestCase):
    def test_counters_render_with_closed_labels(self):
        import shomescale_metrics as sm
        import client_daemon as cd
        reg = sm.MetricsRegistry()
        d = ct.ClientDiagnostics()
        d.bump("dns_apply_failures", 3)
        cd._diag_metrics(reg, d)
        out = reg.render()
        self.assertIn('shomescaled_diag_counter{name="dns_apply_failures"} '
                      "3", out)
        # every whitelist name is present (absent-series is a stale view)
        for name in ct.DIAG_COUNTER_NAMES:
            self.assertIn('name="%s"' % name, out)

    def test_bridge_rejects_unknown_label_and_none_diag(self):
        import shomescale_metrics as sm
        import client_daemon as cd
        reg = sm.MetricsRegistry()
        with self.assertRaises(sm.MetricError):
            reg.set("shomescaled_diag_counter", 1, {"name": "made_up"})
        cd._diag_metrics(reg, None)  # no-op, never raises


class DaemonWiringTests(unittest.TestCase):
    """Source-level pins: every named failure site charges its counter.

    Behavioural pins live in the fake-clock daemon tests of T5/T6; the
    card's increment surface is the site wiring itself, so we pin it
    mechanically (same pattern as test_telemetry_r7_snapshots)."""

    @classmethod
    def setUpClass(cls):
        import client_daemon
        cls.src = inspect.getsource(client_daemon._run_daemon)

    def _assert_charged(self, code, counter):
        # Sites may wrap after record_error( ; match across the wrap.
        m = re.search(r'record_error\(\s*"%s"' % re.escape(code), self.src)
        self.assertIsNotNone(m, "missing ring site: %s" % code)
        window = self.src[max(0, m.start() - 400):m.start()]
        self.assertIn('bump("%s"' % counter, window,
                      "%s must charge %s" % (code, counter))

    def test_diag_object_shared_with_telemetry(self):
        self.assertIn("diag = client_telemetry.ClientDiagnostics()",
                      self.src)
        self.assertIn("diagnostics=diag", self.src)

    def test_control_sites(self):
        self._assert_charged("control_status", "control_request_failures")
        self._assert_charged("report_path", "control_request_failures")
        self._assert_charged("control_connect", "control_request_failures")
        self._assert_charged("peer_fetch_connect", "peer_fetch_failures")

    def test_request_attribution_context(self):
        # Both send sites stamp the context; success clears it; the
        # handler branches on it.
        self.assertIn('in_flight[0] = "hello"', self.src)
        self.assertIn('in_flight[0] = "get_peers"', self.src)
        self.assertIn('if in_flight[0] == "get_peers":', self.src)

    def test_peer_dns_route_sites(self):
        self._assert_charged("peer_epoch_stale", "peer_fetch_failures")
        self._assert_charged("peer_fetch", "peer_fetch_failures")
        self._assert_charged("dns_not_applied", "dns_apply_failures")
        self._assert_charged("dns_apply", "dns_apply_failures")
        self._assert_charged("router_refused", "route_apply_failures")
        self._assert_charged("router_apply", "route_apply_failures")
        self._assert_charged("route_ha", "route_apply_failures")

    def test_ladder_classification(self):
        i = self.src.find('if to == "BLOCKED":')
        self.assertGreater(i, 0)
        # R10 (t_622988db): the handler window grew (longer R10 comments,
        # RELAY_TIERS set membership instead of the lone DERP_RELAY
        # literal); the classified fallback still sits in the same block.
        window = self.src[i:i + 1600]
        self.assertIn('bump("path_failures")', window)
        self.assertIn('bump("relay_fallbacks")', window)
        self.assertIn('RELAY_TIERS', window)
        # recovery out of BLOCKED must NOT count as a fallback
        self.assertIn('(None, "", "BLOCKED")', window)

    def test_flush_on_every_leg(self):
        # failure legs that `continue` flush before continuing; the loop
        # bottom flushes once for the normal leg.
        self.assertGreaterEqual(self.src.count("_diag_flush()"), 3)
        self.assertIn("obs_apply, obs_flows, diag=diag)", self.src)

    def test_diag_calls_cannot_sink_the_loop(self):
        # _diag_flush wraps the writer; the writer itself is exception-
        # guarded; every ClientDiagnostics method is total (tested above).
        import client_daemon as cd
        src = inspect.getsource(cd._write_diagnostics)
        self.assertIn("except Exception", src)

    def test_cli_surface(self):
        import client
        src = inspect.getsource(client.cmd_diag)
        self.assertIn("load_diagnostics", src)
        self.assertIn("format_diagnostics", src)


if __name__ == "__main__":
    unittest.main()


class NonFiniteDiagnosticsFileTests(unittest.TestCase):
    """FINDING-R7-A reader leg: a tampered/poisoned diagnostics.json may
    carry bare NaN/Infinity literals (json.loads accepts them). The
    shared parser must drop non-finite counter values and error ts —
    the same rule as the wire gate."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def _load(self, payload):
        import client_daemon as cd
        path = os.path.join(self.dir, "snap.json")
        with open(path, "w") as f:
            json.dump(payload, f)  # allow_nan default: emits bare literals
        return cd.load_diagnostics(path)

    def test_non_finite_counters_and_ts_dropped(self):
        nan, inf, ninf = float("nan"), float("inf"), float("-inf")
        for bad in (nan, inf, ninf):
            snap = self._load({
                "counters": {"ok": 1, "bad": bad},
                "last_errors": [{"code": "c", "ts": bad},
                                {"code": "d", "count": bad, "ts": 5.0}]})
            self.assertEqual(snap["counters"], {"ok": 1}, repr(bad))
            by_code = {e["code"]: e for e in snap["last_errors"]}
            self.assertEqual(by_code["c"], {"code": "c"})  # ts dropped
            self.assertEqual(by_code["d"], {"code": "d", "ts": 5.0})
