"""R7-T5: client heartbeat telemetry EMISSION (producer side).

Covers client_telemetry (the v1 builder) and its wiring into the daemon
heartbeat:

  * the initial hello snapshot carries version/client_version/commit/
    platform/uptime_s/capabilities (+reconnect_count), using FAKE time —
    no sleeps, no clock patching of the stdlib module;
  * reconnect events increment the count; applied netmap seq and policy
    epoch move ONLY on real apply events (rejected payloads never do —
    the daemon calls note_netmap strictly inside the guard-accepted
    branch, asserted at the wiring level);
  * every snapshot passes shared.telemetry_sanitize UNCHANGED — the
    producer is schema-compliant at the trust boundary by construction;
  * NO SECRETS: capabilities carry feature NAMES only; config values
    (keys, tokens, gateways, peer allow-lists) never appear anywhere in
    the serialized payload;
  * telemetry failure can never hurt a heartbeat: snapshot/attach are
    total, an unavailable builder simply omits the hello key;
  * end-to-end on the real wire: a hello with a client-built telemetry
    lands in PeersStore.get_status() byte-equal, and the hello response
    is semantically identical with and without telemetry (old-server
    behaviour preserved).
"""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import client_telemetry
import shared
from client_telemetry import ClientTelemetry, attach_telemetry

T0 = 1_700_000_000.0  # fake wall clock — every test uses explicit times

FEATURES = {
    "route_manager": True,
    "subnet_routing": False,
    "nat_traversal": True,
    "relay": False,
    "ha_epochs": True,
    "port_mapping": {"enabled": True, "upnp": False,
                     "gateway": "192.168.50.9"},
    "exit": {"enabled": False, "allow_peers": ["secret-peer"]},
}


def _builder(**kw):
    kw.setdefault("now", T0)
    kw.setdefault("commit", "05d6f6b")
    return ClientTelemetry(features=FEATURES, **kw)


class TestSnapshot(unittest.TestCase):
    def test_initial_snapshot_has_static_fields(self):
        tel = _builder()
        snap = tel.snapshot(now=T0 + 42.9, coordinator=("ctrl.local", 10022))
        self.assertEqual(snap["version"], shared.TELEMETRY_VERSION)
        self.assertEqual(snap["client_version"], shared.VERSION)
        self.assertEqual(snap["commit"], "05d6f6b")
        self.assertIn("platform", snap)
        self.assertEqual(snap["uptime_s"], 42)  # floor, fake clock
        self.assertIn("telemetry_v1", snap["capabilities"])
        self.assertEqual(snap["active_coordinator"], "ctrl.local:10022")
        self.assertEqual(snap["reconnect_count"], 0)
        # applied-state fields are ABSENT until the events happen
        for key in ("applied_netmap_seq", "policy_epoch",
                    "last_control_ok_ts"):
            self.assertNotIn(key, snap)

    def test_snapshot_passes_server_sanitizer_unchanged(self):
        tel = _builder()
        tel.note_control_ok(T0 + 10.5)
        tel.note_reconnect()
        tel.note_netmap(41)
        tel.note_policy(7)
        snap = tel.snapshot(now=T0 + 100.0, coordinator=("10.0.0.1", 10022))
        self.assertIsNotNone(snap)
        self.assertEqual(shared.telemetry_sanitize(dict(snap)), snap)

    def test_reconnect_increments_count(self):
        tel = _builder()
        self.assertEqual(tel.snapshot()["reconnect_count"], 0)
        tel.note_reconnect()
        tel.note_reconnect()
        self.assertEqual(tel.snapshot()["reconnect_count"], 2)

    def test_applied_seq_and_policy_update_on_apply(self):
        tel = _builder()
        tel.note_netmap(41)
        tel.note_policy(7)
        snap = tel.snapshot()
        self.assertEqual(snap["applied_netmap_seq"], 41)
        self.assertEqual(snap["policy_epoch"], 7)
        tel.note_netmap(42)  # a later accepted payload moves the seq
        self.assertEqual(tel.snapshot()["applied_netmap_seq"], 42)
        # garbage input never poisons the state
        for junk in (None, "x", True, -3, 1e13, object()):
            tel.note_netmap(junk)
            tel.note_policy(junk)
        snap = tel.snapshot()
        self.assertEqual(snap["applied_netmap_seq"], 42)
        self.assertEqual(snap["policy_epoch"], 7)

    def test_control_ok_timestamp_recorded(self):
        tel = _builder()
        tel.note_control_ok(T0 + 5.25)
        self.assertEqual(tel.snapshot()["last_control_ok_ts"], T0 + 5.25)

    def test_uptime_never_negative(self):
        tel = _builder()
        self.assertEqual(tel.snapshot(now=T0 - 50)["uptime_s"], 0)

    def test_out_of_range_values_omitted_not_clamped(self):
        tel = _builder()
        tel.last_control_ok_ts = shared.TELEMETRY_TS_MAX + 1
        self.assertNotIn("last_control_ok_ts", tel.snapshot())

    def test_oversized_coordinator_endpoint_omitted(self):
        tel = _builder()
        snap = tel.snapshot(coordinator=("h" * 63, 65535))  # 69 > 64
        self.assertNotIn("active_coordinator", snap)
        # a normal endpoint still renders
        snap = tel.snapshot(coordinator=("h" * 40, 10022))
        self.assertEqual(snap["active_coordinator"], "%s:10022" % ("h" * 40))


class TestCapabilities(unittest.TestCase):
    def test_enabled_names_only_no_values(self):
        caps = client_telemetry.capabilities_from_features(FEATURES)
        self.assertIn("route_manager", caps)
        self.assertIn("nat_traversal", caps)
        self.assertIn("ha_epochs", caps)
        self.assertIn("port_mapping", caps)  # nested enabled=True counts
        self.assertNotIn("exit", caps)      # enabled=False does not
        self.assertNotIn("subnet_routing", caps)
        self.assertIn("telemetry_v1", caps)
        self.assertEqual(caps, sorted(caps))
        for cap in caps:
            self.assertLessEqual(len(cap), shared.TELEMETRY_CAP_MAX)

    def test_bounded_and_never_carries_config_values(self):
        features = {("feat_%d" % i): True for i in range(40)}
        caps = client_telemetry.capabilities_from_features(features)
        self.assertLessEqual(len(caps), shared.TELEMETRY_CAPS_MAX)
        blob = json.dumps(caps)
        self.assertNotIn("gateway", blob)
        self.assertNotIn("allow_peers", blob)
        # a feature named with a newline is dropped, not sanitized-in
        weird = client_telemetry.capabilities_from_features(
            {"bad\nname": True})
        self.assertNotIn("bad\nname", weird)
        self.assertEqual(weird, ["telemetry_v1"])

    def test_none_features(self):
        self.assertEqual(
            client_telemetry.capabilities_from_features(None),
            ["telemetry_v1"])


class TestCommit(unittest.TestCase):
    def test_env_override(self):
        with mock.patch.dict(os.environ, {"SHOMESCALE_COMMIT": "abc1234"}):
            self.assertEqual(client_telemetry.detect_commit(), "abc1234")

    def test_env_newline_rejected(self):
        with mock.patch.dict(os.environ,
                             {"SHOMESCALE_COMMIT": "abc\nINJECT"}):
            self.assertIsNone(client_telemetry.detect_commit())

    def test_commit_none_omitted(self):
        with mock.patch.object(client_telemetry, "detect_commit",
                               return_value=None):
            tel = ClientTelemetry(features=None, now=T0, commit=None,
                                  client_version="9.9.9")
        self.assertNotIn("commit", tel.snapshot())
        self.assertEqual(tel.snapshot()["client_version"], "9.9.9")


class TestFailureIsolation(unittest.TestCase):
    """Telemetry must never affect connectivity or heartbeats."""

    def test_snapshot_never_raises(self):
        tel = _builder()
        tel._capabilities = None  # internal corruption
        self.assertIsNone(tel.snapshot())

    def test_attach_omits_when_unavailable(self):
        req = {"action": "hello", "uuid": "u", "port": 51820}
        self.assertIsNone(attach_telemetry(req, None))
        self.assertNotIn("telemetry", req)

        class Boom(ClientTelemetry):
            def snapshot(self, **kw):
                raise RuntimeError("collector exploded")

        self.assertIsNone(attach_telemetry(req, Boom()))
        self.assertNotIn("telemetry", req)

    def test_attach_swallows_truthiness_raise(self):
        # FINDING-R7-A probe-1 vector: snapshot() returns a dict subclass
        # whose __bool__ raises — the truthiness test must live inside the
        # guard so the hello is NEVER gated by telemetry internals.
        class EvilDict(dict):
            def __bool__(self):
                raise RuntimeError("nope")

        class WeirdTele(ClientTelemetry):
            def snapshot(self, **kw):
                return EvilDict({})

        req = {"action": "hello"}
        self.assertIsNone(attach_telemetry(req, WeirdTele()))
        self.assertNotIn("telemetry", req)

    def test_attach_adds_payload_when_available(self):
        tel = _builder()
        req = {"action": "hello"}
        payload = attach_telemetry(req, tel, now=T0 + 1,
                                   coordinator=("h", 1))
        self.assertEqual(req["telemetry"], payload)
        self.assertEqual(req["telemetry"]["version"], 1)

    def test_no_secrets_in_serialized_payload(self):
        # A config-shaped feature dict with secret-looking values.
        secret_values = [
            "SECRET-PRIVKEY-MATERIAL", "tok_live_9f3a",
            "192.168.50.9", "secret-peer", "psk=hunter2",
        ]
        features = {
            "subnet_routing": True,
            "port_mapping": {"enabled": True,
                             "gateway": secret_values[2],
                             "token": secret_values[1]},
            "exit": {"enabled": True,
                     "allow_peers": [secret_values[3]],
                     "psk": secret_values[4]},
            "nat_traversal": {"enabled": True,
                              "privkey": secret_values[0]},
        }
        tel = ClientTelemetry(features=features, now=T0, commit="deadbee")
        tel.note_netmap(3)
        tel.note_policy(1)
        blob = json.dumps(tel.snapshot(coordinator=("ctrl.home", 10022)))
        for value in secret_values:
            self.assertNotIn(value, blob)
        self.assertIn("subnet_routing", blob)  # names DO ride
        self.assertIn("exit", blob)


class _HarnessBase(unittest.TestCase):
    def setUp(self):
        from test_auth import ServerHarness, fake_generate_keypair
        patcher = mock.patch("shomescale_rotation.generate_keypair",
                             fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("SHOMESCALE_ENROLL_TOKEN", None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)
        reg = self.srv.register("t5node")
        self.assertEqual(reg["status"], "ok")
        self.uid = reg["uuid"]
        self.priv = reg["privkey"]

    def _hello(self, **extra):
        req = {"action": "hello", "uuid": self.uid, "port": 51820}
        req.update(extra)
        return self.srv.peer(req, self.uid, self.priv)

    def _peer(self):
        return self.srv.store.get_status()["peers"][0]


class TestWireEmission(_HarnessBase):
    def test_client_built_telemetry_recorded_end_to_end(self):
        tel = _builder()
        tel.note_control_ok(T0 + 1)
        tel.note_reconnect()
        tel.note_netmap(41)
        tel.note_policy(7)
        req = {"action": "hello", "uuid": self.uid, "port": 51820}
        payload = attach_telemetry(req, tel, now=T0 + 60,
                                   coordinator=("ctrl.test", 10022))
        self.assertIsNotNone(payload)
        resp = self.srv.peer(req, self.uid, self.priv)
        self.assertEqual(resp["status"], "ok")
        stored = self._peer()["telemetry"]
        # the sanitizer gate accepts our producer output EXACTLY
        self.assertEqual(stored, payload)
        self.assertEqual(stored["applied_netmap_seq"], 41)
        self.assertEqual(stored["reconnect_count"], 1)
        self.assertEqual(stored["active_coordinator"], "ctrl.test:10022")

    def test_second_hello_with_reconnect_updates_record(self):
        tel = _builder()
        req1 = {"action": "hello", "uuid": self.uid, "port": 51820}
        attach_telemetry(req1, tel, now=T0 + 1,
                         coordinator=("ctrl.test", 10022))
        self.assertEqual(self.srv.peer(req1, self.uid, self.priv)["status"],
                         "ok")
        self.assertEqual(self._peer()["telemetry"]["reconnect_count"], 0)
        tel.note_reconnect()  # recovered after a failed exchange
        req2 = {"action": "hello", "uuid": self.uid, "port": 51820}
        attach_telemetry(req2, tel, now=T0 + 90,
                         coordinator=("ctrl-backup.test", 10022))
        self.assertEqual(self.srv.peer(req2, self.uid, self.priv)["status"],
                         "ok")
        stored = self._peer()["telemetry"]
        self.assertEqual(stored["reconnect_count"], 1)
        self.assertEqual(stored["active_coordinator"],
                         "ctrl-backup.test:10022")

    def test_hello_response_identical_with_or_without_telemetry(self):
        """Old-server behaviour preserved: the response fields are the
        same whether or not the client emits telemetry (only wall-clock
        values may differ between two separate exchanges)."""
        r_plain = self._hello()
        tel = _builder()
        req = {"action": "hello", "uuid": self.uid, "port": 51820}
        attach_telemetry(req, tel, now=T0 + 5, coordinator=("h", 1))
        r_telemetry = self.srv.peer(req, self.uid, self.priv)
        self.assertEqual(r_plain["status"], "ok")
        self.assertEqual(r_telemetry["status"], "ok")
        clocky = {k for k in set(r_plain) | set(r_telemetry)
                  if isinstance((r_plain.get(k)), (int, float))
                  and not isinstance(r_plain.get(k), bool)
                  and r_plain.get(k) > 1_000_000_000}
        strip = lambda d: {k: v for k, v in d.items() if k not in clocky}
        self.assertEqual(strip(r_plain), strip(r_telemetry))

    def test_hello_without_telemetry_leaves_record_empty(self):
        resp = self._hello()  # pre-T5 client: no telemetry key at all
        self.assertEqual(resp["status"], "ok")
        peer = self._peer()
        self.assertIsNone(peer["telemetry"])
        self.assertEqual(peer["telemetry_updated"], 0)


class TestDaemonWiring(unittest.TestCase):
    """The loop must CALL the emission points; wiring is asserted on the
    source of _run_daemon (the established pattern for this giant loop —
    tests/test_peer_identity.py::test_client_daemon_sends_identity)."""

    def test_run_daemon_wires_emission(self):
        import inspect

        import client_daemon
        src = inspect.getsource(client_daemon._run_daemon)
        # construction is guarded (daemon survives a builder failure);
        # R7-T7: the call also shares the standalone diag object
        self.assertIn("ClientTelemetry(features=features,", src)
        self.assertIn("diagnostics=diag", src)
        # hello carries the snapshot via the never-raising attach
        attach_at = src.index("attach_telemetry(")
        send_at = src.index("response = send_request(active_host")
        self.assertLess(attach_at, send_at)
        # reconnect counted only on success-after-failure
        self.assertIn("if consecutive_failures:", src)
        self.assertIn("telemetry.note_reconnect()", src)
        self.assertIn("telemetry.note_control_ok()", src)
        # applied-state: netmap seq recorded AFTER _apply_peers, inside
        # the guard-accepted branch; policy epoch only when applied
        self.assertLess(src.index("_apply_peers(peers, nat=nat)"),
                        src.index("telemetry.note_netmap("))
        self.assertIn("telemetry.note_policy(st.get(\"epoch\"))", src)


if __name__ == "__main__":
    unittest.main()
