"""R7-T6: periodic paths snapshot + netcheck refresh at the client.

The control plane must see CURRENT connectivity state, not only deltas:

  * a FULL ladder snapshot rides report_path at startup, on a bounded
    cadence (default 60 s, config-overridable and clamped), and
    immediately after control reconnect/failover — even with no
    transitions; transition reports are kept and COALESCE with the
    snapshot (one report_path per tick, single send site);
  * netcheck refreshes on a cadence (default 15 min) and on a local
    endpoint/interface change, not just at daemon start; the next hello
    carries the refreshed report and netcheck.json is re-cached;
  * reporting never gates the data plane: probe/send failures only log,
    a failed send leaves the snapshot due for the next tick, and a
    failed probe retries after a short backoff instead of per-tick;
  * unchanged ladder state does NOT rewrite path_state.json (the wall
    clock alone must not churn the file).

Fake-clock unit tests drive the scheduler semantics; source-level
assertions (the established pattern for the giant daemon loop — see
tests/test_peer_identity.py and test_telemetry_r7_client.py) pin the
wiring. No sleeps, no stdlib clock patching.
"""

import copy
import inspect
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import client_daemon
from client_daemon import (NETCHECK_REFRESH_INTERVAL_S,
                           NETCHECK_RETRY_BACKOFF_S,
                           PATH_SNAPSHOT_INTERVAL_S, SCHED_INTERVAL_MAX,
                           SCHED_INTERVAL_MIN, _Cadence, _sched_interval)

T0 = 1_700_000_000.0  # fake wall clock — explicit times everywhere


class CadenceSemanticsTests(unittest.TestCase):
    """The _Cadence contract the snapshot/netcheck triggers share."""

    def test_initial_snapshot_is_due_immediately(self):
        cad = _Cadence(60.0)
        self.assertTrue(cad.due(T0))          # startup: snapshot owed
        self.assertTrue(cad.due(T0 + 0.001))  # never "un-due" before a mark

    def test_periodic_due_exactly_at_interval(self):
        cad = _Cadence(60.0)
        cad.mark(T0)
        self.assertFalse(cad.due(T0 + 59.9))
        self.assertTrue(cad.due(T0 + 60.0))   # at-most-per-interval, >=
        cad.mark(T0 + 60.0)
        self.assertFalse(cad.due(T0 + 100.0))
        self.assertTrue(cad.due(T0 + 120.0))

    def test_reconnect_forces_due_regardless_of_deadline(self):
        cad = _Cadence(60.0)
        cad.mark(T0)
        self.assertFalse(cad.due(T0 + 1.0))
        self.assertTrue(cad.due(T0 + 1.0, force=True))  # reconnect trigger
        # force does not itself move the deadline (only a send marks)
        self.assertFalse(cad.due(T0 + 1.5))

    def test_failed_run_retries_on_short_backoff_not_full_cadence(self):
        cad = _Cadence(NETCHECK_REFRESH_INTERVAL_S,
                       retry_s=NETCHECK_RETRY_BACKOFF_S)
        cad.mark(T0, ok=False)
        self.assertFalse(cad.due(T0 + 59.9))
        self.assertTrue(cad.due(T0 + 60.0))     # backoff leg
        cad.mark(T0 + 60.0, ok=True)
        self.assertFalse(cad.due(T0 + 60.0 + 899))
        self.assertTrue(cad.due(T0 + 60.0 + 900))  # back to full cadence

    def test_defaults_are_the_prescribed_cadences(self):
        self.assertEqual(PATH_SNAPSHOT_INTERVAL_S, 60.0)
        self.assertEqual(NETCHECK_REFRESH_INTERVAL_S, 900.0)
        self.assertLess(NETCHECK_RETRY_BACKOFF_S,
                        NETCHECK_REFRESH_INTERVAL_S)


class SchedIntervalTests(unittest.TestCase):
    def test_config_override(self):
        self.assertEqual(_sched_interval({"path_snapshot_interval_s": 90},
                                         "path_snapshot_interval_s", 60.0),
                         90.0)

    def test_absent_key_uses_default(self):
        self.assertEqual(_sched_interval({}, "x", 60.0), 60.0)
        self.assertEqual(_sched_interval(None, "x", 60.0), 60.0)

    def test_garbage_falls_back_to_default(self):
        for bad in ("fast", None, [], {}):
            self.assertEqual(_sched_interval({"k": bad}, "k", 60.0), 60.0)

    def test_bounded_so_no_report_storm_or_stale_view(self):
        self.assertEqual(_sched_interval({"k": 0.01}, "k", 60.0),
                         SCHED_INTERVAL_MIN)
        self.assertEqual(_sched_interval({"k": -5}, "k", 60.0),
                         SCHED_INTERVAL_MIN)
        self.assertEqual(_sched_interval({"k": 10 ** 9}, "k", 60.0),
                         SCHED_INTERVAL_MAX)


_SNAP = {
    "node-b": {
        "state": "DERP_RELAY", "aim": "DERP_RELAY", "aim_endpoint": None,
        "ladder": ["DIRECT_WAN", "DERP_RELAY"], "fails": 0,
        "cooldown": 60.0, "evidence": {}, "last_transition": None,
        "netcheck": None,
    },
}


class _FakePM:
    def __init__(self, snap):
        self.snap = snap

    def state_snapshot(self):
        return self.snap


class PathStateDedupTests(unittest.TestCase):
    """R7-T6 file-write storm guard: identical snapshot => no rewrite."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cfg = os.path.join(self.dir, "shomescale.json")
        with open(self.cfg, "w") as f:
            f.write("{}")
        self.dst = os.path.join(self.dir, "path_state.json")

    def _no_throttle(self, pm):
        pm._s4b_last_write = 0.0  # exercise DEDUP, not the 5 s throttle

    def test_identical_snapshot_does_not_rewrite_file(self):
        pm = _FakePM(copy.deepcopy(_SNAP))
        client_daemon._write_path_state(pm, self.cfg, force=True)
        first = open(self.dst).read()
        self._no_throttle(pm)
        with mock.patch.object(client_daemon.os, "replace",
                               wraps=os.replace) as rep:
            client_daemon._write_path_state(pm, self.cfg)  # unchanged
            self.assertEqual(rep.call_count, 0)
        self.assertEqual(open(self.dst).read(), first)

    def test_changed_snapshot_rewrites_and_force_bypasses_dedup(self):
        pm = _FakePM(copy.deepcopy(_SNAP))
        client_daemon._write_path_state(pm, self.cfg, force=True)
        pm.snap["node-b"]["state"] = "DIRECT_WAN"
        self._no_throttle(pm)
        client_daemon._write_path_state(pm, self.cfg)
        self.assertIn("DIRECT_WAN", open(self.dst).read())
        size_before = os.path.getmtime(self.dst)
        with mock.patch.object(client_daemon.os, "replace",
                               wraps=os.replace) as rep:
            client_daemon._write_path_state(pm, self.cfg, force=True)
            self.assertEqual(rep.call_count, 1)  # force ignores dedup
        self.assertTrue(os.path.getmtime(self.dst) >= size_before)

    def test_dedup_key_ignores_wall_clock_stamp(self):
        # Same facts, later clock => still no rewrite: the 'updated' stamp
        # lives in the payload, NEVER in the comparison key.
        pm = _FakePM(copy.deepcopy(_SNAP))
        client_daemon._write_path_state(pm, self.cfg, force=True)
        stamp1 = json.loads(open(self.dst).read())["updated"]
        self._no_throttle(pm)
        with mock.patch("client_daemon.time.time",
                        return_value=stamp1 + 10_000.0):
            client_daemon._write_path_state(pm, self.cfg)
        stamp2 = json.loads(open(self.dst).read())["updated"]
        self.assertEqual(stamp2, stamp1)  # file untouched despite clock
        # control: with the content changed, the newer stamp DOES land
        pm.snap["node-b"]["fails"] = 3
        self._no_throttle(pm)
        with mock.patch("client_daemon.time.time",
                        return_value=stamp1 + 10_000.0):
            client_daemon._write_path_state(pm, self.cfg)
        stamp3 = json.loads(open(self.dst).read())["updated"]
        self.assertEqual(stamp3, stamp1 + 10_000.0)


def _between(src, start, end):
    """Slice of src from marker `start` to marker `end` (both must exist,
    in order) — window-free source assertions."""
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


class DaemonWiringTests(unittest.TestCase):
    """The snapshot/netcheck triggers wired into _run_daemon. Source-level
    assertions per the tests/test_peer_identity.py pattern."""

    @classmethod
    def setUpClass(cls):
        cls.src = inspect.getsource(client_daemon._run_daemon)

    def test_single_coalesced_report_path_send_site(self):
        # ONE send site per tick: the transition report IS the snapshot
        # when transitions exist; otherwise the cadence/reconnect branch.
        self.assertEqual(self.src.count('"action": "report_path"'), 1)
        self.assertIn("if transitions or snap_cadence.due(", self.src)
        self.assertIn("force=control_recovered", self.src)

    # R10 (t_622988db): tick() moved to the dedicated path thread, so
    # "Path manager tick failed" no longer terminates the main-loop
    # blocks; the bounded forced-refetch gate (decision 7) is the new
    # in-block end anchor. Invariants asserted are unchanged.
    _MAINLOOP_END = "if transitions and refetch_bucket.take():"

    def test_snapshot_send_carries_full_state_and_changes(self):
        block = _between(self.src, '"action": "report_path"',
                         self._MAINLOOP_END)
        # R10-DIAG (t_c204551a): the snapshot is metadata-whitelisted on
        # the SEND side too (shared.sanitize_path_report wraps it), so
        # the wire itself never carries more than metadata.
        self.assertIn('"paths": shared.sanitize_path_report(\n'
                      '                                nat_mgr.state_snapshot())',
                      block)
        self.assertIn('"changed": shared.sanitize_path_transitions(\n'
                      '                                transitions)',
                      block)  # [] when no changes

    def test_cadence_marked_only_after_successful_send(self):
        block = _between(self.src, "if transitions or snap_cadence.due(",
                         self._MAINLOOP_END)
        i_send = block.index("send_request")
        i_mark = block.index("snap_cadence.mark")
        i_exc = block.index("except (ConnectionRefusedError")
        i_warn = block.index("report_path failed")
        # mark lives in the try AFTER the send and BEFORE the except arm:
        # a failed send only logs, the snapshot stays due for the next tick
        self.assertLess(i_send, i_mark)
        self.assertLess(i_mark, i_exc)
        self.assertLess(i_exc, i_warn)

    def test_reconnect_and_failover_both_set_control_recovered(self):
        block = _between(self.src, "control_recovered = ",
                         "last_ok_server = (active_host, active_port)")
        self.assertIn("consecutive_failures", block)      # reconnect
        self.assertIn("last_ok_server", block)            # failover
        self.assertIn("(active_host, active_port) != last_ok_server",
                      block)

    def test_transition_only_effects_stay_transition_gated(self):
        # periodic snapshots must NOT force a peer refetch / re-aim;
        # R10 decision 7 additionally BOUNDS the transition-forced refetch
        # (per-node token bucket: burst 3, >=15 s between forced refetches)
        block = _between(self.src, "if transitions and "
                         "refetch_bucket.take():",
                         "if spray_runner and \\")
        self.assertIn("last_peer_check = 0", block)
        self.assertIn("last_peers_hash = None", block)
        self.assertIn("refetch_bucket.take()", block)

    def test_report_path_failure_is_caught_locally(self):
        block = _between(self.src, '"action": "report_path"',
                         self._MAINLOOP_END)
        self.assertIn("except (ConnectionRefusedError, ConnectionError,",
                      block)
        self.assertIn("report_path failed", block)  # logs only

    def test_netcheck_refresh_on_cadence_and_endpoint_change(self):
        block = _between(self.src, "netcheck_cadence.due(shared.CLOCK.now(),",
                         "R7-T5: control-plane health facts")
        self.assertIn("force=endpoint_changed", self.src)
        self.assertIn("shomescale_netcheck.netcheck(", block)
        self.assertIn("source_ip=local_ip", block)      # probes from CURRENT
        self.assertIn("_cache_netcheck(config_file, report)", block)
        self.assertIn("netcheck_report = report", block)  # hello carries it
        self.assertIn("netcheck_cadence.mark(shared.CLOCK.now(), ok=True)", block)

    def test_refresh_block_cannot_break_heartbeat(self):
        block = _between(self.src, "netcheck_cadence.due(shared.CLOCK.now(),",
                         "R7-T5: control-plane health facts")
        self.assertIn("except Exception as e:", block)
        self.assertIn("netcheck refresh failed", block)
        self.assertIn("netcheck_cadence.mark(shared.CLOCK.now(), ok=False)",
                      block)  # failure => short backoff, loop survives

    def test_startup_netcheck_marks_cadence(self):
        block = _between(self.src,
                         "netcheck_report = shomescale_netcheck.netcheck(",
                         "R7-T5: hello telemetry state")
        self.assertIn("netcheck_cadence.mark(shared.CLOCK.now(), ok=True)", block)
        self.assertIn("netcheck_cadence.mark(shared.CLOCK.now(), ok=False)",
                      block)

    def test_endpoint_watch_updates_hello_and_forces_refresh(self):
        block = _between(self.src, "cur_ip = get_local_ip()",
                         'req = {"action": "hello"')
        self.assertIn("endpoint_changed = True", block)
        self.assertIn('config["local_ip"] = cur_ip', block)
        self.assertIn("local_subnet = ", block)  # subnet follows the IP
        # detection failure keeps the old endpoint (no flapping)
        self.assertIn("cur_ip = None", block)
        # hello.local_endpoint is rebuilt from local_ip every tick
        self.assertIn('req["local_endpoint"] = f"{local_ip}:'
                      '{config[\'listen_port\']}"', self.src)

    def test_cadences_built_from_bounded_config_overrides(self):
        self.assertIn('"path_snapshot_interval_s"', self.src)
        self.assertIn('"netcheck_refresh_interval_s"', self.src)
        self.assertIn("retry_s=NETCHECK_RETRY_BACKOFF_S", self.src)


if __name__ == "__main__":
    unittest.main()
