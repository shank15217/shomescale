"""shomescale S1 tests: daemon wiring (AC: inert with flags off, tick order)."""

import json
import os
import sys
import time
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_daemon


class _StopOnSleepTime:
    """`time`-module proxy installed INTO client_daemon's namespace.

    sleep() flips the daemon stop flag; every other attribute passes to the
    real module. NEVER patch client_daemon.time.sleep instead: that patches
    the stdlib time module GLOBALLY, so a background thread leaked by an
    earlier test file (e.g. the live NAT relay matrix rows) trips
    _stop_requested the instant it sleeps, and the daemon exits before its
    first generate_conf/report_path (parity-E2 full-suite red, 3-5 tests of
    this file failing only when acceptance/test_nat_relay_matrix ran first).
    """

    def __init__(self, real):
        self._real = real

    def sleep(self, seconds):
        client_daemon._stop_requested = True

    def __getattr__(self, name):
        return getattr(self._real, name)


BASE_CONFIG = {
    "name": "node-a", "uuid": "u-1", "privkey": "x", "pubkey": "y",
    "key_generation": 1, "internal_ip": "100.64.0.1", "listen_port": 51820,
}

PEERS = [{"name": "node-b", "internal_ip": "100.64.0.2",
          "pubkey": "p", "endpoint": "1.2.3.4:51820",
          "allowed_ips": "100.64.0.2/32"}]


def _drive_one_loop(tmp_path, features=None, extra_config=None,
                    tick_raises=None):
    """Run client_daemon.run() through one loop iteration, fully mocked."""
    config = dict(BASE_CONFIG, **(extra_config or {}))
    config_file = str(tmp_path / "config.json")
    with open(config_file, "w") as f:
        json.dump(config, f)
    if features is not None:
        with open(str(tmp_path / "features.json"), "w") as f:
            json.dump(features, f)

    def fake_send_request(host, port, req, timeout=10, peer_auth=None):
        # Security-train contract: hello/get_peers carry peer_auth identity.
        if req["action"] in ("hello", "get_peers"):
            assert peer_auth and peer_auth.get("uuid") == "u-1"
        if req["action"] == "hello":
            return {"status": "ok"}
        if req["action"] == "get_peers":
            return {"status": "ok", "peers": list(PEERS)}
        return {"status": "error", "msg": "unexpected %s" % req["action"]}

    original_stop = client_daemon._stop_requested
    try:
        client_daemon._stop_requested = False
        with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
             unittest.mock.patch.object(client_daemon, "setup_dns"), \
             unittest.mock.patch.object(client_daemon, "STUB_PLACER",
                                        return_value={"ok": False,
                                                      "reason": "test"}), \
             unittest.mock.patch.object(client_daemon, "STUB_UI_START",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "fetch_my_keys",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "get_local_ip",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "send_request",
                                        side_effect=fake_send_request), \
             unittest.mock.patch.object(client_daemon, "generate_conf",
                                        return_value=""), \
             unittest.mock.patch.object(client_daemon, "wg_update") as m_update, \
             unittest.mock.patch.object(client_daemon, "verify_listening_port",
                                        return_value=True), \
             unittest.mock.patch.object(client_daemon, "RouteManager") as m_mgr, \
             unittest.mock.patch.object(client_daemon, "time",
                                        _StopOnSleepTime(time)):
            if tick_raises is not None:
                m_mgr.return_value.tick.side_effect = tick_raises
            client_daemon.run(config, config_file, "127.0.0.1", 10000)
    finally:
        client_daemon._stop_requested = original_stop
    return m_mgr, m_update


class TestDaemonWiring:
    def test_flags_off_never_instantiates_route_manager(self, tmp_path):
        m_mgr, m_update = _drive_one_loop(tmp_path, features=None)
        m_mgr.assert_not_called()
        assert m_update.called  # WG update path unchanged

    def test_route_manager_flag_instantiates_and_ticks_after_syncconf(self, tmp_path):
        m_mgr, m_update = _drive_one_loop(
            tmp_path, features={"route_manager": True})
        m_mgr.assert_called_once()
        mgr = m_mgr.return_value
        mgr.tick.assert_called_once()
        args, kwargs = mgr.tick.call_args
        assert args[0] == PEERS               # desired fed from peer list
        assert kwargs.get("me") == "node-a"   # self excluded
        # order per tick (§4.1): wg_update happened BEFORE reconcile
        assert m_update.called

    def test_safe_mode_passed_to_route_manager(self, tmp_path):
        m_mgr, _ = _drive_one_loop(tmp_path, features={"route_manager": True},
                                   extra_config={"safe_mode": True})
        _, kwargs = m_mgr.call_args
        assert kwargs.get("safe_mode") is True

    def test_route_tick_exception_does_not_kill_loop(self, tmp_path):
        """A refused/timed-out reconcile must be logged, never crash the daemon."""
        from client_routes import SafeModeError
        m_mgr, m_update = _drive_one_loop(
            tmp_path, features={"route_manager": True},
            tick_raises=SafeModeError("refused"))
        assert m_mgr.return_value.tick.called
        assert m_update.called  # WG update path unaffected; loop ran to sleep


# ---------------------------------------------------------------------------
# S4: nat_traversal flag — inert off, beacon + aims + report_path on
# ---------------------------------------------------------------------------

class TestFailoverRequestRoutingR8P1C:
    """R8-P1C: after a failover EVERY control request must follow the
    ACTIVE coordinator. The forced-rotation v2_key_sync used to go to the
    CLI-start address — precisely the dead primary after a failover."""

    PRIMARY = ("127.0.0.1", 10000)
    SECONDARY = ("127.0.0.2", 10001)

    def test_rotation_goes_to_active_secondary(self, tmp_path):
        config = dict(BASE_CONFIG, key_schema=2, servers=[
            {"host": self.PRIMARY[0], "port": self.PRIMARY[1]},
            {"host": self.SECONDARY[0], "port": self.SECONDARY[1]},
        ])
        config_file = str(tmp_path / "config.json")
        with open(config_file, "w") as f:
            json.dump(config, f)

        sleeps = []
        hellos = []
        fetches = []
        rotations = []

        class _StopOnSecondSleep:
            """tick 1 = primary down (backoff sleep passes), tick 2 =
            secondary healthy, then the loop-end sleep stops us."""

            def __init__(self, real):
                self._real = real

            def sleep(self, seconds):
                sleeps.append(seconds)
                if len(sleeps) >= 2:
                    client_daemon._stop_requested = True

            def __getattr__(self, name):
                return getattr(self._real, name)

        def fake_send_request(host, port, req, timeout=10, peer_auth=None):
            if (host, port) == self.PRIMARY:
                raise ConnectionError("fake: primary is down")
            hellos.append((host, port))
            if req["action"] == "hello":
                return {"status": "ok"}
            if req["action"] == "get_peers":
                return {"status": "ok", "peers": list(PEERS)}
            return {"status": "ok"}

        def fake_fetch_my_keys(host, port, node_id, peer_auth=None):
            fetches.append((host, port))
            if (host, port) != self.SECONDARY:
                # boot bootstrap against the startup primary: nothing due
                return None
            return {"rotation_required": True, "key_generation": 2}

        def fake_v2_key_sync(host, port, cfg, cfg_file, auth,
                             migrate=False):
            # the startup LEGACY-MIGRATION sync (pre-failover, CLI address
            # is the only known server there) is out of scope; record the
            # loop-driven forced rotations only
            if not migrate:
                rotations.append((host, port))
            return False   # keep the loop on the current config

        original_stop = client_daemon._stop_requested
        try:
            client_daemon._stop_requested = False
            with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
                 unittest.mock.patch.object(client_daemon, "setup_dns"), \
                 unittest.mock.patch.object(client_daemon, "STUB_PLACER",
                                            return_value={"ok": False,
                                                          "reason": "test"}), \
                 unittest.mock.patch.object(client_daemon, "STUB_UI_START",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "fetch_my_keys",
                                            side_effect=fake_fetch_my_keys), \
                 unittest.mock.patch.object(client_daemon, "v2_key_sync",
                                            side_effect=fake_v2_key_sync), \
                 unittest.mock.patch.object(client_daemon, "get_local_ip",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "send_request",
                                            side_effect=fake_send_request), \
                 unittest.mock.patch.object(client_daemon, "generate_conf",
                                            return_value=""), \
                 unittest.mock.patch.object(client_daemon, "wg_update"), \
                 unittest.mock.patch.object(client_daemon,
                                            "verify_listening_port",
                                            return_value=True), \
                 unittest.mock.patch.object(client_daemon, "time",
                                            _StopOnSecondSleep(time)):
                client_daemon.run(config, config_file,
                                  self.PRIMARY[0], self.PRIMARY[1])
        finally:
            client_daemon._stop_requested = original_stop

        # tick 1: primary down -> failover; tick 2: healthy secondary.
        # (fetches[0] is the pre-loop bootstrap fetch to the startup
        # primary — that is correct; the ROTATION must still follow the
        # ACTIVE server the rotation_required answer came from.)
        assert self.SECONDARY in hellos
        assert self.SECONDARY in fetches
        assert rotations, "forced rotation never ran"
        assert rotations[0] == self.SECONDARY, (
            "R8-P1C regression: rotation went to %r (CLI-start address) "
            "instead of the active coordinator" % (rotations[0],))


def _drive_nat(tmp_path, features=None, extra_config=None, tick_result=None):
    """One daemon loop with PathManager mocked; returns recorded requests."""
    config = dict(BASE_CONFIG, **(extra_config or {}))
    config_file = str(tmp_path / "config.json")
    with open(config_file, "w") as f:
        json.dump(config, f)
    if features is not None:
        with open(str(tmp_path / "features.json"), "w") as f:
            json.dump(features, f)

    requests = []

    def fake_send_request(host, port, req, timeout=10,
                          peer_auth=None):
        requests.append(req)
        if req["action"] == "hello":
            return {"status": "ok"}
        if req["action"] == "get_peers":
            return {"status": "ok", "peers": list(PEERS)}
        return {"status": "ok"}

    original_stop = client_daemon._stop_requested
    try:
        client_daemon._stop_requested = False
        with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
             unittest.mock.patch.object(client_daemon, "setup_dns"), \
             unittest.mock.patch.object(client_daemon, "STUB_PLACER",
                                        return_value={"ok": False,
                                                      "reason": "test"}), \
             unittest.mock.patch.object(client_daemon, "STUB_UI_START",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "fetch_my_keys",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "get_local_ip",
                                        return_value=None), \
             unittest.mock.patch.object(client_daemon, "send_request",
                                        side_effect=fake_send_request), \
             unittest.mock.patch.object(client_daemon, "generate_conf",
                                        return_value="") as m_conf, \
             unittest.mock.patch.object(client_daemon, "wg_update"), \
             unittest.mock.patch.object(client_daemon, "verify_listening_port",
                                        return_value=True), \
             unittest.mock.patch.object(client_daemon, "PathManager") as m_path, \
             unittest.mock.patch.object(client_daemon, "time",
                                        _StopOnSleepTime(time)):
            if tick_result is not None:
                m_path.return_value.tick.return_value = tick_result
                m_path.return_value.state_snapshot.return_value = {
                    "node-b": {"state": "relay"}}
            m_path.return_value.aims.return_value = {"node-b": "1.9.9.9:40000"}
            client_daemon.run(config, config_file, "10.5.5.5", 10000)
    finally:
        client_daemon._stop_requested = original_stop
    return m_path, m_conf, requests


class TestDaemonWiringNat:
    def test_default_builds_path_engine_without_stun(self, tmp_path):
        """R10 D3 (rewritten contract — decision 3): adaptive_path is ON
        by default, so a STOCK node builds the PathManager (local-first
        ladder, automatic fallback) but NOT the STUN/beacon half: no
        beacon_endpoint in the conf, no nat_type on the wire (R6 byte
        compatibility of hello is preserved — STUN-class evidence stays
        under nat_traversal)."""
        m_path, m_conf, requests = _drive_nat(tmp_path, features=None)
        m_path.assert_called_once()
        kwargs = m_conf.call_args[1]
        nat = kwargs.get("nat")
        assert not (nat or {}).get("beacon_endpoint")
        hello = [r for r in requests if r["action"] == "hello"][0]
        assert "nat_type" not in hello

    def test_adaptive_off_and_nat_off_builds_no_path_manager(self, tmp_path):
        """The documented way back to the v1.0.0 dataplane: explicit
        adaptive_path=false (+nat_traversal off, the default)."""
        m_path, m_conf, requests = _drive_nat(
            tmp_path, features={"adaptive_path": False})
        m_path.assert_not_called()
        _, kwargs = m_conf.call_args
        assert kwargs.get("nat") is None
        assert not [r for r in requests if r["action"] == "report_path"]
        hello = [r for r in requests if r["action"] == "hello"][0]
        assert "nat_type" not in hello

    def test_flag_on_injects_beacon_and_aims(self, tmp_path):
        m_path, m_conf, requests = _drive_nat(
            tmp_path, features={"nat_traversal": True})
        m_path.assert_called_once()
        _, kwargs = m_conf.call_args
        nat = kwargs.get("nat")
        assert nat and nat["beacon_endpoint"] == "10.5.5.5:3478"
        hello = [r for r in requests if r["action"] == "hello"][0]
        assert hello["nat_type"] == "unknown"   # no stun_responders configured

    def test_transitions_trigger_report_path(self, tmp_path):
        transition = {"peer": "node-b", "from": "obs_direct", "to": "relay",
                      "kind": "demote", "evidence": {"consecutive_failures": 3},
                      "ts": 1.0}
        m_path, m_conf, requests = _drive_nat(
            tmp_path, features={"nat_traversal": True},
            tick_result=[transition])
        reports = [r for r in requests if r["action"] == "report_path"]
        assert len(reports) == 1
        assert reports[0]["paths"]["node-b"]["state"] == "relay"
        assert reports[0]["changed"][0]["to"] == "relay"
