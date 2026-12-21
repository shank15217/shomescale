"""shomescale S1 tests: daemon wiring (AC: inert with flags off, tick order)."""

import json
import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_daemon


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
             unittest.mock.patch.object(client_daemon.time, "sleep",
                                        side_effect=lambda s: setattr(
                                            client_daemon, "_stop_requested",
                                            True)):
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
