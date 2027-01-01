"""S4b: path-state persistence and ``shomescale diag`` ladder surfacing.

AC5: ``shomescale diag`` must show per-peer tier + evidence (the rendered
block itself is golden-tested in test_golden_files.py; here we prove the
plumbing — the daemon writes path_state.json atomically next to the
config, and cmd_diag reads and prints it).
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client
import client_daemon
from client_path import (HYSTERESIS, RELAY_TLS, OBSERVED_DIRECT, PathManager)

PUB = "abcd1234pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYpUB="
REL_EP = "198.51.100.2:51820"


def _snapshot():
    return {
        "node-b": {
            "state": RELAY_TLS, "aim": RELAY_TLS,
            "aim_endpoint": REL_EP,
            "ladder": [OBSERVED_DIRECT, RELAY_TLS],
            "fails": 0, "cooldown": 60.0,
            "evidence": {"tier": RELAY_TLS, "assumed": False,
                         "last_handshake_age": 4.0, "rx_bytes": 999,
                         "endpoint": REL_EP, "consecutive_failures": 0},
            "last_transition": None, "netcheck": None,
        },
    }


class _FakePM:
    def __init__(self, snap):
        self.snap = snap

    def state_snapshot(self):
        return self.snap


class TestDaemonSnapshotFile:
    def test_write_path_state_atomic_roundtrip(self, tmp_path):
        cfg = tmp_path / "shomescale.json"
        cfg.write_text("{}")
        client_daemon._write_path_state(_FakePM(_snapshot()), str(cfg),
                                        force=True)
        dst = tmp_path / "path_state.json"
        payload = json.loads(dst.read_text())
        assert payload["thresholds"] == HYSTERESIS
        assert payload["peers"]["node-b"]["state"] == RELAY_TLS
        assert payload["updated"] > 0
        assert not (tmp_path / "path_state.json.tmp").exists()
        # mode 0600: telemetry rides next to the private key
        assert (dst.stat().st_mode & 0o777) == 0o600

    def test_throttle_skips_reruns_without_force(self, tmp_path):
        cfg = tmp_path / "shomescale.json"
        cfg.write_text("{}")
        pm = _FakePM(_snapshot())
        client_daemon._write_path_state(pm, str(cfg), force=True)
        first = (tmp_path / "path_state.json").read_text()
        pm.snap["node-b"]["state"] = OBSERVED_DIRECT
        client_daemon._write_path_state(pm, str(cfg))     # throttled
        assert (tmp_path / "path_state.json").read_text() == first
        client_daemon._write_path_state(pm, str(cfg), force=True)
        assert "OBSERVED_DIRECT" in (tmp_path / "path_state.json").read_text()

    def test_write_never_raises_on_unwritable_dir(self, tmp_path):
        # best-effort: diagnostics must never take the data plane down
        client_daemon._write_path_state(
            _FakePM(_snapshot()), "/nonexistent-root-dir/x/shomescale.json",
            force=True)


class TestDiagLadder:
    def test_diag_prints_tier_and_evidence(self, tmp_path, capsys):
        cfg = tmp_path / "shomescale.json"
        cfg.write_text("{}")
        (tmp_path / "path_state.json").write_text(json.dumps(
            {"thresholds": HYSTERESIS, "updated": 1797000000.0,
             "peers": _snapshot()}))
        paths = {"config": str(cfg), "wg_conf": str(tmp_path / "wg0.conf")}
        client.cmd_diag(paths)
        out = capsys.readouterr().out
        assert "node-b: tier=RELAY_TLS aim=RELAY_TLS@" + REL_EP in out
        assert "evidence: last_handshake_age=4.0 rx_bytes=999" in out
        assert "updated: 1797000000.0" in out

    def test_diag_missing_path_state_is_explicit(self, tmp_path, capsys):
        cfg = tmp_path / "shomescale.json"
        cfg.write_text("{}")
        paths = {"config": str(cfg), "wg_conf": str(tmp_path / "wg0.conf")}
        client.cmd_diag(paths)
        out = capsys.readouterr().out
        assert "no path state yet" in out

    def test_daemon_writes_snapshot_for_diag(self, tmp_path):
        # end-to-end shape check: a real PathManager snapshot renders and
        # round-trips through the file the daemon writes
        clock = {"t": 1000.0}
        pm = PathManager(runner=lambda argv: (1, ""),
                         clock=lambda: clock["t"], wall=lambda: clock["t"])
        pm.sync(pm.peer_contexts([{"name": "b", "pubkey": PUB,
                                   "endpoint": REL_EP}],
                                 exclude_name="me"))
        cfg = tmp_path / "shomescale.json"
        cfg.write_text("{}")
        client_daemon._write_path_state(pm, str(cfg), force=True)
        payload = json.loads((tmp_path / "path_state.json").read_text())
        # R10 D1: a bare directory endpoint is the PUBLIC_DIRECT rung
        # (it was mislabelled RELAY_TLS pre-R10)
        assert payload["peers"]["b"]["state"] == "PUBLIC_DIRECT"
        assert payload["peers"]["b"]["aim_endpoint"] == REL_EP
        assert os.path.exists(tmp_path / "path_state.json")
