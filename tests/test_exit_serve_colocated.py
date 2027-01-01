"""R10-M3 unit lane: co-located mesh (wg0) + exit (wg-exit0) port rules.

Two WireGuard interfaces in one network namespace cannot bind the same
UDP port. With both shipped defaults at 51820 a node that joins the mesh
AND serves exit clients died inside wg-quick-up (audit t_1122cfc9 M3:
"loud but preordained"). enable_exit_serving must now REFUSE before
touching anything, pointing at the documented split
(mesh keeps 51820, exit moves — e.g. --listen-port 51821).

The real-kernel split-port proof lives in
tests/test_netns_colocated_ports.py (SKIP-guarded netns tier).
"""

import os
import subprocess

import pytest

import client_exit

PRIV = "MUmC2Lcb4BbVvnKJxTPjCm+RRpe4gDuGrzkL7mEVl/djYSu2OdQ2Pa30="
EXIT_IP = "100.64.71.1"


@pytest.fixture(autouse=True)
def _hermetic_apparmor(monkeypatch):
    monkeypatch.setattr(client_exit, "apparmor_confines_wg_quick",
                        lambda path=None: False)


def _cp(argv, rc=0, out=""):
    return subprocess.CompletedProcess(argv, rc, out, "")


WG0_UP = "interface: wg0\n  listening port: %d\n"


def _runner(wg0_port=None, sentinel_after_gate=False):
    """Answers only the three gate probes; anything else means the code
    proceeded past the port checks."""
    def run(cmd):
        argv = [str(a) for a in cmd]
        if argv[:3] == ["wg", "show", "wg0"]:
            return (_cp(argv, 0, WG0_UP % wg0_port) if wg0_port
                    else _cp(argv, 1, "Device not found"))
        if argv[:2] == ["wg", "show"]:        # wg-exit0: not up
            return _cp(argv, 1, "Device not found")
        if argv[:3] == ["ip", "link", "show"]:  # wg-exit0: not up
            return _cp(argv, 1, "Cannot find device")
        if sentinel_after_gate:
            raise RuntimeError("past-gate:%s" % argv[:3])
        raise AssertionError("unexpected command %r" % argv)
    return run


def _enable(tmp_path, run, listen_port):
    return client_exit.enable_exit_serving(
        privkey=PRIV, exit_ip=EXIT_IP, client_peers=[],
        dataplane={"clients": {}}, listen_port=listen_port,
        conf_dir=str(tmp_path), run=run,
        nft_path=str(tmp_path / "serve.nft"),
        ct_nft_path=str(tmp_path / "serve-ct.nft"),
        rt_tables_path=str(tmp_path / "rt_tables"))


class TestColocatedPortGate:
    def test_same_port_as_wg0_refused_before_any_side_effect(self, tmp_path):
        run = _runner(wg0_port=51820)
        res = _enable(tmp_path, run, listen_port=51820)
        assert res["ok"] is False and res.get("refused") is True
        msg = " ".join(res["failures"])
        assert "wg0" in msg and "51820" in msg and "51821" in msg
        assert os.listdir(tmp_path) == []      # ZERO residue

    def test_split_port_proceeds_past_the_gate(self, tmp_path):
        run = _runner(wg0_port=51820, sentinel_after_gate=True)
        with pytest.raises(RuntimeError, match="past-gate"):
            _enable(tmp_path, run, listen_port=51821)

    def test_absent_wg0_never_blocks_serve(self, tmp_path):
        run = _runner(wg0_port=None, sentinel_after_gate=True)
        with pytest.raises(RuntimeError, match="past-gate"):
            _enable(tmp_path, run, listen_port=51820)

    def test_mesh_port_reads_only_the_named_interface(self):
        # A harness/foreign `wg show` echo naming wg-exit0 must never be
        # taken for mesh state.
        def run(cmd):
            return _cp(cmd, 0, "interface: wg-exit0\n  listening port: 51820\n")
        assert client_exit._mesh_listen_port(run) is None

    def test_mesh_port_parses_real_output(self):
        def run(cmd):
            return _cp(cmd, 0, WG0_UP % 51822)
        assert client_exit._mesh_listen_port(run) == 51822
