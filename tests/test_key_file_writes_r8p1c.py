"""R8-P1C: private-key-bearing files are 0600 AT CREATION and published
atomically — under the permissive umask the daemon used to run with
(umask 0) an open(path, "w") was world-readable until its chmod, and a
crash between write and rename truncated the live conf."""
import os
import stat
import subprocess
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest  # noqa: E402

import client_daemon  # noqa: E402
import client_exit  # noqa: E402
import client_wireguard  # noqa: E402


@pytest.fixture
def umask_0():
    old = os.umask(0)
    try:
        yield
    finally:
        os.umask(old)


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class TestAtomicKeyWrites:
    def test_wg_conf_is_0600_under_umask_0(self, tmp_path, umask_0):
        path = str(tmp_path / "wg0.conf")
        client_wireguard._write_conf(path, "PrivateKey = secret\n")
        assert mode(path) == 0o600
        assert os.listdir(tmp_path) == ["wg0.conf"]   # no temp residue

    def test_wg_conf_never_truncates_and_sweeps_on_failure(self, tmp_path,
                                                           umask_0):
        path = str(tmp_path / "wg0.conf")
        client_wireguard._write_conf(path, "OLD")
        # simulate the crash window: the publish never happens
        with unittest.mock.patch("os.replace",
                                 side_effect=OSError("boom")):
            with pytest.raises(OSError):
                client_wireguard._write_conf(path, "NEW")
        with open(path) as f:
            assert f.read() == "OLD"        # live conf untouched
        assert os.listdir(tmp_path) == ["wg0.conf"]   # temp swept

    def test_reapply_replaces_atomically(self, tmp_path, umask_0):
        path = str(tmp_path / "wg0.conf")
        client_wireguard._write_conf(path, "A")
        client_wireguard._write_conf(path, "BB")
        with open(path) as f:
            assert f.read() == "BB"
        assert mode(path) == 0o600
        assert os.listdir(tmp_path) == ["wg0.conf"]

    def test_exit_conf_is_0600_under_umask_0(self, tmp_path, umask_0):
        p = client_exit.write_exit_conf("PrivateKey = secret\n",
                                        conf_dir=str(tmp_path))
        assert mode(p) == 0o600
        # the fixed-name .tmp was published away, not left behind
        assert os.listdir(tmp_path) == ["wg-exit0.conf"]

    def test_serve_disable_sweeps_tmp_key_orphan(self, tmp_path):
        """A killed atomic write leaves wg-exit0.conf.tmp holding the
        PRIVATE KEY; serving teardown sweeps it like the .sync orphan."""
        (tmp_path / "wg-exit0.conf.tmp").write_text("PrivateKey = orphan\n")

        def null_run(cmd):
            return subprocess.CompletedProcess([str(c) for c in cmd],
                                               1, "", "")
        res = client_exit.disable_exit_serving(
            run=null_run, conf_path=str(tmp_path / "wg-exit0.conf"))
        assert res["ok"], res
        assert not (tmp_path / "wg-exit0.conf.tmp").exists()


class TestDaemonUmask:
    def test_daemonize_keeps_umask_077(self, tmp_path):
        seen = []

        def fake_fork():
            return 0            # always the child: run the daemon side

        def fake_umask(mask):
            seen.append(mask)
            return 0o022

        with unittest.mock.patch("os.fork", fake_fork), \
             unittest.mock.patch("os.setsid"), \
             unittest.mock.patch("os.chdir"), \
             unittest.mock.patch("os.umask", fake_umask), \
             unittest.mock.patch("os.dup2"), \
             unittest.mock.patch.object(client_daemon.sys, "stdin",
                                        unittest.mock.MagicMock()), \
             unittest.mock.patch.object(client_daemon.sys, "stdout",
                                        unittest.mock.MagicMock()), \
             unittest.mock.patch.object(client_daemon.sys, "stderr",
                                        unittest.mock.MagicMock()):
            client_daemon.daemonize(str(tmp_path / "d.log"),
                                    str(tmp_path / "d.pid"))
        assert seen == [0o077], (
            "R8-P1C regression: daemonize umask %r — umask(0) made every "
            "implicit-mode file (and every pre-chmod temp) world-readable"
            % (seen,))
