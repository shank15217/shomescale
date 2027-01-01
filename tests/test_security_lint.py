"""R11-Q7 / R11-Q6 regression tests: security-lint triage.

Pins the behaviour behind the S-rule allowlist:
  * shomescale_lifecycle._safe_extract refuses malicious tar members
    (path traversal, absolute paths, symlinks, hardlinks, devices,
    fifos) and still extracts plain files/dirs;
  * RouterApplier._apply_sysctl never writes the old world-writable
    /tmp literal (S108 fix: mkstemp, 0600);
  * client_routes.FABRIC_DIR is not under /tmp;
  * the API/server 500-send best-effort paths still swallow (handler
    survival) — the S110 allowlist keeps semantics, this test keeps the
    handler alive.
"""
import gzip
import io
import os
import stat
import tarfile

import pytest

import shomescale_lifecycle


def _reg_member(name, data=b""):
    m = tarfile.TarInfo(name)
    m.type = tarfile.REGTYPE
    m.size = len(data)
    m.mode = 0o644
    return m


def _add(tf, m, data=b""):
    # TarInfo uses __slots__ — carry the payload in the call, not on it.
    if m.isfile():
        m.size = len(data)
        tf.addfile(m, io.BytesIO(data))
    else:
        m.size = 0
        tf.addfile(m, None)


def _build(maker):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        maker(tf)
    gz = io.BytesIO(gzip.compress(raw.getvalue()))
    return tarfile.open(fileobj=gz, mode="r:gz")


class TestSafeExtract:
    def test_benign_archive_extracts(self, tmp_path):
        def maker(tf):
            m = _reg_member("shared.py")
            _add(tf, m, b"VERSION = '9.9'\n")
            d = tarfile.TarInfo("pkg")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            _add(tf, d)
            m2 = _reg_member("pkg/mod.py")
            _add(tf, m2, b"x = 1\n")
        with _build(maker) as tf:
            shomescale_lifecycle._safe_extract(tf, str(tmp_path))
        assert (tmp_path / "shared.py").read_bytes() == b"VERSION = '9.9'\n"
        assert (tmp_path / "pkg" / "mod.py").read_bytes() == b"x = 1\n"

    def test_refuses_parent_traversal(self, tmp_path):
        def maker(tf):
            _add(tf, _reg_member("pkg/../../evil"), b"evil")
        with _build(maker) as tf:
            with pytest.raises(SystemExit, match="path traversal"):
                shomescale_lifecycle._safe_extract(tf, str(tmp_path))
        assert not (tmp_path.parent / "evil").exists()
        assert not list(tmp_path.iterdir())

    def test_refuses_absolute_member(self, tmp_path):
        def maker(tf):
            _add(tf, _reg_member("/etc/evil"), b"evil")
        with _build(maker) as tf:
            with pytest.raises(SystemExit, match="path traversal"):
                shomescale_lifecycle._safe_extract(tf, str(tmp_path))

    def test_refuses_dotdot_at_root(self, tmp_path):
        def maker(tf):
            _add(tf, _reg_member("../evil"), b"evil")
        with _build(maker) as tf:
            with pytest.raises(SystemExit, match="path traversal"):
                shomescale_lifecycle._safe_extract(tf, str(tmp_path))

    def test_refuses_symlink_member(self, tmp_path):
        def maker(tf):
            _add(tf, _reg_member("shared.py"), b"ok")
            link = tarfile.TarInfo("escape")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/shadow"
            _add(tf, link)
        with _build(maker) as tf:
            with pytest.raises(SystemExit, match="non-regular member"):
                shomescale_lifecycle._safe_extract(tf, str(tmp_path))
        assert not (tmp_path / "escape").exists()

    def test_refuses_hardlink_member(self, tmp_path):
        def maker(tf):
            _add(tf, _reg_member("shared.py"), b"ok")
            link = tarfile.TarInfo("hlink")
            link.type = tarfile.LNKTYPE
            link.linkname = "/etc/passwd"
            _add(tf, link)
        with _build(maker) as tf:
            with pytest.raises(SystemExit, match="non-regular member"):
                shomescale_lifecycle._safe_extract(tf, str(tmp_path))

    def test_refuses_device_and_fifo_members(self, tmp_path):
        for mtype in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            def maker(tf, _t=mtype):
                special = tarfile.TarInfo("special")
                special.type = _t
                _add(tf, special)
            with _build(maker) as tf:
                with pytest.raises(SystemExit, match="non-regular member"):
                    shomescale_lifecycle._safe_extract(tf, str(tmp_path))
        assert not list(tmp_path.iterdir())


class TestNoTmpLiterals:
    def test_router_sysctl_apply_uses_private_temp(self, tmp_path):
        """sysctl_dest unset -> mkstemp (0600, unpredictable), not the
        old /tmp/shomescale-router.sysctl literal (S108)."""
        import client_router
        seen = {}

        def runner(argv):
            if argv[0] == "sysctl" and argv[1] == "-p":
                seen["path"] = argv[2]
                return 0, ""
            return 0, "1"  # net.ipv4.ip_forward

        ap = client_router.RouterApplier(runner=runner,
                                         nft_dest=str(tmp_path / "x.nft"),
                                         sysctl_dest="")
        assert ap._apply_sysctl([]), "sysctl apply must succeed with mkstemp"
        path = seen["path"]
        assert path != "/tmp/shomescale-router.sysctl"
        assert not path.startswith("/tmp/shomescale-router.sysctl")
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == 0o600, oct(mode)
        os.unlink(path)

    def test_fabric_dir_not_world_writable_tmp(self):
        import client_routes
        assert not client_routes.FABRIC_DIR.startswith("/tmp/")


class TestSilent500PathsSurvive:
    def test_api_handler_survives_broken_500_send(self):
        """The outer handler must not re-raise when writing the 500 also
        fails (shomescale_api:2084 allowlisted swallow + debug log)."""
        import shomescale_api

        src = open(shomescale_api.__file__).read()
        assert "could not send API 500" in src  # annotation in place
        # behaviourally: _serve_conn-style wrapper is exercised by
        # tests/test_api_v1.py; here pin the triage invariant instead —
        # the except body must not contain a bare re-raise.
        marker = "could not send API 500"
        i = src.index(marker)
        assert "raise" not in src[i:i + 200]

    def test_server_handler_annotates_lost_500(self):
        import server
        src = open(server.__file__).read()
        assert "could not send 500 response" in src
