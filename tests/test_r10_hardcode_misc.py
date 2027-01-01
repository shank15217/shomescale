"""R10 misc hardcode fixes: probe timeout hoist, wait-timeout env,
signature-verified third-party RPM bootstrap (M8/M10 + §2 minors)."""

import inspect
import re
import subprocess
import types

import pytest

import client_daemon
import client_wireguard as cw
import client
import shared


# ---------------------------------------------------------------- §2: hoist
def test_dns_probe_timeout_is_a_named_constant():
    assert client_daemon.DNS_PROBE_TIMEOUT == 1.5
    src = inspect.getsource(client_daemon)
    assert "timeout=1.5" not in src, (
        "inline probe timeout re-spawned — use DNS_PROBE_TIMEOUT")


# --------------------------------------------------------------- M10: wait
class TestWaitTimeoutEnv:
    def test_default_without_env(self):
        assert client._wait_timeout_default(env={}) == 10.0

    def test_env_override(self):
        assert client._wait_timeout_default(
            env={"SHOMESCALE_WAIT_TIMEOUT": "45.5"}) == 45.5

    def test_bad_env_warns_and_falls_back(self, capsys):
        assert client._wait_timeout_default(
            env={"SHOMESCALE_WAIT_TIMEOUT": "five minutes"}) == 10.0
        assert "SHOMESCALE_WAIT_TIMEOUT" in capsys.readouterr().err

    def test_empty_env_uses_default(self):
        assert client._wait_timeout_default(
            env={"SHOMESCALE_WAIT_TIMEOUT": "  "}) == 10.0


# ---------------------------------------------------------------- M8: RPM
class _RecSubprocess:
    """Stand-in for subprocess inside client_wireguard (never patched
    globally — we replace the MODULE attribute)."""

    def __init__(self, checksig_ok=True):
        self.checksig_ok = checksig_ok
        self.calls = []

    def check_call(self, cmd, **kw):
        self.calls.append([str(c) for c in cmd])

    def run(self, cmd, **kw):
        argv = [str(c) for c in cmd]
        self.calls.append(argv)
        out = ("digests signatures OK" if self.checksig_ok
               else "digests signatures NOT OK")
        return subprocess.CompletedProcess(argv, 0, out, "")


def _fake_module(rec):
    return types.SimpleNamespace(check_call=rec.check_call, run=rec.run,
                                 TimeoutExpired=subprocess.TimeoutExpired)


def _patch_runner(monkeypatch, rec):
    # R11-Q1 re-seam: the bootstrap now runs through shared.run_tool /
    # client_wireguard._tool (bounded), so the recorder stands in for
    # shared's subprocess module, not client_wireguard's.
    monkeypatch.setattr(shared, "_subprocess", _fake_module(rec))


def test_verified_rpm_installs_only_local_copy_after_sig_ok(monkeypatch):
    rec = _RecSubprocess(checksig_ok=True)
    _patch_runner(monkeypatch, rec)
    cw._install_verified_rpm("https://example.org/release.rpm",
                             "https://example.org/KEY", "test release")
    kinds = [c[0] for c in rec.calls]
    assert kinds == ["curl", "curl", "rpm", "rpm", "dnf"]
    assert rec.calls[2][:2] == ["rpm", "--import"]
    assert rec.calls[3][:2] == ["rpm", "--checksig"]
    dnf = rec.calls[4]
    assert dnf[:3] == ["dnf", "install", "-y"]
    assert not dnf[3].startswith("http"), \
        "dnf must install the VERIFIED LOCAL file, never a bare URL"


def test_bad_signature_aborts_before_install(monkeypatch):
    rec = _RecSubprocess(checksig_ok=False)
    _patch_runner(monkeypatch, rec)
    with pytest.raises(SystemExit):
        cw._install_verified_rpm("https://example.org/release.rpm",
                                 "https://example.org/KEY", "test release")
    assert not any(c[0] == "dnf" for c in rec.calls), \
        "a package that fails --checksig must never reach dnf"


def test_elrepo_urls_are_pinned_release_constants():
    assert cw.ELREPO_RELEASE_RPM == (
        "https://www.elrepo.org/elrepo-release-8.el8.elrepo.noarch.rpm")
    assert cw.ELREPO_GPG_KEY == (
        "https://www.elrepo.org/RPM-GPG-KEY-elrepo.org")
    src = inspect.getsource(cw)
    # Third-party hosts may appear ONLY as the pinned constants above —
    # no ad-hoc URL may be re-introduced into a dnf invocation.
    urls = set(re.findall(r"https://[a-z0-9.-]+", src))
    assert urls == {"https://www.elrepo.org",
                    "https://dl.fedoraproject.org"}, urls
    assert not re.search(r"check_call\(\[[^\]]*https://", src), \
        "bare-URL install re-spawned — route through _install_verified_rpm"
