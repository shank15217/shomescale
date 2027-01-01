"""Guard tests for the R10-AUDIT-CODE Q2 time budget (t_0e29f46d).

These fail if the anti-hang machinery is silently removed:

* pytest-timeout active with the 120 s / thread-method ini budget;
* the netns 900 s boost hook behaves (boost, explicit-marker override,
  non-netns untouched) and is wired into tests/conftest.py;
* every top-level tests/test_netns_*.py carries pytest.mark.netns (the
  marker the CI `-m` filter deselects on; drift here re-exposes the tier);
* an end-to-end collection of a netns-marked file shows every netns item
  wearing a timeout marker;
* client_path._ns_run / _qah_lab_ready cannot issue an unbounded
  subprocess (the py-spy wedge frame from the audit).
"""

import glob
import os
import subprocess
import sys

import pytest

import client_path
from tests.time_budget import (NETNS_TIMEOUT_SECONDS, boost_netns_timeouts,
                               netns_timeout_marker_needed)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# ini budget
# --------------------------------------------------------------------------
class TestIniBudget:
    def test_pytest_timeout_plugin_active(self, pytestconfig):
        # getini raises ValueError when the plugin is not installed —
        # that failure IS the guard for the dependency being dropped.
        assert float(pytestconfig.getini("timeout")) == 120.0
        assert pytestconfig.getini("timeout_method") == "thread"

    def test_conftest_wires_boost_hook(self):
        src = open(os.path.join(REPO_ROOT, "tests", "conftest.py")).read()
        assert "boost_netns_timeouts" in src


# --------------------------------------------------------------------------
# boost hook unit behaviour
# --------------------------------------------------------------------------
class _FakeItem:
    def __init__(self, markers):
        self.own_markers = list(markers)

    def get_closest_marker(self, name):
        for m in reversed(self.own_markers):
            if m.name == name:
                return m
        return None

    def add_marker(self, marker):
        self.own_markers.append(marker)


class TestBoostNetnsTimeouts:
    def test_netns_item_boosted_to_900(self):
        item = _FakeItem([pytest.mark.netns])
        assert boost_netns_timeouts([item]) == 1
        m = item.get_closest_marker("timeout")
        assert m is not None and m.args == (NETNS_TIMEOUT_SECONDS,)

    def test_explicit_timeout_marker_wins(self):
        item = _FakeItem([pytest.mark.netns, pytest.mark.timeout(30)])
        assert boost_netns_timeouts([item]) == 0
        assert item.get_closest_marker("timeout").args == (30,)

    def test_plain_item_untouched(self):
        item = _FakeItem([])
        assert boost_netns_timeouts([item]) == 0
        assert item.get_closest_marker("timeout") is None
        assert not netns_timeout_marker_needed(item)

    def test_900_matches_nat04_bound(self):
        # tests/acceptance/test_nat_relay_matrix.py waits up to 900 s in
        # NAT-04; the boost must stay >= that bound.
        assert NETNS_TIMEOUT_SECONDS >= 900


# --------------------------------------------------------------------------
# marker drift guard: the CI filter only sees the `netns` marker
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    sorted(glob.glob(os.path.join(REPO_ROOT, "tests", "test_netns_*.py"))),
)
def test_top_level_netns_files_carry_netns_marker(path):
    src = open(path).read()
    assert "pytest.mark.netns" in src, (
        "%s matches test_netns_* but lacks pytest.mark.netns — CI's "
        '`-m "not netns and not container"` would run it on a root host'
        % os.path.basename(path))


# --------------------------------------------------------------------------
# end-to-end: a real netns-marked collection carries timeout markers
# --------------------------------------------------------------------------
def test_collected_netns_items_wear_timeout_marker(tmp_path):
    probe = tmp_path / "qah_probe_plugin.py"
    probe.write_text(
        "import pytest\n"
        "@pytest.hookimpl(trylast=True)\n"
        "def pytest_collection_modifyitems(items):\n"
        "    bad = [i.nodeid for i in items\n"
        "           if i.get_closest_marker('netns')\n"
        "           and i.get_closest_marker('timeout') is None]\n"
        "    if bad:\n"
        "        raise RuntimeError('netns items without timeout: %r' % bad[:5])\n")
    env = dict(os.environ, PYTHONPATH=REPO_ROOT + os.pathsep + str(tmp_path))
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "qah_probe_plugin",
         "tests/acceptance/test_f1_netns.py", "--collect-only", "-q",
         "-p", "no:cacheprovider"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    assert "collected" in (r.stdout + r.stderr).lower()


# --------------------------------------------------------------------------
# client_path lab probes are bounded
# --------------------------------------------------------------------------
class _Ok:
    returncode = 0
    stdout = ""
    stderr = ""


def test_ns_run_passes_timeout(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        seen["cmd"] = cmd
        return _Ok()

    monkeypatch.setattr(client_path.subprocess, "run", fake_run)
    rc, _out = client_path._ns_run("qah-client", ["true"])
    assert rc == 0
    assert seen.get("timeout") == client_path._NS_RUN_TIMEOUT


def test_ns_run_timeout_returns_bounded_error(monkeypatch):
    def fake_run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(client_path.subprocess, "run", fake_run)
    rc, out = client_path._ns_run("qah-mid", ["wg", "show"])
    assert rc == 124
    assert "timed out" in out


def test_qah_lab_ready_timeout_returns_false(monkeypatch):
    def fake_run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(client_path.subprocess, "run", fake_run)
    assert client_path._qah_lab_ready() is False


def test_qah_lab_ready_passes_timeout(monkeypatch):
    seen = {}

    class _List(_Ok):
        stdout = "qah-client\nqah-mid\n"

    def fake_run(cmd, **kw):
        seen.update(kw)
        return _List()

    monkeypatch.setattr(client_path.subprocess, "run", fake_run)
    assert client_path._qah_lab_ready() is True
    assert seen.get("timeout") == client_path._QAH_LIST_TIMEOUT
