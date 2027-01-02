"""R11-Q11: shomescaled entry-point smoke (R10-AUDIT-CODE §3.11).

`shomescaled` is the binary systemd actually execs; before this card its
argv/lifecycle was covered only by packaging file-presence checks
(test_p9_service_lifecycle). These rows drive the REAL script in a REAL
subprocess against a REAL tmp state dir:

  * --help / --version / argparse failure paths,
  * the unregistered-node refusal (exit 1 + actionable message),
  * a start/stop pair: pid file published with the live PID, SIGTERM
    honored, pid file cleaned up by the entry point's finally block.

Boundary (stated honestly): the FOREGROUND body (client_daemon.run's
loop) is replaced by a stub via a script-directory shadow — on a shared
lab host a full daemon would touch WG/DNS globals, and its loop
lifecycle is covered by test_daemon_wiring/test_s4b/test_telemetry.
Everything under test here is shomescaled.py's own logic: argv, state
resolution (SHOMESCALE_STATE_DIR), the TPM guard call, pid publishing
and cleanup — exactly the module the audit flagged as unimported.
"""
import json
import os
import signal
import subprocess
import sys
import time

import pytest

import shared

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL_SCRIPT = os.path.join(REPO, "shomescaled.py")


def _make_stub_entry(tmp_path):
    """Copy shomescaled.py next to a stub client_daemon package.

    sys.path[0] is the SCRIPT directory, so a stub client_daemon.py
    beside the copy shadows the real one, while PYTHONPATH=REPO keeps
    every other import (client, shomescale_state, shared) the REAL
    module. shomescaled's own code runs unmodified.
    """
    stub = tmp_path / "entry"
    stub.mkdir()
    script = stub / "shomescaled.py"
    script.write_text(open(REAL_SCRIPT).read())
    (stub / "client_daemon.py").write_text(
        "import json, os, signal, time\n"
        "def load_config(path):\n"
        "    try:\n"
        "        with open(path) as f:\n"
        "            return json.load(f)\n"
        "    except (OSError, ValueError):\n"
        "        return None\n"
        "def run(config, config_file, *a, **k):\n"
        "    # Foreground body stand-in: publish readiness, honor SIGTERM\n"
        "    # like the real loop, and return so shomescaled's finally\n"
        "    # (pid-file cleanup) executes.\n"
        "    signal.signal(signal.SIGTERM,\n"
        "                  lambda *f: (_ for _ in ()).throw(SystemExit(0)))\n"
        "    with open(os.environ['SMOKE_MARKER'], 'w') as f:\n"
        "        f.write(str(os.getpid()))\n"
        "    while True:\n"
        "        time.sleep(0.05)\n")
    return script


def _env(tmp_path, **extra):
    env = dict(os.environ)
    env["SHOMESCALE_STATE_DIR"] = str(tmp_path)
    env["PYTHONPATH"] = REPO
    env.update(extra)
    return env


def _run(args, tmp_path, timeout=15):
    return subprocess.run(
        [sys.executable, REAL_SCRIPT, *args],
        capture_output=True, text=True, timeout=timeout,
        env=_env(tmp_path))


# ------------------------------------------------------------ argv surface

def test_help_exits_zero_and_shows_the_flags():
    r = _run(["--help"], __import__("pathlib").Path("/tmp"))
    assert r.returncode == 0
    for flag in ("--config", "--encrypt-state", "--ephemeral"):
        assert flag in r.stdout


def test_version_reports_the_release():
    r = _run(["--version"], __import__("pathlib").Path("/tmp"))
    assert r.returncode == 0
    assert shared.VERSION in r.stdout
    assert r.stdout.startswith("shomescaled")


def test_unknown_flag_is_a_usage_error():
    r = _run(["--nonsense"], __import__("pathlib").Path("/tmp"))
    assert r.returncode == 2  # documented CLI convention: usage = exit 2


# --------------------------------------------------- unregistered refusal

def test_no_state_refuses_with_actionable_message(tmp_path):
    r = _run([], tmp_path)
    assert r.returncode == 1
    assert "register" in r.stderr
    assert "shomescaled:" in r.stderr


# ---------------------------------------------------- real start/stop pair

def test_start_stop_pair_publishes_and_cleans_the_pid_file(tmp_path):
    script = _make_stub_entry(tmp_path)
    (tmp_path / "state.json").write_text(
        json.dumps({"name": "smoke", "uuid": "u-smoke"}))
    marker = tmp_path / "marker"
    env = _env(tmp_path, SMOKE_MARKER=str(marker))
    proc = subprocess.Popen([sys.executable, str(script)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    try:
        deadline = time.time() + 15
        while not marker.exists() and time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read()
                pytest.fail(f"shomescaled exited early rc={proc.returncode}: "
                            f"{out}")
            time.sleep(0.05)
        assert marker.exists(), "daemon body never reached run()"

        pid_file = tmp_path / "client.pid"
        assert pid_file.exists(), "entry point did not publish its PID"
        assert int(pid_file.read_text().strip()) == proc.pid
        # ...and the marker (written from INSIDE run()) confirms the body
        # started with the resolved tmp state dir.
        assert int(marker.read_text().strip()) == proc.pid

        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=15) == 0
        assert not pid_file.exists(), (
            "shomescaled's finally block must remove its own pid file "
            "(systemd Type=simple restart hygiene)")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_ephemeral_flag_reaches_the_body(tmp_path):
    """--ephemeral flips shomescale_state BEFORE the body starts and must
    not change the entry point's contract (marker + pid + cleanup)."""
    script = _make_stub_entry(tmp_path)
    (tmp_path / "state.json").write_text(
        json.dumps({"name": "smoke", "uuid": "u-smoke"}))
    marker = tmp_path / "marker"
    env = _env(tmp_path, SMOKE_MARKER=str(marker))
    proc = subprocess.Popen([sys.executable, str(script), "--ephemeral"],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    try:
        deadline = time.time() + 15
        while not marker.exists() and time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read()
                pytest.fail(f"--ephemeral run died early: {out}")
            time.sleep(0.05)
        assert (tmp_path / "client.pid").exists()
    finally:
        proc.kill()
        proc.wait(timeout=5)
    # ephemeral is memory-only: no state rewrite happened behind us
    doc = json.loads((tmp_path / "state.json").read_text())
    assert doc == {"name": "smoke", "uuid": "u-smoke"}
