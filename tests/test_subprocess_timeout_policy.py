"""R11-Q1 — subprocess timeout policy gate + unit tests.

The audit (R10-AUDIT-CODE 3.1) found 203/231 subprocess sites with no
``timeout=`` — including the adaptive ladder's own ``wg show`` probe
runner — and reproduced a full-suite hang whose py-spy frame was an
unbounded ``subprocess.run`` inside a transport ping. The rule this file
pins down:

* every one-shot CLI call in a runtime module passes an explicit
  ``timeout=`` (static AST gate below; ``shared.run_tool`` additionally
  makes the keyword mandatory at the call level);
* the ladder probe budget is strictly below one probe tick, so a wedged
  ``wg`` degrades into a failed probe, never a stopped ladder.

Tests here exercise the real thing: hung children (``sleep`` carriers)
are actually started, actually timed out, actually reaped.
"""

import ast
import pathlib
import subprocess
import sys
import time

import pytest

import client_path
import shared

REPO = pathlib.Path(__file__).resolve().parents[1]

#: One-shot tool functions whose unbounded use wedges the caller.
SUBPROC_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}

#: Documented long-lived exceptions: (module, qualified def name) -> why.
#: The gate FAILS on stale entries too, so an allowlist cannot quietly
#: outlive its exception.
ALLOWLIST = {
    ("client_path.py", "_LabTransport.__init__"):
        "Lab splice relay: long-lived by design for the whole lab "
        "lifetime; run_tool (subprocess.run) cannot host a surviving "
        "child. Explicit teardown: terminate/kill in close() plus "
        "_SPLICE_MARKER killpg sweep in the acceptance conftest.",
}


# ---------------------------------------------------------------------------
# Static gate: no unbounded subprocess call in any runtime module
# ---------------------------------------------------------------------------

def _subprocess_bindings(tree):
    """Map local names -> called function names imported from subprocess."""
    attr_names = set()      # `import subprocess [as X]` -> X bound to module
    direct = {}             # `from subprocess import f [as g]` -> g: f
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    attr_names.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in SUBPROC_FUNCS:
                    direct[alias.asname or alias.name] = alias.name
    return attr_names, direct


def _walk_with_scopes(tree):
    """Yield (node, qualified enclosing def name) for every node."""
    def walk(node, prefix):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = "%s.%s" % (prefix, node.name) if prefix else node.name
        elif isinstance(node, ast.ClassDef):
            name = "%s.%s" % (prefix, node.name) if prefix else node.name
        else:
            name = prefix
        yield node, name
        for child in ast.iter_child_nodes(node):
            for pair in walk(child, name):
                yield pair
    for pair in walk(tree, ""):
        yield pair


def _unbounded_sites(path):
    src = path.read_text()
    tree = ast.parse(src, filename=str(path))
    attr_names, direct = _subprocess_bindings(tree)
    hits = []
    for node, scope in _walk_with_scopes(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        called = None
        if (isinstance(func, ast.Attribute) and func.attr in SUBPROC_FUNCS
                and isinstance(func.value, ast.Name)
                and func.value.id in attr_names):
            called = func.attr
        elif isinstance(func, ast.Name) and func.id in direct:
            called = direct[func.id]
        if called is None:
            continue
        if not any(kw.arg == "timeout" for kw in node.keywords):
            hits.append((path.name, scope, called, node.lineno))
    return hits


def _runtime_modules():
    return sorted(p for p in REPO.glob("*.py"))


def test_runtime_modules_found():
    """Sanity: the gate actually sees the 60-module runtime tree."""
    mods = _runtime_modules()
    assert len(mods) >= 50, "expected the flat runtime tree at %s" % REPO


def test_no_unbounded_subprocess_calls():
    """Every runtime subprocess.run/call/check_call/check_output/Popen is
    bounded by an explicit timeout=, except allowlisted long-lived helpers."""
    offenders = []
    matched = set()
    for mod in _runtime_modules():
        for name, scope, called, lineno in _unbounded_sites(mod):
            key = (name, scope)
            if key in ALLOWLIST:
                matched.add(key)
                continue
            offenders.append("%s:%d %s() in %s() lacks timeout="
                             % (name, lineno, called, scope or "<module>"))
    assert not offenders, (
        "unbounded subprocess call(s) — pass timeout= or route through "
        "shared.run_tool/tool_runner (R11-Q1):\n" + "\n".join(offenders))
    stale = set(ALLOWLIST) - matched
    assert not stale, (
        "stale allowlist entries (no matching unbounded call — remove "
        "them, exceptions must stay provable): %s" % sorted(stale))


# ---------------------------------------------------------------------------
# shared.run_tool: mandatory timeout, typed failure, real hung child
# ---------------------------------------------------------------------------

def test_run_tool_requires_explicit_timeout():
    with pytest.raises(TypeError):
        shared.run_tool([sys.executable, "-c", "pass"])


@pytest.mark.parametrize("bad", [0, -1, "5", True, None, 10**9])
def test_run_tool_rejects_silly_timeouts(bad):
    with pytest.raises(ValueError):
        shared.run_tool([sys.executable, "-c", "pass"], timeout=bad)


def test_hung_child_times_out_and_is_reaped():
    """The core R10 defect, inverted: a hung tool must fail in bounded
    time AND leave no orphan carrier behind."""
    carrier = ["sleep", "31.7"]           # unique arg for the pgrep below
    t0 = time.monotonic()
    with pytest.raises(shared.ToolTimeout) as exc:
        shared.run_tool(carrier, timeout=0.5)
    elapsed = time.monotonic() - t0
    assert elapsed < 5.0, "timed out in %.1fs — budget not enforced" % elapsed
    assert "31.7" in str(exc.value)
    assert exc.value.timeout == 0.5
    # run_tool killed the child; nothing named like the carrier survives.
    probe = subprocess.run(["pgrep", "-f", "sleep 31\\.7"],
                           capture_output=True, text=True, timeout=5)
    assert probe.stdout.strip() == "", (
        "timed-out child survived run_tool: pids=%s" % probe.stdout)


def test_run_tool_normal_and_check_semantics():
    p = shared.run_tool([sys.executable, "-c",
                         "import sys; sys.stdout.write('hi')"],
                        timeout=5, capture_output=True, text=True)
    assert p.returncode == 0 and p.stdout == "hi"
    with pytest.raises(subprocess.CalledProcessError):
        shared.run_tool([sys.executable, "-c", "raise SystemExit(3)"],
                        timeout=5, check=True)


# ---------------------------------------------------------------------------
# shared.tool_runner: the single facade the five default_runner copies
# collapsed into — bounded, non-raising, loop-friendly
# ---------------------------------------------------------------------------

def test_tool_runner_timeout_returns_rc124_and_logs(caplog):
    t0 = time.monotonic()
    rc, out = shared.tool_runner(["sleep", "31.8"], timeout=0.5)
    assert time.monotonic() - t0 < 5.0
    assert rc == shared.TOOL_TIMEOUT_RC == 124
    assert "timed out" in out
    assert "31.8" in caplog.text
    probe = subprocess.run(["pgrep", "-f", "sleep 31\\.8"],
                           capture_output=True, text=True, timeout=5)
    assert probe.stdout.strip() == ""


def test_tool_runner_missing_binary_modes():
    missing = ["shomescale-not-a-real-tool-xyz"]
    rc, out = shared.tool_runner(missing)
    assert rc == 127 and out
    with pytest.raises(OSError):
        shared.tool_runner(missing, missing_as_error=False)


def test_tool_runner_stderr_modes():
    argv = [sys.executable, "-c",
            "import sys; sys.stderr.write('E'); sys.stdout.write('O');"
            " raise SystemExit(2)"]
    rc_ok = "import sys; sys.stderr.write('E')"
    rc, out = shared.tool_runner(argv, stderr="ignore")
    assert rc == 2 and out == "O"
    rc, out = shared.tool_runner(argv, stderr="on_error")
    assert rc == 2 and "E" in out and "O" in out   # rc!=0 -> stderr appended
    rc, out = shared.tool_runner([sys.executable, "-c", rc_ok],
                                 stderr="on_error")
    assert rc == 0 and out == ""            # success -> stderr stays out
    rc, out = shared.tool_runner([sys.executable, "-c", rc_ok],
                                 stderr="always")
    assert rc == 0 and out == "E"


# ---------------------------------------------------------------------------
# Adaptive probe behaviour: a wedged wg degrades, never wedges
# ---------------------------------------------------------------------------

def test_probe_budget_below_one_tick():
    """The bound that makes the ladder's reaction time real: a hung probe
    must expire before the NEXT tick, and stay > 0 work time for wg."""
    assert 0 < shared.TOOL_TIMEOUT_PROBE < client_path.PROBE_INTERVAL


def test_default_runner_hung_wg_returns_bounded_failure():
    """client_path.default_runner (the ladder's runner) against a hung
    tool: returns (124, msg) quickly — the pre-fix code hung here forever
    (audit 3.1, py-spy-reproduced)."""
    t0 = time.monotonic()
    rc, out = client_path.default_runner(["sleep", "31.9"], timeout=0.5)
    assert time.monotonic() - t0 < 5.0
    assert rc == 124 and "timed out" in out


def _hung_pm(runner):
    """A PathManager wired to a dead-evidence runner, minimal full ladder."""
    pm = client_path.PathManager(interface="wg0", runner=runner,
                                 clock=time.monotonic,
                                 wall=time.monotonic)
    ctx = {"name": "b", "pubkey": "P" * 43 + "=",
           client_path.LAN_DIRECT: None,
           client_path.OBSERVED_DIRECT: "203.0.113.9:51820",
           client_path.PEER_RELAY: None,
           client_path.RELAY_TLS: "203.0.113.77:51820"}
    pm.sync(pm.peer_contexts([ctx], my_nat="eim", exclude_name="me"))
    pm.take_transitions()
    return pm


def test_ladder_survives_rc124_probe():
    pm = _hung_pm(lambda argv: (124, "tool timed out after 8.0s"))
    assert pm._wg("latest-handshakes") == ""      # untrusted rc -> no data
    t0 = time.monotonic()
    pm.tick()                                     # must not raise/hang
    assert time.monotonic() - t0 < 5.0


def test_ladder_survives_raising_runner():
    """An injected runner that RAISES ToolTimeout (instead of returning
    the bounded contract) still cannot kill the probe loop."""
    def raising(argv):
        raise shared.ToolTimeout(argv, 0.5)
    pm = _hung_pm(raising)
    assert pm._wg("transfer") == ""
    pm.tick()                                     # no exception escapes
