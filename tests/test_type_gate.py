"""R11-Q5: mypy ratchet gate.

The audit (R10-AUDIT-CODE t_5afb1831) found that `check_untyped_defs =
false` hides ~191 type errors behind a green CI "mypy baseline". This test
runs mypy WITH --check-untyped-defs and compares against the committed
shrink-only manifest ``ci/type_ratchet.json``:

  * a (file, error-code) count ABOVE the baseline fails the build;
  * counts below the baseline pass but print a "tighten the ratchet"
    hint — lowering ci/type_ratchet.json locks the gain in;
  * new files/errors have no baseline entry at all, so they fail by
    definition (a fresh violation cannot sneak in under an existing
    file's budget of a *different* code).

Skipped when mypy is not importable (runtime is stdlib-only; the dev
extra carries mypy).

VERSION-STABILITY CONTRACT (R10-PR-FIX-CI): the error set mypy reports is
a function of the mypy release (its bundled typeshed + checks), not of
the interpreter merely running it. ``ci/type_ratchet.json`` is a snapshot
recorded with ONE mypy release (``_mypy_version``) against the
``python_version`` pinned in pyproject. The CI matrix therefore pins the
gate's mypy EXACTLY (dev extra, python_version markers), and both gates
below SKIP — never fail — when the installed mypy is not the recorded
version: comparing one mypy's verdicts against another snapshot produces
false reds (proven: py3.9 cannot install mypy 2.x, so 1.19.1 resolved
there and flagged two typeshed-delta errors mypy 2.5 does not). The
shrink-only intent is preserved: legs whose mypy matches the pin (and
the canonical lint job's bare ``mypy .``) enforce the baseline in full.
"""
import collections
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RATCHET = os.path.join(ROOT, "ci", "type_ratchet.json")
ERR = re.compile(r"^(?P<f>[^:]+\.py):\d+: error: .*\[(?P<code>[a-z-]+)\]$")


def _mypy_available():
    return (shutil.which("mypy") is not None
            or _module_exists("mypy"))


def _module_exists(mod):
    import importlib.util
    return importlib.util.find_spec(mod) is not None


def _mypy_argv():
    if _module_exists("mypy"):
        return [sys.executable, "-m", "mypy"]
    return [shutil.which("mypy")]


def _mypy_version_mismatch():
    """Skip reason if the installed mypy != the version the ratchet was
    recorded with; None when they match (or provenance is absent)."""
    with open(RATCHET) as f:
        recorded = json.load(f).get("_mypy_version")
    if not recorded:
        return None  # pre-provenance baseline: run anyway
    proc = subprocess.run(_mypy_argv() + ["--version"],
                          capture_output=True, text=True, timeout=120)
    parts = proc.stdout.split()
    installed = parts[1] if len(parts) >= 2 else "?"
    if installed != recorded:
        return (f"mypy {installed} != baseline-recorded {recorded}: the "
                "ratchet is a versioned snapshot (ci/type_ratchet.json "
                "_mypy_version); enforced on legs with the pinned mypy")
    return None


def _run_mypy():
    if _module_exists("mypy"):
        argv = [sys.executable, "-m", "mypy"]
    else:
        argv = [shutil.which("mypy")]
    proc = subprocess.run(
        argv + ["--no-site-packages", "--cache-dir", "/dev/null",
                "--check-untyped-defs", "."],
        cwd=ROOT, capture_output=True, text=True, timeout=1200)
    return proc


def _counts(proc):
    counts = collections.defaultdict(collections.Counter)
    for line in proc.stdout.splitlines():
        m = ERR.match(line)
        if m:
            counts[m.group("f")][m.group("code")] += 1
    return counts


@pytest.mark.skipif(not _mypy_available(),
                    reason="mypy not installed (dev extra)")
def test_mypy_ratchet_no_growth():
    reason = _mypy_version_mismatch()
    if reason:
        pytest.skip(reason)
    with open(RATCHET) as f:
        base = json.load(f)
    baseline = {f: dict(c) for f, c in base["files"].items()}

    proc = _run_mypy()
    counts = _counts(proc)

    regressions = []
    for fname, codes in sorted(counts.items()):
        for code, n in sorted(codes.items()):
            limit = baseline.get(fname, {}).get(code, 0)
            if n > limit:
                regressions.append(
                    f"{fname} [{code}]: {n} errors, ratchet allows {limit}")
    assert not regressions, (
        "mypy --check-untyped-defs grew past ci/type_ratchet.json "
        "(R11-Q5 shrink-only ratchet):\n  " + "\n  ".join(regressions))

    total = sum(sum(c.values()) for c in counts.values())
    if total < base["_total"]:
        print(f"\ntype ratchet: {total} < baseline {base['_total']} — "
              "run ci/gen_type_ratchet.py to lock the gain in")


@pytest.mark.skipif(not _mypy_available(),
                    reason="mypy not installed (dev extra)")
def test_mypy_baseline_config_still_green():
    """The shipped CI config (without --check-untyped-defs) must stay
    green on its own — the ratchet must not paper over a broken baseline.
    Like the ratchet gate, this compares against a versioned snapshot, so
    it enforces only under the recorded ``_mypy_version``."""
    reason = _mypy_version_mismatch()
    if reason:
        pytest.skip(reason)
    proc = subprocess.run(
        ([sys.executable, "-m", "mypy"] if _module_exists("mypy")
         else [shutil.which("mypy")])
        + ["--no-site-packages", "--cache-dir", "/dev/null", "."],
        cwd=ROOT, capture_output=True, text=True, timeout=1200)
    assert proc.returncode == 0, proc.stdout[-4000:]
