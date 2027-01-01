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
    green on its own — the ratchet must not paper over a broken baseline."""
    proc = subprocess.run(
        ([sys.executable, "-m", "mypy"] if _module_exists("mypy")
         else [shutil.which("mypy")])
        + ["--no-site-packages", "--cache-dir", "/dev/null", "."],
        cwd=ROOT, capture_output=True, text=True, timeout=1200)
    assert proc.returncode == 0, proc.stdout[-4000:]
