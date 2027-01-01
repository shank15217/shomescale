#!/usr/bin/env python3
"""Regenerate ci/type_ratchet.json from a mypy --check-untyped-defs run.

Usage: python3 ci/gen_type_ratchet.py > ci/type_ratchet.json
Run from the repo root with mypy available. The ratchet is shrink-only:
tests/test_type_gate.py fails if any (file, error-code) count exceeds the
committed baseline; lowering entries here is the reviewed way to ratchet
in progress (and required after fixing errors, to lock the gain in).
"""
import collections
import json
import re
import subprocess
import sys

ERR = re.compile(r"^(?P<f>[^:]+\.py):\d+: error: .*\[(?P<code>[a-z-]+)\]$")


def main():
    ver = subprocess.run(
        [sys.executable, "-m", "mypy", "--version"],
        capture_output=True, text=True, timeout=120).stdout.split()
    mypy_version = ver[1] if len(ver) >= 2 else ""
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "--no-site-packages",
         "--cache-dir", "/dev/null", "--check-untyped-defs", "."],
        capture_output=True, text=True, timeout=1200)
    counts = collections.defaultdict(collections.Counter)
    seen_total = 0
    for line in proc.stdout.splitlines():
        m = ERR.match(line)
        if not m:
            continue
        counts[m.group("f")][m.group("code")] += 1
        seen_total += 1
    out = {
        "_comment": ("mypy --check-untyped-defs baseline per file per error "
                     "code (R11-Q5 ratchet). Shrink-only: see "
                     "tests/test_type_gate.py. Regenerate with "
                     "ci/gen_type_ratchet.py after a reviewed cleanup. "
                     "Versioned snapshot: the gate only runs against "
                     "_mypy_version (error sets are mypy/typeshed-version "
                     "dependent); bump the pyproject pin and regenerate "
                     "together."),
        "_mypy_version": mypy_version,
        "_total": seen_total,
        "files": {f: dict(sorted(c.items()))
                  for f, c in sorted(counts.items())},
    }
    json.dump(out, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0 if seen_total else 1


if __name__ == "__main__":
    sys.exit(main())
