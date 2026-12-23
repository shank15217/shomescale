"""G1b: WireGuard debug keys must never enter the repository (audit t_b2c76822).

The S5-0 netns experiment harness cached throwaway WireGuard private keys in
``experiments/*/.dbgkeys.json`` and that file was committed once on the s5-0
lineage. The keys were lab-only and are rotated: the harness regenerates
fresh keys whenever the local cache file is absent, and the file is now
gitignored. This gate prevents recurrence on any branch that merges to main:

1. no tracked path may end with the debug-key file name;
2. no tracked (staged) file may contain a WireGuard private-key JSON
   literal (``"priv": "<base64 43 chars>="``);
3. no blob reachable from HEAD may carry that file name (history tripwire).

Self-contained: runs anywhere ``tests/`` runs (flat layout or train layout).
"""

import os
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Built in pieces so this file cannot match its own scans.
DBGKEYS_NAME = ".dbg" + "keys.json"
PRIV_GREP = (
    '"' + "priv" + '"'
    + r':[[:space:]]*"[A-Za-z0-9+/]{43}="'
)


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", REPO_ROOT, *args],
        capture_output=True,
        text=True,
    )


def test_no_tracked_dbgkeys_file() -> None:
    files = _git("ls-files").stdout.splitlines()
    bad = [f for f in files if f.endswith(DBGKEYS_NAME)]
    assert not bad, "G1b tripwire: debug-key file tracked:\n" + "\n".join(bad)


def test_no_tracked_private_key_literals() -> None:
    # --cached scans the index (== merged tree in CI). rc 0 = match found,
    # 1 = clean, >=2 = git error (must not pass silently).
    r = _git("grep", "-I", "-n", "--cached", "-E", PRIV_GREP, "--")
    assert r.returncode == 1, (
        "G1b tripwire: WireGuard private-key literal in tracked content:"
        "\n" + r.stdout
    )
    assert not r.stderr, "git grep failed: " + r.stderr


def test_no_dbgkeys_blob_in_history() -> None:
    r = _git("rev-list", "--objects", "HEAD")
    assert r.returncode == 0, "git rev-list failed: " + r.stderr
    bad = [ln for ln in r.stdout.splitlines() if DBGKEYS_NAME in ln]
    assert not bad, (
        "G1b tripwire: debug-key blob reachable from HEAD history "
        "(rewrite before merge):\n" + "\n".join(bad)
    )
