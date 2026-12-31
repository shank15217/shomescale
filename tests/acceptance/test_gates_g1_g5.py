"""G1 + G5 grep/schema gates as first-class pytest rows (matrix section 4).

G5: no process-name kill INVOCATIONS (subprocess/os-exec of the
    pk+ill / kill+all sweep commands)
    in Python sources. Kill-by-NAME is the defect (kills other tenants'
    processes); PID-tracked SIGTERM is compliant and the WORD in a
    docstring or test assertion is not a hit. Patterns mirror
    ci/grep_gates.sh — keep both in sync.
G1: private keys must never appear in any control-plane response shape
    (grep is the tripwire; THIS schema-walk is the test).
"""

import os
import subprocess

import pytest

from tests.acceptance.fixtures import f_store

pytestmark = pytest.mark.acceptance(id="G5-G1")

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# built in pieces so this file cannot match its own grep
_TOK = "p" + "kill|kill" + "all"
# A) exec call with a quoted kill-by-name token on the same line;
# B) an argv element alone on its own line (wrapped call).
# Mirrors ci/grep_gates.sh — keep both in sync.
GREP_A = (r"(subprocess\.(run|Popen|call|check_call|check_output)"
          r"|os\.(system|execv[p]?|execl[p]?|spawn[lv][ep]?))"
          r"[[:space:]]*\([^#]*[\"'](") + _TOK + ")"
GREP_B = "^[[:space:]]*[\"'](" + _TOK + ")[\"'],?[[:space:]]*$"


def test_g5_no_process_name_killing():
    # Scope is *repo sources*: vendored interpreter trees are excluded like
    # .git already is (a project-local uv/.venv shipped a mypyc module whose
    # process-kill local variable matched the literal on any `uv run` gate
    # box — t_478bb840). .worktrees holds full checkouts of sibling branches
    # and must not pollute the scan either (t_901c026e).
    for pattern in (GREP_A, GREP_B):
        r = subprocess.run(["grep", "-rnE", pattern, "--include=*.py",
                            "--exclude-dir=.git", "--exclude-dir=.venv",
                            "--exclude-dir=node_modules",
                            "--exclude-dir=.worktrees", "."],
                           cwd=REPO_ROOT, capture_output=True, text=True)
        assert r.returncode == 1, (
            "G5 tripwire: process-name kill invocation found:\n" + r.stdout)


# GREEN as of the P-series DNS fix: client_dns shuts dnsmasq down via
# PID-tracked SIGTERM (tracked PID from its own spawn), never by process
# name. The gate went red on main @de20b84 because client_dns killed by
# name; the retuned invocation-form pattern (t_f7bba1a6) proves the defect
# is gone. G5 LANDED in P3 (t_58bbde0e): the process-name sweep was
# deleted; resolver lifecycle is adapter + pidfile scoped. This row flipped
# from strict-xfail to a passing regression guard (the designed flip) and
# must stay a PASSING test, never vanish.


def _walk_keys(node, path="root"):
    if isinstance(node, dict):
        for k, v in node.items():
            if "priv" in str(k).lower():
                yield path + "." + str(k)
            yield from _walk_keys(v, path + "." + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_keys(v, "%s[%d]" % (path, i))


def test_g1_no_private_key_escrow_in_control_plane(tmp_store_dir):
    """Schema-walk over every peer-facing response shape the store can
    produce. RED on main (KEY escrow: get_keys returns the privkey), so it
    is a strict xfail until G1 lands — it must flip to a PASSING test, never
    vanish."""
    store = f_store.build_store(tmp_store_dir, "ten")
    leaks = []
    for uid in list(store.peers)[:5]:
        resp = store.get_peer_keys(uid)
        if resp is not None:
            leaks += list(_walk_keys(resp))
        # the server.py get_keys response shape (server.py:56-58 @de20b84)
        priv, _pub, gen = store.keys.get_keypair(uid)
        wire_shape = {"privkey": priv, "key_generation": gen} if priv else {}
        leaks += list(_walk_keys(wire_shape))
    peers_dump = {u: dict(p) for u, p in store.peers.items()}
    leaks += list(_walk_keys(peers_dump))
    assert not leaks, "private-key material reachable in control-plane shapes: %s" % leaks[:4]


test_g1_no_private_key_escrow_in_control_plane = pytest.mark.xfail(
    strict=True, reason="G1 (main @de20b84): privkey escrow live — matrix 3.6/"
    "3.1; flips to a passing test when the escrow is removed")(
    test_g1_no_private_key_escrow_in_control_plane)
