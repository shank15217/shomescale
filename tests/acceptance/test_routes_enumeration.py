"""G4 gate: listener route enumeration (matrix section 4).

Any .py file that binds a socket must EITHER bind loopback-only OR appear
in ALLOWLIST below with a reason. New non-loopback listeners require an
explicit, review-visible allow-list edit.
"""

import os
import re

import pytest

pytestmark = pytest.mark.acceptance(id="G4")

REPO_ROOT = os.path.dirname(  # tests/acceptance -> repo root
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SKIP_DIRS = {".git", ".venv", ".worktrees", "__pycache__", "node_modules",
             ".mypy_cache", "htmlcov"}

# file basename -> why a non-loopback bind is legitimate HERE (and only here)
ALLOWLIST = {
    "server.py": "control-plane/API listener; host:port from config (docs: bind 0.0.0.0)",
    "shomescale_dns.py": "mesh DNS listener on :53 (0.0.0.0 by design until P-bindings land)",
    "test_integration.py": "test helper; start_server(host='127.0.0.1') default, ephemeral port",
    "test_acl_symmetry_policy_v3.py": "ACL-07 wire test: srv listener binds the "
        "F1 TESTBED-internal IP 10.240.1.2 and only ever runs inside the "
        "qah-srv network namespace (never a host listener); QA-P t_84f17fc8",
    "shomescale_nat_observer.py": "S4 NAT observer: passive STUN/endpoint "
        "listener must bind the routable address (config host:port, :3478) "
        "to record NAT source tuples — binding loopback defeats the feature; "
        "added on network-train stage D merge of S4",
    "test_netns_s2.py": "bind() appears inside a quoted python -c script "
        "string executed INSIDE an isolated netns testbed (never a host "
        "listener); added on network-train stage D merge of S2",
    "shomescale_relay.py": "S5a relay dataplane (t_8cf58e0d): bind() takes "
        "operator host:port — default is loopback (tests), deployment "
        "binds the relay's routable address (one relay per IP, no load "
        "balancer, per R1 D3); same operator-listener class as server.py",
    "relay_a.py": "S5-0 ADR bench harness (t_429aca04, docs/adr-relay-"
        "dataplane.md): developer-run A/B underlay benches; bind 0.0.0.0 "
        "to measure cross-host relay options on the lab network. Not a "
        "shipped code path (experiments/); added on S5a F1 t_2220767b",
    "relay_b.py": "S5-0 ADR bench harness (t_429aca04): see relay_a.py",
    "shim_b.py": "S5-0 ADR bench harness (t_429aca04): see relay_a.py",
    "dbg_a4.py": "S5-0 ADR bench debug script (t_429aca04): see relay_a.py",
    "dbg_a5.py": "S5-0 ADR bench debug script (t_429aca04): see relay_a.py",
}

LOOPBACK_TOKENS = ("127.0.0.1", "localhost", "LOOPBACK", "::1")
BIND_RE = re.compile(r"\.bind\(")


def _violations():
    viol = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            base = os.path.basename(dirpath)
            if base == "acceptance" and fn.startswith("test_"):
                pass  # harness self-tests are scanned too (they must be loopback)
            path = os.path.join(dirpath, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            if not BIND_RE.search(text):
                continue
            allowed = fn in ALLOWLIST
            for lineno, line in enumerate(text.splitlines(), 1):
                if not BIND_RE.search(line):
                    continue
                if any(tok in line for tok in LOOPBACK_TOKENS):
                    continue
                if "connect_ex" in line or "connect(" in line:
                    continue
                if allowed:
                    continue
                viol.append("%s:%d: %s" % (
                    os.path.relpath(path, REPO_ROOT), lineno, line.strip()))
    return viol


def test_no_unallowlisted_listeners():
    bad = _violations()
    assert not bad, ("non-loopback bind() outside the G4 allow-list "
                     "(add with review or bind loopback):\n" + "\n".join(bad))


def test_allowlist_entries_still_exist():
    found = set()
    for _dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        found |= set(filenames)
    stale = [f for f in ALLOWLIST if f not in found]
    assert not stale, "stale G4 allow-list entries (remove them): %s" % stale
