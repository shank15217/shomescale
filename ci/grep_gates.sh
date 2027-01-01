#!/usr/bin/env bash
# Grep gates from acceptance-matrix section 4 (G5 + G1 tripwire + G7).
# Run from repo root. G5 must be GREEN; G1 is RED on main BY DESIGN until
# the key-escrow gate lands (tripwire semantics: finding privkey = failing
# gate, plus the schema-walk test in tests/acceptance/test_gates_g1_g5.py).
# G7 (atomic state writes, QA-L) must be GREEN; the authoritative G7 check
# is the inspect-based pytest row (DEP-01 class, here
# tests/test_p9_service_lifecycle.py); this grep is a tripwire. All gates
# run; exit non-zero if any gate is red.
set -u
cd "$(dirname "$0")/.."   # -> repo root

fail=0

# G1b is placed FIRST: on branches where the G5 leg runs red, later
# legs must not be silently skipped (see t_b2c76822).

echo "== G1b: no committed WG debug keys (audit t_b2c76822) =="
PRIVPAT='"priv"[[:space:]]*:[[:space:]]*"[A-Za-z0-9+/]{43}="'
if git ls-files | grep -E '\.dbgkeys\.json$'; then
  echo "G1b FAIL: debug-key file tracked"; exit 1
fi
if git grep -I -n --cached -E "$PRIVPAT" -- ; then
  echo "G1b FAIL (tripwire): WireGuard private-key literal in tracked content"; exit 1
fi
if git rev-list --objects HEAD | grep -F '.dbgkeys.json'; then
  echo "G1b FAIL (tripwire): debug-key blob in HEAD-reachable history"; exit 1
fi
echo "G1b PASS (no committed WG debug keys)"


echo "== G5: no process-name KILL INVOCATIONS in python sources =="
# G5 is a tripwire against killing processes BY NAME (a global pkill/killall
# nukes other tenants' processes). It matches kill-INVOCATION forms only:
#   A) an exec call (subprocess.run/Popen/call/check_*, os.system/exec*/spawn*)
#      with a quoted pkill/killall token on the SAME line;
#   B) an argv element that sits ALONE on its own line (wrapped call).
# The WORD in docstrings/test assertions is deliberately NOT a hit — the old
# word-matching pattern was red on prose after client_dns moved to
# PID-tracked SIGTERM, which trains operators to ignore a red gate.
# Known blind spot (grep-only): token and exec call split across >1 line
# without a bare-element line. tests/acceptance/test_gates_g1_g5.py mirrors
# these patterns — keep both in sync.
# Scope is *repo sources*: vendored interpreter trees are excluded like
# .git already is (a project-local uv/.venv shipped a mypyc module whose
# process-kill local variable matched the literal on any `uv run` gate
# box — t_478bb840). .worktrees sibling checkouts are excluded too so stale
# local worktrees cannot pollute the scan (t_901c026e).
GREP_A='(subprocess\.(run|Popen|call|check_call|check_output)|os\.(system|execv[p]?|execl[p]?|spawn[lv][ep]?))[[:space:]]*\([^#]*["'"'"'](pkill|killall)'
GREP_B='^[[:space:]]*["'"'"'](pkill|killall)["'"'"'],?[[:space:]]*$'
GREP_EXCLUDES=(--exclude-dir=.git --exclude-dir=.venv --exclude-dir=node_modules --exclude-dir=.worktrees)
g5_hit=0
grep -rnE "$GREP_A" --include='*.py' "${GREP_EXCLUDES[@]}" . && g5_hit=1
grep -rnE "$GREP_B" --include='*.py' "${GREP_EXCLUDES[@]}" . && g5_hit=1
if [ "$g5_hit" -eq 0 ]; then
  echo "G5 PASS (no kill invocations)"
else
  echo "G5 FAIL"; fail=1
fi

echo "== G1 tripwire: privkey in server/store sources =="
if grep -rn 'privkey' server.py shomescale_store.py; then
  echo "G1 FAIL (tripwire): private key material present — G1 schema-walk required before merge"
  fail=1
else
  echo "G1 PASS (tripwire clear)"; echo "G1 schema-walk required"
fi

echo "== G7: atomic state writes (R11-Q4: keyed on the shared helper) =="
# Tripwire on the known live-state writers (client.py _save_config,
# client_daemon.py _persist_config + revocation wipe — all three QA-L DEP
# sites). If a destination variable is renamed, the authoritative check is
# the pytest static gate (tests/test_atomic_write_policy.py + the
# inspect-based row in tests/test_p9_service_lifecycle.py), not this grep.
if grep -nE 'open\([[:space:]]*(path|config_file|st|state_path)[[:space:]]*,[[:space:]]*"w"' client.py client_daemon.py shomescaled.py; then
  echo "G7 FAIL (direct write to a live state path)"; fail=1
else
  echo "G7 PASS (no direct live-path state writes found)"
fi
# G7b (R11-Q4): the four consolidated writers MUST go through
# shared.atomic_write[_json] — no O_TRUNC on a predictable ".tmp", no
# hand-rolled mkstemp copies in the server state modules. (client_exit.py
# keeps its fixed ".tmp" names ON PURPOSE: they are sweep-orchestration
# orphans, see R8-P1C; not in this gate's scope.)
if grep -nE 'O_TRUNC|mkstemp' shomescale_state.py shomescale_api.py shomescale_audit.py | grep -vE ':[0-9]+:[[:space:]]*(#|def |""")'; then
  echo "G7b FAIL (hand-rolled atomic write in a consolidated module — use shared.atomic_write)"; fail=1
else
  echo "G7b PASS (consolidated writers delegate to shared.atomic_write)"
fi
# G7c: the helper itself must exist and be used by all four callers.
for f in shared.py shomescale_state.py shomescale_api.py shomescale_audit.py; do
  grep -q "atomic_write" "$f" || { echo "G7c FAIL: $f no longer references shared atomic_write"; fail=1; }
done
[ $fail -eq 0 ] && echo "G7c PASS (helper present in all consolidated writers)"

echo "== G8: no operator-LAN IP literals in runtime defaults (R10-M7) =="
# Tripwire against baked RFC1918 (192.168/16, 172.16/12) literals in VALUE
# position (assignment/argument) in top-level runtime modules: a private-
# network default is a deployment assumption that black-holes elsewhere
# (FALLBACK_UPSTREAM class, audit t_1122cfc9). Comments and docstring
# examples are fine. The AUTHORITATIVE check is the docstring-aware AST
# gate tests/test_hardcoded_ip_literals_gate.py (allowlists with reasons).
# Known grep blind spots (acceptable for a tripwire): continuation lines
# with no = or ( on the line, and 10/8 (the netns-harness underlay
# scaffolding uses 10.240/16 by design — audit §5 hygiene backlog).
G8_PAT='[=(][[:space:]]*\[?[[:space:]]*["'\''](192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
if grep -nE "$G8_PAT" ./*.py; then
  echo "G8 FAIL (operator-LAN literal in a runtime default — derive from config/route table or gate via the AST allowlist)"; fail=1
else
  echo "G8 PASS (no operator-LAN literals in runtime value position)"
fi

exit $fail
