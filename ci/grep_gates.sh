#!/usr/bin/env bash
# Grep gates from acceptance-matrix section 4 (G5 + G1 tripwire).
# Run from repo root. G5 must be GREEN; G1 is RED on main BY DESIGN until
# the key-escrow gate lands (tripwire semantics: finding privkey = failing
# gate, plus the schema-walk test in tests/acceptance/test_gates_g1_g5.py).
set -u
cd "$(dirname "$0")/.."   # -> repo root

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
# box — t_478bb840).
GREP_A='(subprocess\.(run|Popen|call|check_call|check_output)|os\.(system|execv[p]?|execl[p]?|spawn[lv][ep]?))[[:space:]]*\([^#]*["'"'"'](pkill|killall)'
GREP_B='^[[:space:]]*["'"'"'](pkill|killall)["'"'"'],?[[:space:]]*$'
GREP_EXCLUDES=(--exclude-dir=.git --exclude-dir=.venv --exclude-dir=node_modules)
g5_hit=0
grep -rnE "$GREP_A" --include='*.py' "${GREP_EXCLUDES[@]}" . && g5_hit=1
grep -rnE "$GREP_B" --include='*.py' "${GREP_EXCLUDES[@]}" . && g5_hit=1
if [ "$g5_hit" -eq 0 ]; then
  echo "G5 PASS (no kill invocations)"
else
  echo "G5 FAIL"; exit 1
fi

echo "== G1 tripwire: privkey in server/store sources =="
if grep -rn 'privkey' server.py shomescale_store.py; then
  echo "G1 FAIL (tripwire): private key material present — G1 schema-walk required before merge"
  exit 1
else
  echo "G1 PASS (tripwire clear)"; echo "G1 schema-walk required"
fi
