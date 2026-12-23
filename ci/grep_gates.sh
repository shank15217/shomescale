#!/usr/bin/env bash
# Grep gates from acceptance-matrix section 4 (G5 + G1 tripwire).
# Run from repo root. G5 must be GREEN; G1 is RED on main BY DESIGN until
# the key-escrow gate lands (tripwire semantics: finding privkey = failing
# gate, plus the schema-walk test in tests/acceptance/test_gates_g1_g5.py).
set -u
cd "$(dirname "$0")/.."   # -> repo root

# Placed FIRST on purpose: the G5 leg exit 1s on main until its docstring
# cleanup lands, and later legs must not be silently skipped (see t_b2c76822).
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

echo "== G5: no pkill/killall in python sources =="
if ! grep -rnE 'pkill|killall' --include='*.py' . ; then
  echo "G5 PASS (no matches)"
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
