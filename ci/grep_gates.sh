#!/usr/bin/env bash
# Grep gates from acceptance-matrix section 4 (G5 + G1 tripwire).
# Run from repo root. G5 must be GREEN; G1 is RED on main BY DESIGN until
# the key-escrow gate lands (tripwire semantics: finding privkey = failing
# gate, plus the schema-walk test in tests/acceptance/test_gates_g1_g5.py).
set -u
cd "$(dirname "$0")/.."   # -> repo root

echo "== G5: no pkill/killall in python sources =="
if ! grep -rnE 'pkill|killall' --include='*.py' \
      --exclude-dir=.git --exclude-dir=.venv --exclude-dir=node_modules . ; then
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
