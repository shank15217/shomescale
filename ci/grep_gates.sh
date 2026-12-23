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

echo "== G5: no pkill/killall in python sources =="
if ! grep -rnE 'pkill|killall' --include='*.py' . ; then
  echo "G5 PASS (no matches)"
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

echo "== G7: atomic state writes (live state paths only via os.replace) =="
# Tripwire on the known live-state writers (client.py _save_config,
# client_daemon.py _persist_config + revocation wipe — all three QA-L DEP
# sites). If a destination variable is renamed, the authoritative check is
# the pytest static gate, not this grep.
if grep -nE 'open\([[:space:]]*(path|config_file|st|state_path)[[:space:]]*,[[:space:]]*"w"' client.py client_daemon.py shomescaled.py; then
  echo "G7 FAIL (direct write to a live state path)"; fail=1
else
  echo "G7 PASS (no direct live-path state writes found)"
fi

exit $fail
