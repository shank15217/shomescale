# Acceptance harness (QA-H, t_dd70dca0)

Lab-only fixtures F1-F8 + marker wiring from `shomescale-acceptance-matrix.md`
sections 2 and 4. **Tier rules:** default tier runs anywhere in seconds;
`netns` tier is root-on-a-lab-runner only (NEVER the Pi fleet, NEVER the
Hetzner host); `container` tier is BLOCKED-FX until a runtime exists.

## Commands (matrix section 4, ready to run)

```bash
# CI default (no root, no netns, no containers):
uv run --no-project --with pytest --with dnspython python -m pytest tests/ -m "not netns and not container" -q

# netns tier (root runner or operator laptop):
uv run --no-project --with pytest --with dnspython python -m pytest tests/acceptance -m netns -q -rs

# container tier (red-skip with reason if no runtime):
uv run --no-project --with pytest --with dnspython python -m pytest tests/acceptance -m container -q -rs

# grep gates (every PR):
ci/grep_gates.sh            # G5 (must be green) + G1 tripwire (RED on main by design)
# G4: tests/acceptance/test_routes_enumeration.py (in default tier)

# chaos / property tiers (seeded, bounded):
uv run --no-project --with pytest --with dnspython python -m pytest tests/ -m "property and not netns" -q
uv run --no-project --with pytest --with dnspython python -m pytest tests/ -m chaos -q --maxfail=1
```

## What lives where

| Fixture | Module | Tier |
|---|---|---|
| F1 netns harness (ns-client/ns-mid/ns-srv, veth, nft DROP) | `fixtures/f_netns.py` | netns |
| F2 fake DNS world (2 stub upstreams + decoy dnsmasq PID) | `fixtures/f_fake_dns.py` | default |
| F3 fake STUN responder (EIM/EDM; DERP-16-frame slot open for S5a) | `fixtures/f_stun.py` | default |
| F4 10-node + 500-device store + legacy/v3 ACL mirrors | `fixtures/f_store.py` | default/property |
| F5 hostile corpus, hash-locked | `corpus/` + `corpus/CORPUS.sha256` | default |
| F6 fault injector (SIGKILL-mid-write, FakeClock, 1-bit flips) | `fixtures/f_faults.py` | chaos |
| F7 resolver images (specs only; runtime probe first) | `fixtures/f_containers.py`, `images/*.Dockerfile` | container |
| F8 TLS world (throwaway CA, pin-mismatch + expired) | `fixtures/f_tls.py` | default |

Red-first strict-xfail rows currently in the harness (12 collected): see
`tests/acceptance/test_acl_symmetry_policy_v3.py` (ACL-01/02/07/09),
`tests/acceptance/test_f4_store.py`, `tests/acceptance/test_gates_g1_g5.py`
(G1 legacy escrow tripwire), `tests/acceptance/test_ha_failover_key_expiry.py`
(HA-01/KEY-04/KEY-06), `tests/acceptance/test_route_matrix.py` (RT-06/07), and
`tests/test_robustness.py`. They are not allowed to disappear silently; each
must flip to a passing test when its implementation/condition lands. Check
the live list with `pytest --collect-only -q -m xfail`.

Corpus lock regenerate deliberately:
`uv run --no-project --with dnspython python -m tests.acceptance.corpus.generate --write-lock`
