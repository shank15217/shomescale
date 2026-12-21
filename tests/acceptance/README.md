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

Strict-xfail red-first rows currently in the harness: **ACL-01** (full ACL-01..09 property+policy-v3 equivalence suite in test_acl_symmetry_policy_v3.py, QA-P t_84f17fc8)
(is_allowed vs filter_peers) and **G1** (privkey escrow). They are not
allowed to disappear; they must flip to passing tests on the fix.

Corpus lock regenerate deliberately:
`uv run --no-project --with dnspython python -m tests.acceptance.corpus.generate --write-lock`
