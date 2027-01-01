# R6.2 merge runbook (pre-PR gates)

> **Status:** the R6.2 relay workstream merged to `main` via PR #8/#10;
> this gate checklist is retained as the reference runbook for relay
> acceptance.

Scope: merging `feat/r62c-server-relayb-*` (Relay option-B / R6.2c) into
`main`. Every gate below must be GREEN; do not weaken or skip any gate to
turn the suite green.

## 1. Full suite (lab host, root)

```sh
env -u PYTHONPATH .venv/bin/python -m pytest tests/ -q -m "not netns and not container"
```

Time budget (R10-AUDIT-CODE Q2, t_0e29f46d): `pytest-timeout` caps every
test at 120 s (thread method) and netns-tier rows at 900 s
(`tests/time_budget.py`), so a broken row fails the run instead of
wedging it. On a root lab host the netns tier would otherwise RUN during
an unfiltered full-suite pass — keep the `-m` filter above for the
default pass and run the netns legs explicitly (§2).

The TLS tests require the AKI-bearing CA (main >= `3b3dfd5`,
Authority Key Identifier on issued certs) or they fail under
Python 3.13 / OpenSSL 3.5.5 with
`SSLCertVerificationError: Missing Authority Key Identifier`.
A branch whose merge-base predates that fix must merge (or rebase onto)
main first.

## 2. Netns L2 legs — MANDATORY env var

The L2 netns rows (kernel WG + nft dataplane: `tests/test_netns_*.py`,
including the R6.2c `test_netns_r62c_relayb.py` B-lane rows)
**silently SKIP unless the env var is set**, even as root:

```sh
SHOMESCALE_NETNS_TESTS=1 env -u PYTHONPATH .venv/bin/python -m pytest tests/test_netns_r62c_relayb.py -v
```

Gate (see the module docstring): root + `ip`/`nft`/`wg` present +
`SHOMESCALE_NETNS_TESTS=1`. GitHub CI runners are unprivileged, so CI
can NEVER run these rows — a green CI alone does not prove the netns
legs. A merge is only valid when the run above shows every netns row
PASSED (never `SKIPPED`) on the lab host.

Marker note (t_0e29f46d): every `tests/test_netns_*.py` file now also
carries `pytest.mark.netns`, which is what CI's
`-m "not netns and not container"` filter deselects on and what boosts
the row to the 900 s timeout. The acceptance-tier netns rows
(`tests/acceptance/test_nat_relay_matrix.py` et al.) are capability-gated
(root + netns probe), NOT env-gated — on a root lab host they run unless
deselected; include them in the lab leg with:

```sh
SHOMESCALE_NETNS_TESTS=1 env -u PYTHONPATH .venv/bin/python -m pytest tests/ -q -m netns
```

Each netns row is bounded at 900 s; a wedged `ip netns exec` now aborts
that row instead of the run.

## 3. Static gates

```sh
.venv/bin/python -m ruff check . && echo RUFF_OK
.venv/bin/python -m mypy . && echo MYPY_OK
```

G1 secret tripwire: pre-existing privkey hits on `main` are known
red-by-design; the BRANCH DIFF must add ZERO private-key material
(`git diff origin/main...HEAD | grep -ci "PRIVATE KEY"` == 0).
