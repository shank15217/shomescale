# R6.2 merge runbook (pre-PR gates)

> **Status:** the R6.2 relay workstream merged to `main` via PR #8/#10;
> this gate checklist is retained as the reference runbook for relay
> acceptance.

Scope: merging `feat/r62c-server-relayb-*` (Relay option-B / R6.2c) into
`main`. Every gate below must be GREEN; do not weaken or skip any gate to
turn the suite green.

## 1. Full suite (lab host, root)

```sh
env -u PYTHONPATH .venv/bin/python -m pytest tests/ -q
```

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

## 3. Static gates

```sh
.venv/bin/python -m ruff check . && echo RUFF_OK
.venv/bin/python -m mypy . && echo MYPY_OK
```

G1 secret tripwire: pre-existing privkey hits on `main` are known
red-by-design; the BRANCH DIFF must add ZERO private-key material
(`git diff origin/main...HEAD | grep -ci "PRIVATE KEY"` == 0).
