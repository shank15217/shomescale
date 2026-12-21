# Testing: tiers, commands, and where the counts actually come from

- **Status:** Living · **Owner:** qaquinn (QA) with longtermlarry (counts) · **Reports this:** `main@de20b84`
- **Last verified:** 2026-12-21 — every number below was produced by the command printed beside it, in this
  branch's worktree, at `de20b84`
- **Update trigger:** a test file is added/removed/renamed; a tier changes runner; a stage merges
- **Supersedes:** the typed counts in `README.md:35,132`, `ROADMAP.md:15,53` and the
  `shomescale-architecture.html` footer. Those are now links to this file.

This file is the **single home for test counts** in the project (`docs/README.md` §3, rule 2 and 3: a count
carries its command, and one fact has one home). If a number here disagrees with a number elsewhere, this
file is right and the other one is a bug.

---

## 1. The rule that matters most: collected ≠ passing

`pytest --collect-only` proves a test **exists**. It proves nothing about whether it passes. The two numbers
are routinely conflated in this project's history, which is why every count below is labelled:

- **collected** — `pytest tests/ --collect-only -q`, cheap, safe on a branch you have not built.
- **passing** — `pytest tests/ -q`, requires the branch to actually run.

A branch table that quotes collected counts must never be read as "green". Where a branch is known to have
red tests, that is recorded as a defect list on its card, not inferred from this file.

---

## 2. Baseline: `main@de20b84`

| | |
|---|---|
| **Passing** | **81 passed in 29.41 s** |
| Command | `uv run --no-project --with pytest --with dnspython python -m pytest tests/ -q` |
| Environment | Python 3.14, no root, no kernel WireGuard, no netns — tests bind ephemeral ports only |
| CI | `.github/workflows/` runs the same suite on py3.9–3.13 plus `ruff` and `mypy` |

81 is the **only** number the front-door documents may state, and they state it as a link to this section.

### Per-file breakdown at the baseline

Regenerate with `pytest <file> --collect-only -q`. Sums to 81.

| File | Tests | What it covers |
|---|---|---|
| `tests/test_protocol.py` | 10 | length-prefixed JSON framing, malformed payloads |
| `tests/test_acls.py` | 9 | ACL rule engine: allow/deny, default policy, precedence |
| `tests/test_rotation.py` | 12 | key rotation, generation counter, revocation propagation |
| `tests/test_store.py` | 5 | `PeersStore` persistence, IP assignment, duplicate-name handling |
| `tests/test_dns.py` | 13 | DNS server: A records, `*.shomescale` parsing, malformed queries |
| `tests/test_web_dashboard.py` | 10 | dashboard API routes, HTML rendering, ACL tab |
| `tests/test_integration.py` | 5 | server + client + store end-to-end over real sockets |
| `tests/test_local_mesh.py` | 17 | multi-node local mesh, peer sync, `wg syncconf` (mocked) |
| `tests/test_all.py` | 0 | aggregator/smoke shim; collects nothing on its own |
| **Total** | **81** | |

The per-area table in `ROADMAP.md` §Test Coverage Status matches this breakdown; it is not a second source
of truth, it is the same rows.

---

## 3. Unmerged branches (collected counts only)

Verified 2026-12-21 by `git archive <branch> | tar -x -C <tmp> && pytest tests/ --collect-only -q` — no
checkout, no worktree churn. **These are collected, not passing.**

| Branch | Collected | Card | Stage |
|---|---|---|---|
| `sec/coord-auth-t_4ccdc1b6` | 112 | `t_4ccdc1b6` | S0 |
| `feat/revocation-e2e-t_33124c08` | 102 | `t_33124c08` | S0 |
| `peer-identity-acl` | 100 | `t_6e265d11` | S0 |
| `qa/peer-validation-tests` | 118 | `t_6e265d11` | S0 (QA; 22 known-red defects at baseline) |
| `integration/security-train` | 100 | `t_80745a8a` | S0 aggregator |
| `fix/dashboard-security` | 106 | `t_06a69027` | S0 (security fix, unmerged) |
| `harden/resources-acl-dns-t_b3cd4fe1` | 108 | `t_b3cd4fe1` | hardening, in no train |
| `feat/s1-route-manager-t_6236478a` | 139 | `t_6236478a` | S1 |
| `feat/s2-subnet-routing-t_2d878af3` | 218 | `t_2d878af3` | S2 |
| `feat/s4-nat-traversal-t_73ceb5df` | 189 | `t_73ceb5df` | S4 |
| `feat/ha-epochs-leases-t_2c659c24` | 112 | `t_2c659c24` | S6 |

Range: **100–218 collected**. The previously published bound "102–218 across 9 branches" undercounted the
branch set by two and mis-stated the floor; `sec/coord-auth` collects 112 and `integration/security-train`
and `peer-identity-acl` collect 100.

Branch-level *passing* status belongs to the card that owns the branch — quote it from there.

---

## 4. The tier ladder (ADR-0010, R4 §8)

The baseline suite is entirely **L0**. Every stage gate in `docs/roadmap.md` §2 is a kernel behaviour that L0
cannot observe, which is why the ladder exists and why no dataplane stage may claim "done" on L0 alone.

| Level | What it proves | Where it runs | Runs today |
|---|---|---|---|
| **L0** | unit and logic with `wg`/`nft`/kernel mocked | CI, seconds | ✅ 81 tests at baseline |
| **L1** | real kernel datapath: netns or two containers, fake resolvers, `nftables` DROP, MTU | per-PR on a privileged runner or the lab | ❌ no CI job; `feat/s2-subnet-routing` carries netns tests, unrunnable in CI |
| **L2** | the 10-node Pi cluster on `192.168.35.0/24` | operator-run | ❌ |
| **L3** | operator acceptance: does the lab behave like the product | operator | ❌ |

**Known discrepancy:** ADR-0010's body says "L0–L4" while four levels exist (L0–L3). R4 §8 and this table
are correct; ADR-0010 is immutable and stays wrong until it is superseded — see parity index drift item D9.

### Runner notes

- L0 needs `pytest` + `dnspython` only. `uv run pytest tests/ -q` uses the project environment; the
  `uv run --no-project --with pytest --with dnspython` form works from a bare `git archive` extraction.
- L1 needs `CAP_NET_ADMIN` (or a privileged container). It must **not** be silently skipped in CI: a skipped
  L1 job must report as *not run*, never as *pass*. R4 §8 makes this a gate.
- The `deployment-operations` design's §13 Stage 0 prescribed `python -m unittest discover tests`; the suite
  is pytest-collected. Use `pytest`.

---

## 5. What a stage must add before its gate is accepted

Per `docs/roadmap.md` §5, a stage merge is not done until the gate it claims is asserted by a test on the
real path (this is `docs/README.md` §3, rule 4) and this file's counts are regenerated in the same PR.

| Stage | The gate's test does not exist until | Owning QA card |
|---|---|---|
| S0 | anonymous `get_keys`/`get_peers` return 401; ACL is applied without a client-supplied name; a revoked peer cannot fetch keys | `t_f991fab9` (QA-S), `t_84f17fc8` (QA-P) |
| S1 | snapshot/restore is byte-identical; flags-off is a no-op | — |
| S2 | reachability + router-side enforcement + antispoof + MTU proven in netns | `t_cf62afcf` (QA-N), `t_edc6cfde` |
| S3 | control path survives; kill switch holds; v4/v6/DNS leak tests green | `t_cf62afcf` (QA-N) |
| S4 | direct path on EIM; symmetric falls back without flapping; 1 h soak | `t_cf62afcf` (QA-N) |
| S5 | relayed session survives a direct-path DROP; token/quota refusals | `t_cf62afcf` (QA-N) |
| S6 | 100 registrations ⇒ no duplicate IPs; leader kill < 30 s, no epoch regression | `t_39b85312` (QA-X) |
| DNS (P1–P4) | wire conformance for the answer-correctness suite | `t_89cf5be5` (QA-D) |
| lifecycle (P9) | upgrade/rollback/restore fixture | `t_e286f68a` (QA-L) |

---

## 6. Regenerating this file

```bash
# baseline, passing
uv run --no-project --with pytest --with dnspython python -m pytest tests/ -q

# per-file, collected
for f in tests/test_*.py; do
  printf '%-40s %s\n' "$f" \
    "$(pytest "$f" --collect-only -q 2>&1 | grep -oE '^[0-9]+ tests collected')"
done

# any branch, collected, without checkout
d=$(mktemp -d); git archive <branch> | tar -x -C "$d"
(cd "$d" && pytest tests/ --collect-only -q | tail -1); rm -rf "$d"
```

Do not paste a number into any document without the command that produced it.
