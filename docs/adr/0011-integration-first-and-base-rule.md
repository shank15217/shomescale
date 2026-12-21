# ADR-0011: Integration-first branch strategy and the base-on-train rule

- **Status:** Accepted (enacted on the board; no source change in this branch)
- **Date:** 2026-12-21 (UTC) / 2026-12-20 (EST) · **Records a decision taken in:** R4 `t_3d584283` §3–§4, `10.2`
- **Deciders:** researchkat (R4 synthesis), longtermlarry (this record), programmerpaul (train owner)
- **Cards:** base = `t_40ef4db5` (network train, child of `t_80745a8a` security train); the rule is
  applied by 20 dependency edges, listed in §Verification
- **Supersedes:** — · **Consolidates:** the branch/base discussion in `docs/roadmap.md` §1 and R4 §3

## Context

`main` is a single commit (`de20b84`, "chore: restore testable project baseline") and **every piece of
security and networking work sits on an unmerged branch**. Verified for this record on 2026-12-21 with
`git merge-base --is-ancestor` and `git rev-list --count main..<branch>`:

| Branch | Head | Commits ahead | Touches `server.py` | Collected tests |
|---|---|---|---|---|
| `ci/baseline` | `de20b84` | 0 | identical to `main` | 81 |
| `sec/coord-auth-t_4ccdc1b6` | `f4d34fc` | 1 | yes | 112 |
| `integration/security-train` | `5a2d8ef` | 1 | yes | 100 |
| `peer-identity-acl` | `54a9218` | 1 | yes | 100 |
| `qa/peer-validation-tests` | `afc7a80` | 1 | no (test-only) | 118 |
| `fix/dashboard-security` | `5bae8f3` | 1 | yes | 106 |
| `harden/resources-acl-dns-t_b3cd4fe1` | `b229bb7` | 1 | yes | 108 |
| `feat/s1-route-manager-t_6236478a` | `6e8d9de` | 1 | no | 139 |
| `feat/s2-subnet-routing-t_2d878af3` | `70e55bd` | 3 | yes | 218 |
| `feat/s4-nat-traversal-t_73ceb5df` | `8333279` | 4 | yes | 189 |
| `feat/ha-epochs-leases-t_2c659c24` | `6ad91b9` | 1 | yes | 112 |
| `feat/s5-0-relay-dataplane` | `de20b84` | 0 (card `t_429aca04` running) | no | 81 |
| `docs/audit-parity-adr` | `4bdc2a0` | 2 | no (docs-only) | 81 |

Two facts make the strategy:

1. **`server.py` is touched by every code-carrying branch** (`git diff --stat main..<branch> -- server.py`
   is non-empty for all nine of them). The coordination plane is the universal collision point, and it
   is also the file the identity rewrite must own.
2. **`shomescale_dns.py` is touched by none of them** — verified across all ten code branches, not just
   R4's six. DNS answer correctness therefore has no merge surface and can start immediately.

R4 already acted on this: it created nine implementation cards (P1–P9) and added 20 dependency edges
pinning each new card behind a train. That is the decision; it was never written down as a decision, so
a future card could quietly cut from `main` again.

## Decision drivers

1. **A branch cut from `main` today is a merge conflict with a known, dated future** — not a risk, a
   scheduling fact given §Context 1.
2. **Integration risk is cheaper to pay once than N times.** Ten Pis upgrade in waves (design §5.4), so
   the wire format must change in one place with a dual-accept window, not in nine rebases.
3. **Review must happen against a green base.** A reviewer comparing two branches cannot tell a
   regression from a conflict resolution.
4. **The cheap, isolated work should not wait for the expensive, contended work.** P1 (DNS) is ~100
   lines in files no branch owns.

## Considered options

| Option | Assessment |
|---|---|
| **A. Every new card bases on `main`; merge at the end** | Rejected. Guarantees nine simultaneous conflicts in `server.py`, and every card's tests would be written against a protocol that is about to change under it. |
| **B. Base every new card on the network train `t_40ef4db5`, one documented exception** | **Chosen.** The train is the only ref that contains the security work plus S1/S2/S4/S6; a card based there inherits a green suite and a stable protocol. |
| **C. Base per-card on whichever feature branch it is closest to** | Rejected. Reproduces option A inside W4 (S4b on S4, S2b on S2, S6b on S6 → three incompatible `server.py` shapes). |
| **D. Abandon the branches and rewrite from `main`** | Rejected. Six branches carry 878 collected tests between them, several proven in netns; discarding them re-buys work already paid for. Held as a fallback only if the train does not converge (R4 §11). |

## Decision

**Integrate before building.** The merge base for all new feature work is the network train
`t_40ef4db5` (which contains the security train `t_80745a8a`). Exactly one card may start off `main`:
**P1, DNS answer correctness (`t_9aad7f2f`)**, because `shomescale_dns.py` is untouched by every branch
and its only contended hunk is ~10 lines in `shomescale_store.py`. Any card that needs to start off
`main` must show the same collision evidence in its own body before it is dispatched.

Two corollaries that are part of the decision:

- **Base moves are gated, not advisory.** No feature branch's base changes unless the integration
  branch passes `pytest` + `ruff` + `mypy` (security gate **G10**).
- **Blocked-for-execution cards are not re-opened as new work.** `t_182adb95`, `t_2d878af3`,
  `t_73ceb5df`, `t_2c659c24` are blocked on iteration budget / lost worker, not on design; their code
  is what the train merges. See §Open questions for the disposition the operator must still choose.

## Consequences

**Positive**
- One place to fix the protocol; one place to run the dual-accept window; one green base to review to.
- P1 can run during integration, so the schedule does not idle behind the slowest train.
- The board *enforces* the plan (20 edges) rather than describing it in prose.

**Negative / costs**
- Integration lands nothing visible: W0 ships no feature. The payoff is entirely in W1+.
- The train is a bottleneck with one owner; if it stalls, every W1–W5 card stalls (R4 §11 signal).
- Rebasing the untouched branches later gets more expensive the longer the train takes.

**Follow-ups**
- `docs/roadmap.md` §1 now carries the verified branch inventory in §Context above instead of the old
  "9 branches, 102–218 collected" line, which undercounted the branches and both of its bounds.
- Every card body created from here should state its base ref explicitly.

## Verification / exit criteria

The rule is verifiable on the board, not in prose. As of 2026-12-21 the following edges exist in
`task_links` (read back from the DB, not from memory):

- `t_40ef4db5 → {t_171dcd62, t_275ba4fc, t_4f29e7d0, t_5d275094, t_2e23ad0f, t_82ac8934, t_44f8f284,
  t_b654dff2}` — all eight R2 cards base on the train.
- `t_40ef4db5 → {t_a40a8466, t_ee7697a8, t_1cbfe699, t_64ade272, t_8cf58e0d}` — the W4 dataplane cards.
- `t_40ef4db5 → {t_e5c44446, t_58bbde0e, t_ea0fe4c0, t_974540ab, t_f56901cb, t_45b8bd65, t_afa9df49}`
  — the product-plane cards.
- `t_80745a8a → t_73a31da5`, `t_80745a8a → t_40ef4db5` — the leaked-key card and the network train are
  gated on the security train.
- `t_9aad7f2f` (**P1**) has **no** `t_40ef4db5` parent — the single documented exception.

W0 exit criterion (from R4 §6, unchanged): one integration commit where `pytest` ≥ 81 passes,
`ruff`/`mypy` clean, security + all four networking branches present, and the auth conflict
(proof-of-possession vs static bearer token) has a recorded decision.

## Open questions

- **Disposition of the four blocked cards** — close as integrated once the train contains their commits
  (recommended: less duplicated review), or resume with a raised iteration budget, accepting that they
  will conflict with the train they were meant to feed. Recorded as a comment on `t_40ef4db5`.
- **`harden/resources-acl-dns-t_b3cd4fe1` (`b229bb7`) is not in either train** and is not mentioned in
  R4's unmerged-commit list. It touches `server.py` (+69), `client_dns.py` (+223) and adds a 589-line
  suite (108 collected). Someone must decide whether the network train absorbs it or it is abandoned;
  until then the board shows `t_b3cd4fe1` as `done` while its work is unreachable from any branch.
- Does the train take `fix/dashboard-security` (`5bae8f3d`)? P6 (`t_974540ab`) requires it merged, and
  neither train currently contains it.

## References

- `docs/design/r4-parity-roadmap.md` (frozen copy of R4, card `t_3d584283`) §3.1, §3.2, §4, §10.2, §10.4.
- `docs/audit/2026-12-20-baseline-audit.md` §5 (branch landscape).
- `docs/adr/0010-test-strategy-and-ci-gates.md` (G10 lives there).
- Verified in this branch: `git merge-base --is-ancestor`, `git rev-list --count main..<branch>`,
  `git diff --stat main..<branch> -- server.py shomescale_dns.py`, and
  `pytest tests/ --collect-only -q` in a `git archive` extraction of each branch.
