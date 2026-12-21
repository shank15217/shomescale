# Architecture Decision Records

Decisions are recorded, not remembered. Each ADR captures one decision, the evidence that forced
it, the options that were rejected, and what would make us revisit it.

**Last consolidated:** 2026-12-21 (UTC) by `t_5c2f3659`, against `main@de20b84`. The parity *map*
(design docs, gate register, card graph, matrix provenance) is `docs/design/parity-index.md`; the
status view is `docs/roadmap.md`; the test counts are `docs/testing.md`.

## Process

- **One decision per ADR.** If a paragraph starts with "also", it is a second ADR.
- **Immutable after acceptance.** Change the decision by writing a new ADR that says
  `Supersedes: ADR-00XX`; never edit history. Typo fixes are allowed and noted in the commit.
  ADRs still in `Proposed` may have their **status and card links** corrected — that is housekeeping,
  not a decision change.
- **Evidence or `[assumption]`.** Every claim about the code cites `file:line` at a named commit;
  every claim about the world cites a source with a date. Anything else is marked `[assumption]`.
- **Statuses:** `Proposed` → `Accepted` (with the card/PR that implemented it) → `Superseded` /
  `Deprecated` / `Rejected`. `Proposed (skeleton)` means the drivers and options are captured but the
  choice is not made — it needs an operator ruling or implementation evidence.
- **Card linkage.** Each ADR names the kanban cards that implement it. The ADR is where the *why*
  lives; the board is where the *state* lives.

## Template

```markdown
# ADR-00XX: <decision in one line>

- Status: Proposed | Accepted | Superseded by ADR-00YY | Rejected
- Date: YYYY-MM-DD | Deciders: <names/roles> | Cards: <t_xxxxxxxx>

## Context        what is true today, with file:line evidence
## Decision drivers   what forces the choice (constraints, not preferences)
## Considered options  table: option | why not (or why)
## Decision       one paragraph, testable
## Consequences   positive / negative / follow-ups, incl. what gets harder
## Verification   the gate: what must be true (test, probe, runbook) before Accepted
## Open questions  decisions this ADR explicitly does not make
```

## Index

| ADR | Decision | Status | Depends on | Cards |
|---|---|---|---|---|
| [0001](0001-parity-scope-and-sequencing.md) | Parity scope, sequencing, and S0 as a hard security gate | Proposed | — | S0 `t_4ccdc1b6` `t_182adb95` `t_6e265d11` `t_33124c08`; S1 `t_6236478a`; S2 `t_2d878af3`; S4 `t_73ceb5df`; S6 `t_2c659c24`; trains `t_80745a8a` `t_40ef4db5` |
| [0002](0002-coordination-auth-and-node-identity.md) | Authenticated coordination plane; client-held keys; retire escrow | Proposed | 0001 | `t_4ccdc1b6` `t_182adb95` `t_f96d5651` `t_33124c08` `t_6e265d11` |
| [0003](0003-route-manager-substrate.md) | A diff-based route manager owns the dataplane | Proposed | 0002 | `t_6236478a` |
| [0004](0004-subnet-routing.md) | Subnet routing via advertisement + approval, router-side ACL | Proposed (skeleton, Q1) | 0002, 0003 | `t_2d878af3`, `t_a40a8466` (S2b) |
| [0005](0005-exit-node.md) | Exit node on a separate interface with a kill switch and armed revert | Proposed (skeleton, Q2) | 0003, 0004 | `t_5a7db662` |
| [0006](0006-nat-traversal-observed-endpoints.md) | NAT traversal via control-plane-observed endpoints; STUN classifies only | Proposed | 0002, 0003 | `t_73ceb5df`, `t_64ade272` (S4b), `t_1cbfe699` (S4c) |
| [0007](0007-relay-fallback.md) | Relay fallback: UDP port-demux first, DERP-shaped framing later | Proposed (skeleton) | 0006 | `t_429aca04` (S5-0), `t_8cf58e0d` (S5a), `t_9c063ef1` (S5) |
| [0008](0008-multi-server-ha.md) | Multi-server HA: Postgres store, IP leases, monotonic epochs | Proposed (Q3) | 0001, 0003 | `t_2c659c24`, `t_ee7697a8` (S6b) |
| [0009](0009-feature-flags-and-no-lockout-rollout.md) | Feature flags + no-lockout rollout with armed revert | Proposed | 0003 | `t_6236478a` (implemented on branch) |
| [0010](0010-test-strategy-and-ci-gates.md) | Test tiers L0–L3; no dataplane claim without a netns test | Proposed | 0003 | `t_2d878af3`, `t_73ceb5df`, `t_dd70dca0` (QA-H), `t_84f17fc8` (QA-P), `t_cf62afcf` (QA-N), `t_f991fab9` (QA-S) |
| [0011](0011-integration-first-and-base-rule.md) | Integration-first: all new work bases on the network train; P1 is the one exception | **Accepted** (enacted as 20 board edges) | 0001 | `t_40ef4db5`, `t_9aad7f2f`, all W1–W5 cards |
| [0012](0012-product-plane-scope-and-substitutes.md) | Product-plane scope in three tiers: never / deferred-with-trigger / carded-with-veto | Proposed (Q‑R5.1, P8 veto) | 0011 | `t_88c5feb9` `t_6fc75154` `t_45b8bd65` `t_b654dff2` |
| [0013](0013-single-flow-telemetry-subsystem.md) | One flow subsystem: the audit chain owns records, P8 owns flows | **Accepted** (P8 gated on P7) | 0002, 0010 | `t_44f8f284`, `t_45b8bd65`, `t_f56901cb` |
| [0014](0014-reserved-mesh-addresses.md) | Reserved mesh addresses are an allocator-owned register; `.100`/`.254`/`.255` refused | Proposed (Q3 for pool size) | 0008 | `t_ee7697a8` (S6b), `t_d5c2e80d` (P4) |

**Two Accepted, twelve Proposed.** Nothing moves to `Accepted` on the strength of a memo: it takes either
a signed ruling (`docs/decisions/2026-12-20-operator-rulings.md` §6) or merged code with its gate.

Note on 0010: the earlier text said "L0–L4"; the ladder that R4 and the QA cards actually use has four
levels, **L0–L3** (R4 §8). This index uses L0–L3 throughout; `0010`'s body still says L4 and is corrected
when the ADR is next touched, since editing a body is not housekeeping.

## ADRs added by this consolidation (2026-12-21)

| ADR | Why it exists |
|---|---|
| 0011 | R4 decided the branch strategy and enforced it with 20 board edges, but the decision existed only inside a research artifact outside the repo. |
| 0012 | R3, R4 and R5 produced three different scope statements; R5 reopened two items R4 had excluded, so "out of scope" was no longer true. |
| 0013 | R4 de-duplicated R2.7 and P8 in one sentence of prose; the R2.7 card body still contradicts it. |
| 0014 | Two reserved addresses were invented in three documents and delegated to a card that never recorded the requirement. |

## Decisions awaiting an operator ruling

These block `Accepted` status and, for Q5, block doc publication (`docs/README.md` §5). **None is signed
as of 2026-12-21** — the checkboxes in `docs/decisions/2026-12-20-operator-rulings.md` §6 are empty.

| # | Question | Recommended answer (memo) | ADR | Impact if unanswered |
|---|---|---|---|---|
| Q1 | Subnet routing default: NAT-masquerade or routed (`option:121`) | `nat` default, `route` opt-in | 0004 | cannot state a forwarding default; the branch already ships `nat` in three places |
| Q2 | May the directory server also be an exit node? | no — not in v1, not on the same host even later | 0005 | S3's scope and the threat boundary stay undefined |
| Q3 | Mesh target size: `/24` (implemented) or `/10` (HTML claim) | stay `/24`, fix the HTML | 0008, 0014 | lease schema and the reserved-address register scale differently |
| Q4 | IPv6-first traversal before NAT work, if the deployment has v6 | no v6 in this deployment; S4 stands | 0001, 0006 | S4 could be re-scoped rather than finished |
| Q5 | Which host is the canonical directory server | orange-pi01, LAN-only v1 | 0001, 0002 | `docs/topology.md` cannot be written; README claims three different servers |
| Q‑R5.1 | Is any public inbound exposure acceptable from the lab? | no ⇒ Serve-only, R5.2 cancelled | 0012 | `t_88c5feb9` is implement-or-cancel, not defer |

Options, tradeoffs, costs and the exact change list for Q1–Q5: `docs/decisions/2026-12-20-operator-rulings.md`.

## Supersession map

No ADR has been superseded yet. `0004`–`0008` are skeletons awaiting their rulings; filling in their own
`Decision` section is an edit to an unaccepted ADR, not a supersession.
