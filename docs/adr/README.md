# Architecture Decision Records

Decisions are recorded, not remembered. Each ADR captures one decision, the evidence that forced
it, the options that were rejected, and what would make us revisit it.

## Process

- **One decision per ADR.** If a paragraph starts with "also", it is a second ADR.
- **Immutable after acceptance.** Change the decision by writing a new ADR that says
  `Supersedes: ADR-00XX`; never edit history. Typo fixes are allowed and noted in the commit.
- **Evidence or `[assumption]`.** Every claim about the code cites `file:line` at a named commit;
  every claim about the world cites a source. Anything else is marked `[assumption]`.
- **Statuses:** `Proposed` → `Accepted` (with the card/PR that implemented it) → `Superseded` /
  `Deprecated` / `Rejected`. `Skeleton` below means the decision drivers and options are captured
  but the choice is not yet made — it needs an operator ruling or implementation evidence.
- **Card linkage.** Each ADR names the kanban cards that implement it. The roadmap is the board;
  the ADR is where the *why* lives.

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
| [0001](0001-parity-scope-and-sequencing.md) | Parity scope, sequencing and the S0 security gate | Proposed | — | S0–S6 |
| [0002](0002-coordination-auth-and-node-identity.md) | Authenticated coordination plane; client-held keys; retire escrow | Proposed | 0001 | t_4ccdc1b6, t_182adb95, t_33124c08 |
| [0003](0003-route-manager-substrate.md) | A diff-based route manager owns the dataplane | Proposed | 0002 | t_6236478a |
| [0004](0004-subnet-routing.md) | Subnet routing via advertisement + approval, router-side ACL | Proposed (skeleton) | 0003, 0002 | t_2d878af3 |
| [0005](0005-exit-node.md) | Exit node as a separate interface with a kill switch and armed revert | Proposed (skeleton) | 0003, 0004 | *not yet carded* |
| [0006](0006-nat-traversal-observed-endpoints.md) | NAT traversal via control-plane-observed endpoints; STUN for classification only | Proposed | 0002, 0003 | t_73ceb5df |
| [0007](0007-relay-fallback.md) | Relay fallback: UDP port-demux first, DERP-style TCP/443 later | Proposed (skeleton) | 0006 | *not yet carded* |
| [0008](0008-multi-server-ha.md) | Multi-server HA: Postgres store, IP leases, monotonic epochs | Proposed | 0001, 0003 | t_2c659c24 |
| [0009](0009-feature-flags-and-no-lockout-rollout.md) | Feature flags + no-lockout rollout with armed revert | Proposed | 0003 | S1 (implemented on branch) |
| [0010](0010-test-strategy-and-ci-gates.md) | Test tiers L0–L4; no dataplane claim without a netns test | Proposed | 0003 | t_2d878af3, t_6e265d11 |

## Decisions awaiting an operator ruling

These block `Accepted` status and, in two cases, block doc publication (`docs/README.md` §5):

| # | Question | ADR | Impact if unanswered |
|---|---|---|---|
| Q1 | Subnet routing default: NAT-masquerade or routed (`option:121`) | 0004 | cannot pick an `AllowedIPs`/forwarding default; lab vs LAN-host reachability differ |
| Q2 | May the directory server also be an exit node? (design recommends no) | 0005 | exit node can collapse the threat boundary it is meant to protect |
| Q3 | Mesh target size: `/24` (254 peers, as implemented) or `/10` (as the HTML claims) | 0008 | IP lease schema and DNS materialisation scale differently |
| Q4 | IPv6-first traversal before NAT work, if the real deployment has v6 | 0001, 0006 | could delete most of S4 |
| Q5 | Which host is the canonical directory server | docs/README §5, ADR-0001 consequences | topology doc cannot be written; deployment design targets a different host than README |
