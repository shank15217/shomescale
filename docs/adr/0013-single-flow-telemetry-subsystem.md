# ADR-0013: One flow-telemetry subsystem — audit chain owns records, P8 owns flows

- **Status:** Accepted (decision enacted on the board; the R2.7 card's title still contradicts it — see §Consequences)
- **Date:** 2026-12-21 (UTC) / 2026-12-20 (EST) · **Records a decision taken in:** R4 `t_3d584283` §10.1.4
- **Deciders:** researchkat (R4), longtermlarry (this record)
- **Cards:** `t_44f8f284` (R2.7 audit log + UI), `t_45b8bd65` (P8 opt-in flow visibility), `t_f56901cb` (P7 metrics — P8's parent)

## Context

Two cards were written to describe the same subsystem from different directions:

- `t_44f8f284` — "R2.7: hash-chained audit log **+ opt-in netflow** + read-only audit UI". The title and
  body (the word "netflow" appears four times in the body as of 2026-12-21) propose per-peer flow
  accounting inside the audit log.
- `t_45b8bd65` — "P8: opt-in local flow visibility (cancellable)". P8's parity-matrix row (O8) is the
  opt-in, provenance-labelled flow view.

A home lab running **two** flow-accounting subsystems has two sources of truth for "who talked to whom",
two retention rules, and two answers when the audit chain and the flow table disagree. The audit chain's
value is that it is *complete and ordered*; a flow table's value is that it is *cheap and approximate*.
Putting approximate, peer-reported rows inside the ordered chain destroys the first property and does not
improve the second.

## Decision drivers

1. **One question, one table.** "What changed?" (audit) and "how much moved?" (flows) are different
   questions with different retention and different trust levels.
2. **Provenance is load-bearing.** Flow fields are peer-reported and therefore spoofable (R3 §4.10);
   audit records are server-observed. Mixing them removes the distinction that makes either usable.
3. **Auditability gates everything after it.** R2.7 is sequenced first in W1 precisely because every
   later stage (lock, SSH certs, ingress) emits into it (R5 §5.2). It cannot also absorb a debated
   feature.
4. **P8 is cancellable by design**; the audit chain is not. Coupling them makes the non-cancellable part
   depend on the cancellable one.

## Considered options

| Option | Assessment |
|---|---|
| **A. R2.7 keeps audit + netflow; P8 cancelled** | Rejected. Forces a debated, spoofable data type into the trusted chain, and loses the only written opt-in flow design. |
| **B. R2.7 keeps the audit chain and the read-only UI; netflow moves to P8, which is gated on P7** | **Chosen.** Trust boundary stays clean; P8 can be cancelled with no consequence to the chain. |
| **C. Delete both; rely on P7 metrics with path labels** | Rejected as a target, kept as a fallback: if nobody reads the flow table after a week, cancel P8 and keep P7's path-labelled metrics (R4 §11). |

## Decision

**Exactly one subsystem per question.** `t_44f8f284` (R2.7) delivers the hash-chained audit log and the
read-only audit UI, and emits **no** flow metrics. `t_45b8bd65` (P8) delivers opt-in per-peer flow rows
carrying `provenance=reported`, is gated on P7 (`t_f56901cb`) for the metric taxonomy, sits in W6, and may
be cancelled by the operator without touching the chain. Any later proposal to add flow counters to an
audit record, or audit events to a flow row, is rejected by this ADR.

## Consequences

**Positive**
- The audit chain's completeness claim stays true and testable (gate **G8**: one record per mutating
  endpoint, chain verifies end-to-end).
- P8's cancellation is a one-line board change instead of a design retreat.

**Negative / costs**
- The audit UI will not answer "how much traffic did peer X send last night"; P7's metrics must, or the
  operator notices the gap. That is the honest division and it may be the weakest part of it.
- **The board still contradicts the decision.** `t_44f8f284`'s *title* and *body* both still carry the
  netflow clause (verified 2026-12-21: four occurrences in the body). A worker picking up the card as
  written would re-introduce the subsystem. The body is owned by its assignee; a comment recording this
  ADR was posted rather than silently retitling someone else's card.

**Follow-ups**
- R5 §5.2 also adds six audit event types to R2.7 (`ssh_cert_issued`, `ssh_cert_denied`,
  `ssh_krl_published`, `funnel_created/removed/rate_limited`, `acme_issued/acme_failed`) each carrying
  `policy_version` + `config_epoch`. Those belong in R2.7 and are not flow data — no conflict with this
  ADR.

## Verification / exit criteria

| Check | Gate |
|---|---|
| R2.7 scope | `grep -ri netflow` over the code merged from `t_44f8f284` returns nothing; the chain covers every mutating endpoint (G8) |
| P8 scope | every flow row carries a provenance label; nothing in the flow path writes an audit record |
| Single source | the read-only UI renders audit records only; any flow panel is P8's and is off by default |

## Open questions

- Retention for P8 rows (a privacy/capacity judgement, not a design one) — deliberately unset here.
- Does P7's path-labelled metric set make P8 redundant? Decide after P7 runs for a month (R4 §11).

## References

- `docs/design/r4-parity-roadmap.md` §10.1.4 (the de-dupe decision), §11 (over-engineering P8 risk).
- `docs/adr/0010-test-strategy-and-ci-gates.md` (G8 lives there).
- `docs/design/parity-index.md` §5 (gate register), §9 (drift register).
