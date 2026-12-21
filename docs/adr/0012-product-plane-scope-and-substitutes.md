# ADR-0012: Product-plane scope — what we decline, what we defer, and what reopened

- **Status:** Proposed (two operator vetoes outstanding: Q‑R5.1 and the P8 cancellation right)
- **Date:** 2026-12-21 (UTC) / 2026-12-20 (EST)
- **Deciders:** researchkat (R3 §11, R4 §5, R5 §4.10/§5.3), longtermlarry (this record), operator (vetoes)
- **Cards:** out of scope — none; deferred-conditional — `t_88c5feb9` (R5.2 public ingress, Q‑R5.1),
  `t_45b8bd65` (P8 flow visibility, cancellable); carded substitutes — `t_6fc75154` (R5.1 SSH certs),
  `t_b654dff2` (R2.8 Serve)
- **Consolidates:** R4 §5 (out of scope), R4 §10.3 (deferred with triggers), R5 §5.3 (not carded)
- **Supersedes:** the R4 sentence "Public ingress (Funnel analogue) — out of scope" **as written**; see §Context 2

## Context

Three research passes produced three different scope statements, and one of them changed the other:

1. **R3/R4 declined a set of Tailscale features**, each with a substitute, because the lab has one
   operator, one tailnet, no user store and no abuse desk. R4 §5 is the authoritative list.
2. **R5 reopened two of them.** R4's trigger for a Funnel analogue was "relay (S5a) + Serve (R2.8)
   merged **and** an abuse/rate-limit policy written". R5 wrote the abuse policy (§4.6), fixed the
   topology (the public splice is ordinary TCP over the tunnel, *not* the DERP frame set), and created
   `t_88c5feb9` with `parents=[R2.8, S5a, S4b]`. So public ingress is no longer "out of scope"; it is
   **deferred-conditional on operator ruling Q‑R5.1** — "is *any* public inbound exposure acceptable
   from the lab?" — and if the answer is (b) the card is *cancelled*, not deferred.
3. **Taildrop did not reopen, and its reason changed.** R4 scored it out because the vendor page says
   "Taildrop is currently in alpha" (validated 2026-01-05, cited in R4 [9]) and because it bypasses ACLs
   by design. R5 restates it as "never" in this architecture (R5 §5.3). The reason to record is not
   effort — it is that cloning a feature whose documented behaviour is to ignore the access-control
   model, in a project whose headline risk is ACL correctness, is the wrong trade.

A scope list that mixes "we decided never", "we deferred until a trigger" and "the trigger fired and we
re-decided" is not a scope list; it is three decisions wearing one table. This ADR separates them.

## Decision drivers

1. **A veto is a decision.** The operator's ability to cancel P8 and R5.2 must be written where the
   cards are, or the cards will be built by whoever picks them up.
2. **Substitutes must be named**, otherwise "out of scope" means "unaddressed" and the need reappears
   as scope creep (R4 §11 names exactly that risk).
3. **One operator, one tailnet** is the product. Anything that needs a user store, an abuse desk or a
   second tenant is a different product.
4. **Trust boundaries are cheap to keep and expensive to restore.** Public ingress and the directory
   server must not become the same host (R5 Q‑R5.3, consistent with ADR-0005/Q2).

## Considered options

| Option | Assessment |
|---|---|
| **A. Chase feature parity row by row** | Rejected. Buys R2.6 lock, Serve, Taildrop and Funnel ahead of ACL correctness and packaging, which is the opposite of the compounding-lab-value preference. |
| **B. Decline permanently and stop discussing it** | Rejected for public ingress: R5 made the design settled and the abuse policy real, so a permanent "no" would be a decision made on stale grounds. Preferred for Taildrop, multi-tenancy and MDM, where the reasons are structural. |
| **C. Three-tier scope: *never* / *deferred with a trigger* / *carded with a veto*** | **Chosen.** Each item lands in exactly one tier, and the tier changes only by a new ADR. |

## Decision

Scope is recorded in three tiers. Moving an item between tiers requires a new ADR.

**Tier 1 — never in this architecture** (no card; revisiting needs a new ADR, not a card):

| Item | Why never | What exists instead |
|---|---|---|
| Taildrop-style device-to-device file transfer | Vendor feature is alpha and deliberately bypasses ACLs (R4 [9], R5 §5.3) | nothing; ACL correctness comes first |
| Multi-tenant tailnets | one tailnet *is* the product (Headscale precedent, R4 [10] §2.9) | — |
| MDM / system policy | there is no fleet to manage | packaging + policy v3 |
| SSH session recording, SFTP/SCP interception, env forwarding | needs the in-process SSH server we are not writing (R5 §5.3) | R5.1 short-lived certificates, host `sshd` does the work |
| Flow logs as a forensic record | peer-reported fields are spoofable (R3 §4.10) | P8 opt-in rows carrying `provenance=reported` |

**Tier 2 — deferred, with a trigger that is a card graph, not a sentence:**

| Item | Trigger | Card |
|---|---|---|
| Public ingress (Funnel analogue) | R2.8 + S5a + S4b `done` **and** Q‑R5.1 answered "yes" | `t_88c5feb9` (cancelled if the answer is "no") |
| Flow visibility (P8) | P7 diagnostics fail to answer the operator's real question | `t_45b8bd65` (cancellable, lowest value at home) |
| SSH via certificates | R2.2 + R2.3 + R2.7 + R2.8 merged | `t_6fc75154` |
| `shomescale lock` (R2.6) | R2.2 + R2.4 + R2.5 merged | `t_82ac8934` |
| Serve (R2.8) | R2.2 + R2.3 + R2.4 merged | `t_b654dff2` |

**Tier 3 — declined at the capability level, provided by a documented subset:** app-capability grants
(`app`, `srcPosture`, `via`) are replaced by port/protocol grants in policy v3 plus node attributes;
SSH-on-port-22 interception is replaced by R5.1 certificates; users/groups/OIDC/SCIM are replaced by
auth keys + tags + device approval, with policy v3 keeping email principals so OIDC stays additive.

## Consequences

**Positive**
- The card graph now carries the veto: R5.2 cannot be dispatched without Q‑R5.1, and P8 can be cancelled
  without re-litigating the roadmap.
- No future doc can quote "Funnel is out of scope" and be wrong — it is deferred with a named trigger.

**Negative / costs**
- Public ingress remains the one feature whose failure mode is *public*; the design (R5 §4.6–4.8) exists
  to keep that from being accidental, and it is unreviewed production surface until it runs.
- P8 sitting in a wave while being nominally cancellable wastes planning attention; it is deliberately
  last (W6) so the cost of carrying it is one row.

**Follow-ups**
- R5 §5.2 imposes deltas on five existing card **bodies** that are not yet applied: `t_275ba4fc` (accept
  an `sshcert` envelope on the same device proof), `t_4f29e7d0` (compile the `ssh` block, typed refusal
  for `action: "check"`, `nodeAttrs` gains `ssh`/`funnel`), `t_44f8f284` (six new audit event types with
  `policy_version` + `config_epoch`), `t_b654dff2` (two CAs, separate keys), `t_8cf58e0d` (relay may
  terminate public TCP ingress; reserve 80/443), `t_afa9df49` (ship the sshd drop-in, two CA pubkeys, an
  empty KRL, and remove exactly those on uninstall). Verified 2026-12-21: none of these bodies contains
  the delta (grep for `ssh`/`funnel` in each body). Comments posted on the cards; the bodies are owned
  by their assignees.
- R5.1/R5.2 card bodies cite `/root/.hermes/kanban/workspaces/t_ee6bcc08/shomescale-r5-ssh-certs-and-public-ingress.md`.
  That workspace was scratch and is **gone**; the durable copy is
  `/root/.hermes/kanban/attachments/t_ee6bcc08/shomescale-r5-ssh-certs-and-public-ingress.md`
  (528 lines, sha256 `fbeb496f…efed`). Point the cards at the attachment.

## Verification / exit criteria

| Tier | Gate |
|---|---|
| Tier 1 | no card exists; a PR implementing one is rejected by reference to this ADR |
| Tier 2 | the card's `parents` are exactly the trigger set, and the veto question is named in its body |
| Tier 3 | the substitute is implemented and linked from the capability's parity-matrix row |

## Open questions

- **Q‑R5.1** — does the lab accept any public inbound exposure? Until answered, R5.2 is not merely
  blocked, it is *undefined* (implement-or-cancel).
- **Q‑R5.2/Q‑R5.3/Q‑R5.4** — domain + DNS credential holder; whether the public relay may share a host
  with the directory server; the funnel lease default (24 h proposed).
- Should P8 be cancelled now rather than carried to W6? Carrying it costs one row; cancelling loses the
  only written design for opt-in flow visibility.

## References

- R4 `docs/design/r4-parity-roadmap.md` §5 (out of scope), §10.3 (deferred with triggers), §11 (risks).
- R5 `shomescale-r5-ssh-certs-and-public-ingress.md` §4.6 (abuse controls), §4.10 (Q‑R5), §5.2 (deltas),
  §5.3 (not carded); card `t_ee6bcc08`, attachment, 528 lines.
- `docs/adr/0005-exit-node.md` (Q2 — the same separation-of-roles principle applied to the exit node).
- `docs/design/parity-index.md` §9 (live design/card drift register).
