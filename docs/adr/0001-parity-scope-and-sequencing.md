# ADR-0001: Parity scope, sequencing, and the S0 security gate

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator (owns Q1–Q5), longtermlarry (docs/ADR skeleton), researchkat (evidence),
  programmerpaul (implementation), skepticsammy (adversarial review)
- **Cards:** S0 `t_4ccdc1b6` `t_182adb95` `t_6e265d11` `t_33124c08`; S1 `t_6236478a`;
  S2 `t_2d878af3`; S4 `t_73ceb5df`; S6 `t_2c659c24`; S3 / S5 not yet carded
- **Supersedes:** —

## Context

"Tailscale parity" is not a feature list, it is a set of network behaviours that only work if the
control plane can be trusted with identity and the dataplane can be reconciled without lockout.
At the audit baseline `main@de20b84`:

- The control plane is unauthenticated and hands out **private keys** for any UUID
  (`server.py:72–79` → `shomescale_store.py:232–243`).
- ACL filtering is bypassed for any caller that does not name itself, and the shipped daemon never
  names itself (`client_daemon.py:144`, `server.py:66`, `shomescale_store.py:229`,
  `shomescale_store_acls.py:110–112`). Proven by probe — docs audit §4.1.
- `wg syncconf` reconciles peers, not routes; the update path already uses it
  (`client_wireguard.py:189`) while every `AllowedIPs` is a `/32` (`shomescale_store.py:224`), so
  the first non-`/32` advertisement would silently fail to install (design §0.3, F5).
- The suite is 81 unit/logic tests on a mocked `wg` CLI: it cannot detect a wrong route, a missing
  forward rule or a broken handshake (design §1, audit §3.3).

Kernel WireGuard does not expose its UDP socket to userspace, so classic STUN hole punching is not
available; the design replaces it with control-plane-observed endpoints (design §0, §4.4).

## Decision drivers

1. **No feature may ship on top of a private-key-escrow control plane.** A router into every home
   LAN (subnet routing) and a universal traffic-intercept point (exit node) are strictly worse than
   nothing if identity is unauthenticated.
2. **Reversibility beats speed.** Every stage must be removable by an operator who has lost
   connectivity (design §7.2 no-lockout protocol).
3. **The substrate must precede the features.** Route management, not feature code, is what makes
   S2–S5 testable at all.
4. **Evidence before claims.** A stage is done when a kernel-level test proves it, not when the
   unit suite is green (ADR-0010).

## Considered options

| Option | Assessment |
|---|---|
| **A. Port Tailscale's feature checklist top-down** (exit node first, because it is the most visible) | Rejected: builds a traffic-intercept point on unauthenticated identity and an unreconciled route table. Highest-value demo, worst first step. |
| **B. Dependency-ordered S0 → S1 → S2 → S3 → S4 → S5 → S6 with explicit gates** (design §9) | **Chosen.** Each stage's gate is a behaviour that fails closed, and each depends only on stages before it. |
| **C. Userspace WireGuard (`wireguard-go`) first, to unlock real STUN punch-through** | Deferred, not rejected: owning the socket is the only way to do true NAT traversal (design §10 Q3). Cost is a new dataplane, per-packet performance, and a second implementation of every route/ACL rule. Revisit after S4 telemetry shows how much of the fleet is symmetric-NAT-only. |
| **D. IPv6-first traversal before any NAT work** | Deferred: if the real deployment has global v6, it deletes most of S4 (design §10 Q4). Needs an operator answer about the uplinks; until then S4 stands. |

## Decision

Build parity in the design's dependency order, with **S0 as a hard gate**: no subnet routing, exit
node, NAT traversal, relay or HA work merges before the control plane authenticates callers,
identity is enforced on the wire, private keys no longer leave the node, and revocation actually
removes a peer. S1 (route manager + snapshot/restore + feature flags) lands next as the dataplane
substrate. S2 precedes S3 (both need forwarding and MSS clamping). S4 precedes S5 (path selection
needs a fallback to select). S6 is last.

## Consequences

**Positive**
- Every later feature inherits an identity-bound, reversible control plane instead of retrofitting one.
- The threat model becomes writable: assets and trust boundaries stop moving (design §3).
- Stage gates are executable, so "done" is falsifiable rather than a status emoji.

**Negative / costs**
- The visible feature list stalls while S0/S1 land. There is no exit-node demo this quarter.
- Protocol v2 (`v`, `id`, `ts`, `nonce`, `caps`) is a breaking change for `get_peers`/`get_keys`;
  the compatibility plan (design §5.4) is real work, not a formality.
- The key model change cannot be rolled back cleanly (design §7.4): it needs a dual-key window.

**Follow-ups**
- Card S3 and S5 (they exist only as design text today).
- Answer Q5 (which host is the directory server) — it determines whether "supported deployment"
  means one Pi or a VPS, and therefore whether S0's firewall rules are even applicable.
- Publish `docs/roadmap.md` from the board so this sequencing is visible to readers of the repo.

## Verification / exit criteria

| Gate | Must be true |
|---|---|
| S0 | unauthenticated `get_keys` and `get_peers` return 401; ACL filtering is applied on the wire for a client that does not name itself; private keys never leave the node; a revoked peer disappears from peer lists and cannot fetch keys, and survives a rotation |
| S1 | route-diff converges in one pass; reversible from snapshot; **no behaviour change** with all flags off |
| S2–S6 | per design §9 gates; none may close without an L2 netns test (ADR-0010) |

## Open questions

- Q4 (IPv6-first) — could reorder S4 entirely.
- Q5 (canonical server host) — affects S0's network-isolation assumption and the deployment design §2.
- Does the operator want a *supported* single-node deployment before HA, or is HA required for the
  first "supported" label? (Design assumes single-server + backup is acceptable for v1.)

## References

- `docs/design/networking-design.md` §0, §1, §5, §7, §9 (card `t_05848605`, baseline `e5a0e17`).
- `docs/audit/2026-12-20-baseline-audit.md` §2, §4, §5.
- `docs/design/deployment-operations.md` §1, §13 (card `t_a18d5608`).
