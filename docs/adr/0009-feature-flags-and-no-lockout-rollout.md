# ADR-0009: Feature flags and a no-lockout rollout protocol

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator, programmerpaul
- **Cards:** S1 `t_6236478a` (flags + `shomescale-net snapshot/restore` implemented there);
  applies to `t_2d878af3`, `t_73ceb5df` and the future S3/S5
- **Depends on:** ADR-0003 (route manager)

## Context

Every parity feature changes the host's routing or filtering state. On a headless Pi behind one SSH
session, a wrong route or an armed kill switch is a physical-access incident. The design names this
the dominant operational risk and prescribes an armed revert (design §7.2) plus snaphots (§7.3) and
per-feature rollback semantics (§7.4).

At the baseline there is no feature-flag mechanism at all: behaviour is whatever the code does. The
deployment design already notes that `--bg`, PID files and a 3-line `deploy_to_vm.sh` are the entire
operational toolkit, and recommends replacing the deploy path with immutable releases and a health
gate (deployment design §8).

## Decision drivers

1. A feature must be switchable per node before it is switchable per deployment — otherwise the
   first rollout is the whole fleet.
2. Any change that can cut the management path must auto-revert without a human.
3. Rollback must be a documented, tested operation with a stated blast radius and recovery time —
   not an improvised `git revert`.
4. Operators must be able to see the effective feature set in one line.

## Considered options

| Option | Assessment |
|---|---|
| **A. Flags as environment variables read by the daemon** | Rejected: no server-side default, no per-group override, no way to echo the effective set to the peer list. |
| **B. `features.json` served by the control plane with global/group/node precedence, echoed in `get_peers`, plus `--safe-mode`** | **Chosen.** One artifact, reviewable diff, server-authoritative, and a node only applies what it was granted. |
| **C. No flags; gate by release** | Rejected: makes every dataplane feature a fleet-wide binary switch and forces rollback by redeploy. |
| **D. Flags + systemd-run armed revert timer** | Adopted as the *completion* of B: the flag decides intent, the timer enforces reversibility. |

## Decision

Ship dataplane behaviour behind `features.json` (global default, per-group and per-node override,
`exit` sub-object with its own allow-list and kill-switch switches), echo the effective set in
`get_peers` and log it on every daemon start. Every mutating dataplane operation runs under
`systemd-run --on-active=<N> shomescale-net revert <snapshot>` and disarms only after reachability is
confirmed. `--safe-mode` refuses anything touching the default route or `ip_forward`.

## Consequences

**Positive**
- S1 lands with zero behaviour change, which is why it can merge before any feature.
- Rollout order becomes per-node, then per-group, then global — the only order that lets a canary
  actually catch a bug.
- Support has a one-line answer to "what is this node running".

**Negative / costs**
- A flag matrix multiplies test surface; each flag needs a test that it is truly off (not just
  unread) and that on+off composes with its dependencies.
- The armed timer is privileged automation — it must not be able to fire against a *newer* snapshot
  after a successful apply, or it will roll back good state.
- `features.json` becomes part of the protocol surface; its schema needs versioning with ADR-0002.

**Follow-ups**
- Document the flag matrix and the revert recipe in `docs/operations/upgrade-rollback.md`.
- Add "effective feature set" to the health/readiness probe (deployment design §10).
- Decide where snapshot retention lives (`/var/lib/shomescale/snap/<ts>/`) and how it is pruned.

## Verification / exit criteria

| Check | Gate |
|---|---|
| No-op default | with all flags off, the daemon is behaviourally identical (route/rule/nft/wg diff empty) |
| Per-node grant | a flag enabled for one node does not affect another; `get_peers` echoes the granted set |
| Revert fires | an armed apply that breaks the management path reverts unattended inside the window |
| Revert disarms | after a health-gated success, the timer is disarmed and does not fire late |
| Safe mode | `--safe-mode` refuses a default-route/`ip_forward` change with a clear error and zero mutation |

## Open questions

- Revert window length (design uses 180 s as an example) and whether it is configurable per operation.
- Should the flag file be admin-token protected from day one? (Recommended yes once ADR-0002 lands.)
- Do flags need an expiry/review date so dead ones are retired?

## References

- `docs/design/networking-design.md` §7.1 (flags), §7.2 (no-lockout), §7.3 (snapshot), §7.4 (rollback
  matrix), §7.5 (runbooks).
- `docs/design/deployment-operations.md` §8 (immutable releases, health gate, auto-rollback), §10.
- Card `t_6236478a` (S1 implements flags + `shomescale-net`).
