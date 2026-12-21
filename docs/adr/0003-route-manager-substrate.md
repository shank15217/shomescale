# ADR-0003: A diff-based route manager owns the dataplane

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator, programmerpaul
- **Cards:** `t_6236478a` (S1 route manager, branch `feat/s1-route-manager-t_6236478a`, 139 collected tests)
- **Depends on:** ADR-0002 (identity) · **Blocks:** ADR-0004, 0005, 0006, 0007, 0009, 0010

## Context

WireGuard reconciles *peers*, not *routes*. `wg syncconf` applies peer state and nothing else, while
`wg-quick` installs routes for `AllowedIPs` only at `up` time. The current update path is
`wg syncconf` (`client_wireguard.py:189`) with every `AllowedIPs` a `/32`
(`shomescale_store.py:224`), so the mesh works only because the prefixes never grew.

Two consequences at the baseline:

1. The first advertised subnet (`192.168.35.0/24` or a default route) would be reconciled into the
   WireGuard device and **not** installed in the kernel routing table — a failure mode that looks
   exactly like "the tunnel is up but nothing answers".
2. The existing fallback `verify_listening_port` → `wg_restart` → `wg-quick down/up`
   (`client_daemon.py:156–158`) wipes and re-adds config-derived routes, silently dropping any route
   the manager had added, until the next reconcile tick (design F5).

There is also no snapshot/restore, so any dataplane mistake on a headless Pi is recovered by
physical access.

## Decision drivers

1. Routes added by features must survive reconciliation and be removable without a reboot.
2. Ownership must be explicit: shomescale may only delete routes it created (never a host's
   default route or a VPN it did not make).
3. Any applied change must be revertible inside a bounded time with no human present (design §7.2).
4. With every flag off, behaviour must be byte-identical to today, so S1 can land before any feature.

## Considered options

| Option | Assessment |
|---|---|
| **A. Rewrite `wg0.conf` and `wg-quick down/up` on every change** | Rejected: drops the tunnel for every peer on every peer-list change, and cannot express rule-based routing (`ip rule`) or nftables policy. |
| **B. Diff-based route manager** (`client_routes.py`): read `ip -j route/rule/addr`, compute desired vs actual for owned prefixes, apply the delta, record ownership (protocol/table/priority), snapshot and restore the whole dataplane | **Chosen.** Converges in one pass, is idempotent, and makes every later feature a *desired-state* change instead of a script. Implemented on the S1 branch. |
| **C. Push the whole dataplane into systemd-networkd / NetworkManager** | Rejected for now: couple the daemon's lifecycle to a host network manager, complicate packaging, and lose the ability to run in a netns test (ADR-0010). |
| **D. Userspace WireGuard** | Out of scope here (ADR-0001 option C). |

## Decision

Adopt the route manager as the **only** component that mutates the dataplane. All feature code
computes desired state (routes, rules, nftables sets, sysctls) and hands it to the manager, which
diffs against live state, applies only owned deltas, and can `snapshot`/`restore`/`revert`. Feature
flags default off; with all flags off the manager is a no-op. Every mutating operation runs under
the armed revert timer (ADR-0009).

## Consequences

**Positive**
- Subnet routing, exit node, NAT traversal and relay become additive desired-state changes.
- Route-ownership bookkeeping makes "we broke the LAN" recoverable and diagnosable (`diag route diff`).
- Golden-file tests can assert the desired-state computation without root.

**Negative / costs**
- New privileged surface (netlink/`ip`/`nft` calls) in the client — it already runs as root
  (deployment design §4), which is why the helper split (I-2) becomes more urgent.
- The manager must be reconciled after any external actor (host firewall reload, `wg-quick` run by
  hand) touches the same prefixes; ownership rules must be strict to avoid fighting the host.
- S1's tests are L0/L1 plus a route-diff harness; nothing proves the kernel accepts the routes until
  the L2 netns suite runs (ADR-0010).

**Follow-ups**
- Add `shomescale-net` (snapshot/restore/diag) to `docs/reference/cli.md`.
- Decide whether ownership is recorded in a state file or inferred from a route protocol id
  (`ip route ... proto 42`). The S1 branch's choice must be documented here when Accepted.

## Verification / exit criteria

| Check | Gate |
|---|---|
| Convergence | desired-state applied in one reconcile pass; a second pass is a no-op |
| Ownership | a foreign default route is never deleted; a manual `ip route del` of an owned route is re-added |
| Reversibility | `snapshot` then `restore` returns the host to a byte-identical route/rule/addr/nft state |
| No-op guarantee | with all feature flags off, `ip route`, `ip rule`, `nft list ruleset`, `wg showconf` are unchanged before/after a daemon cycle |
| Lockout | an armed revert timer recovers a deliberately broken dataplane in < 3 min without human action |

## Open questions

- Route protocol marker vs state file for ownership (see above).
- Does the manager survive a `daemonize()`-style restart without re-applying? (Idempotence should
  make this a non-issue; the test should prove it.)
- Does the S1 branch's `verify_listening_port` fix fully remove the `wg-quick down/up` wipe, or does
  the manager need a post-restart reconcile hook?

## References

- `docs/design/networking-design.md` §0.3, §4.1, §6.4, §6.5, §7.2–7.4.
- `docs/audit/2026-12-20-baseline-audit.md` §5 (branch landscape).
- Card `t_6236478a` (S1 delivery notes and patch attachment).
