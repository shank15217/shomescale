# ADR-0004: Subnet routing — advertisement, approval, and router-side ACL

- **Status:** Proposed (skeleton — blocked on operator ruling Q1: NAT vs routed)
- **Date:** 2026-12-20
- **Deciders:** operator (Q1), programmerpaul (implementation), skepticsammy (ACL semantics)
- **Cards:** `t_2d878af3` (S2, branch `feat/s2-subnet-routing-t_2d878af3`, 218 collected tests)
- **Depends on:** ADR-0002 (identity + fail-closed ACL), ADR-0003 (route manager)

## Context

The mesh knows only peer-to-peer identity. There is no vocabulary for "can A reach
`192.168.35.0/24` through B" or "can C reach a host on D's LAN that is not a mesh member at all"
(design F4). `AllowedIPs` is a per-peer `/32` (`shomescale_store.py:224`), and the ACL engine only
answers "can A see B" — with two disagreeing defaults (audit §4.3).

The S2 branch already contains an implementation plus a netns dataplane suite. This ADR is the
decision record it must be measured against, not a re-design.

## Decision drivers

1. **A LAN behind a node is a new attack surface**; it must be opt-in per prefix, approved centrally,
   and default-deny on the router's forward chain.
2. Source-address preservation matters for LAN services (SSH host keys, logs, wake-on-LAN); NAT
   destroys it. But routed mode requires static routes on LAN hosts.
3. MTU: WireGuard overhead (80 bytes v4 / 60 v6) plus the LAN's MTU means MSS clamping is mandatory
   or TCP blackholes on the LAN path.
4. The route must be revocable in ≤ one peer-check interval (60 s) without touching the LAN host.

## Considered options

| Option | Assessment |
|---|---|
| **A. Advertise + approve + routed (`mode=route`)** — router node forwards, LAN hosts get `option:121`/static route, true source IPs | Preferred default **if** the operator can control DHCP; best debuggability and ACL granularity. |
| **B. Advertise + approve + masquerade (`mode=nat`)** — router node SNATs onto its LAN IP | Works with zero LAN changes; loses source identity, complicates per-host ACLs and logs. Acceptable fallback for the "guest LAN" case. |
| **C. Put every LAN host on the overlay (no subnet routing)** | Rejected: defeats the purpose (IoT/appliances cannot run WireGuard). |
| **D. Policy routing only on clients, no router-side enforcement** | Rejected: an unapproved client would still reach the LAN if it guessed the prefix; enforcement must be at the router. |

**Q1 must be answered before Accepted status.** The design supports both; the default changes what
"supported deployment" means for the LAN.

## Decision (proposed)

A node advertises `advertised_routes`; an admin approves them (`approved_routes`); `get_peers`
returns the resulting `allowed_ips` closure per peer. The router node installs forwarding plus an
nftables allow-set built from approved routes and the requesting peers' ACLs, clamps MSS, and
enforces antispoof (only the peer's overlay address may source traffic out of its subnet). Revocation
is an approval removal propagated on the next peer fetch. Mode is `route` by default pending Q1,
with `nat` available per prefix.

## Consequences

**Positive**
- One approval flow serves phones/laptops as well as Pis; no per-LAN-host config for the mesh side.
- Router-side enforcement means the ACL is real on the wire, not advisory in the peer list.

**Negative / costs**
- New failure classes: prefix overlap (two nodes advertising the same CIDR), asymmetric return paths,
  and MTU blackholes. All three need diagnostics (`ip rule`, `nft list ruleset`, `wg show`).
- Routed mode implies DHCP/static-route changes on the LAN — an operational dependency outside the mesh.
- The router node becomes a chokepoint; its `ip_forward`/rp_filter state interacts with the exit-node
  work (ADR-0005) and must not be set globally.

**Follow-ups**
- Route-conflict detection must be a server-side check with a `409 route_conflict` error (design §5.3).
- Document the "one owner per prefix" rule and the approval runbook.

## Verification / exit criteria (design §9 S2)

| Check | Gate |
|---|---|
| Reachability | a client reaches a LAN host behind an approved router node, in both directions |
| Enforcement | an unapproved client cannot reach the prefix even if it installs the route manually (router drops) |
| ACL | per-destination ACL is enforced on the router's forward chain, fail-closed, with the single unified default (ADR-0002) |
| Antispoof | a peer sourcing from a non-owned address into the LAN is dropped |
| MTU | large-packet TCP through the LAN path succeeds; MSS clamp present |
| Rollback | approval removal drops the route within one peer-check interval |

## Open questions

- **Q1**: NAT vs routed default (blocking).
- Does the operator want per-host ACLs within a subnet in v1, or per-prefix only? (Design defers
  per-host ACLs.)
- IPv6 LANs: routes are designed v4-first; v6 prefix delegation is unaddressed.

## References

- `docs/design/networking-design.md` §4.2 (data model, approval flow, AllowedIPs construction,
  dataplane, failure modes), §6.1, §6.3, §6.6.
- `docs/audit/2026-12-20-baseline-audit.md` §3.1 (R5/R6), §4.1, §4.3.
- Card `t_2d878af3`.
