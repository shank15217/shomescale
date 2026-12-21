# ADR-0007: Relay fallback — UDP port demultiplexing first, DERP-style TCP/443 later

- **Status:** Proposed (skeleton — the framing decision is in flight as `t_429aca04`)
- **Date:** 2026-12-20
- **Deciders:** operator (relay hosting), programmerpaul
- **Cards:** `t_429aca04` (S5-0 relay framing decision, running), `t_8cf58e0d` (S5a relay map + framed
  protocol), `t_9c063ef1` (S5 data plane, gated after S5a and S5-0)
- **Depends on:** ADR-0006 (path state), ADR-0002 (identity for tokens)

## Context

Some node pairs will never get a direct path: symmetric NAT on both ends, carrier-grade NAT, or a
hostile network that only allows TCP/443. Tailscale solves this with DERP — a framed relay over TLS.
The design proposes two modes (design §4.5):

- **Mode 1:** one UDP port per session on a relay host, demultiplexed by relay token — cheap, keeps
  WireGuard semantics, but needs a UDP port range and a relay map.
- **Mode 2:** DERP-style framed relay over TCP/443 — survives hostile networks, but re-implements
  transport framing and is a bigger privacy/abuse surface.

Today there is no relay code, no relay map, no method for a node to be told "use this relay slot"
(`get_relay_map` does not exist), and the peer list has no `relay_port` field.

## Decision drivers

1. Relay is the last resort; it must never be selected when a direct path works.
2. Cheapest thing that removes the "unreachable node" class first; buy the TCP/443 version only when
   the hostile-network case is real.
3. A relay must not become an unauthenticated traffic amplifier: tokens, quotas and byte accounting
   are part of the feature, not a follow-up.
4. ≥2 relays, or the relay is a new single point of failure replacing the old one.

## Considered options

| Option | Assessment |
|---|---|
| **A. DERP-style TCP/443 relay first** | Rejected for v1: most code, most abuse surface, and the network case it wins (443-only egress) is not yet the dominant one in a 10-Pi LAN deployment. |
| **B. UDP port-demux relay first, TCP/443 later** | **Chosen (proposed).** Keeps WireGuard as the only dataplane, small code, reuses the token model from ADR-0002. Implemented only if S4 telemetry shows relayed paths in practice. |
| **C. No relay; declare symmetric-NAT pairs unsupported** | Honest and cheapest. Viable if S4 telemetry shows the fleet is cone-NAT only — worth checking before building anything. |
| **D. Third-party relay / rented DERP** | Out of scope (privacy), but a legitimate interim: an operator-run node with a public IP. |

## Decision (proposed)

If S4 telemetry shows relay is needed: implement Mode 1 (UDP port-demux, per-session relay token,
byte quotas, ≥2 relays, selection driven by ADR-0006 path state) and defer Mode 2 until a node proves
443-only egress. Relay selection is a control-plane decision (`get_relay_map`), never a client guess.

## Consequences

**Positive**
- Removes the "unreachable node" class without touching the dataplane.
- Token + quota model is reusable for future hosted relays.

**Negative / costs**
- A relayed path means the relay operator can observe traffic metadata (and is a bandwidth chokepoint).
  This belongs in the threat model before it ships.
- Two relays means two more hosts to patch, monitor and pay for.
- The `get_relay_map`/`relay_port` protocol surface must be designed with ADR-0002, not after it.

**Follow-ups**
- Card S5 (does not exist yet).
- Threat-model entry for the relay (metadata visibility, quota abuse, DoS).
- Decide whether the relay runs on the same host as the directory server (recommended no — it moves
  traffic volume onto the control-plane host).

## Verification / exit criteria (design §9 S5)

| Check | Gate |
|---|---|
| Fallback | a relayed session survives a deliberate direct-path `DROP`; direct is retried and preferred when it returns |
| Auth | an unregistered token is refused; quota exhaustion is refused with a clear error |
| Topology | ≥2 relays, node selection works, one relay down does not strand the pair |
| Privacy | the threat model states what the relay can see; docs state it to users |
| Telemetry | relayed-vs-direct ratio is measured before the feature is called done |

## Open questions

- Is a relay needed at all, given the deployment is a single LAN + a VPS? (Check S4 telemetry first.)
- Where does the relay run, and who pays for the bandwidth?
- Does the relay need to be exit-capable (TCP/443) to justify Mode 2?

## References

- `docs/design/networking-design.md` §4.5 (all sub-sections), §5.2 (`get_relay_map`,
  `report_observed`), §3 (threat model).
- `docs/audit/2026-12-20-baseline-audit.md` §5 (no S5 branch).
