# ADR-0006: NAT traversal via control-plane-observed endpoints (STUN for classification only)

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator (Q4: IPv6-first), programmerpaul, researchkat (evidence)
- **Cards:** `t_73ceb5df` (S4, branch `feat/s4-nat-traversal-t_73ceb5df`, 189 collected tests)
- **Depends on:** ADR-0002 (authenticated reporting), ADR-0003 (route/path state)

## Context

Kernel WireGuard does not expose its UDP socket to userspace, so a NAT mapping discovered from any
*socket we control* is useless for the tunnel socket — classic STUN hole punching as Tailscale
performs it is not available with the current dataplane (design §0, §4.4.1, source [3]).

Today the client reports only its idea of `local_endpoint` (`client_daemon.py:115`) and relies on the
server's observed `addr` for the NAT'd endpoint (`server.py:59–63`). NAT type, mapping lifetime and
alternate candidates are not modelled; two symmetric-NAT peers therefore fall back to whatever the
server last observed, which is often the wrong tuple.

## Decision drivers

1. Never claim "hole punching" if the socket cannot be controlled — say what is actually done.
2. Prefer a mechanism that needs no new dataplane and no new port.
3. Path quality changes must be observable and reversible per node (feature flag).
4. If IPv6 is available in the real deployment, this whole stage may be unnecessary (Q4).

## Considered options

| Option | Assessment |
|---|---|
| **A. Conventional STUN + UDP hole punching** | Not available as designed: cannot be performed on the WireGuard socket with kernel WG. Would require userspace WG (ADR-0001 option C). |
| **B. Observed-endpoint discovery through the control plane**: each node reports its view of the peer's address; the server distributes observed tuples; clients try LAN → observed-direct → relay in a state machine; STUN-style probes are used **only to classify** the mapping (EIM/EDM/symmetric) and to decide whether trying direct is worth it | **Chosen.** Delivers the practical benefit (fewer relayed paths) without owning the socket. Implemented on the S4 branch. |
| **C. UPnP/NAT-PMP port mapping** | Rejected for v1: hostile/unreliable on consumer routers, security-relevant (opens ports), and fails closed into the relay case anyway. Revisit only if direct-path success rate is poor. |
| **D. Always relay** | Rejected as default: adds latency and cost for the common cone-NAT case. Kept as the guaranteed fallback (ADR-0007). |

## Decision

Implement NAT traversal as control-plane observed-endpoint discovery plus a per-peer path state
machine (LAN → observed-direct → relay → blocked) with a STUN **classifier** used only for mapping
classification. No userspace WireGuard, no port mapping, no UPnP in v1. Path state is reported to the
server (`report_path`) so the dashboard and future relay selection have one source of truth.

## Consequences

**Positive**
- Improves direct-path success without changing the dataplane or opening ports.
- Path state becomes a first-class, observable concept — which ADR-0007 (relay) needs.

**Negative / costs**
- Cannot punch through symmetric NAT by construction; those nodes relay. This must be stated in
  README, not discovered by users.
- Requires a protocol addition (`report_path`, `report_observed`) and therefore ADR-0002 first.
- State-machine flapping is the main operational risk; the S4 branch has already hit promote-event
  spam once (branch log) — soak testing is mandatory.

**Follow-ups**
- Publish the honest claim in README: "direct preferred; symmetric NAT falls back to relay".
- Keep the telemetry that would justify userspace WG later (design §10 Q3).

## Verification / exit criteria (design §9 S4)

| Check | Gate |
|---|---|
| EIM case | two cone-NAT nodes converge to a direct path and handshake without relay |
| EDM/symmetric case | falls back to relay within N seconds, and reports `blocked`/`relay` rather than flapping |
| Stability | 1 h soak with no path flapping and no duplicate promote events |
| Reversibility | disabling the flag restores observed-endpoint-only behaviour within one interval |
| Honesty | README/docs describe the mechanism as observed-endpoint discovery, never as STUN punching |

## Open questions

- **Q4**: does the deployment have usable IPv6? If yes, IPv6-first could precede or replace this stage.
- N seconds for fallback (design leaves it as a tuning parameter); needs a number in the ADR once measured.
- Do we ship the STUN classifier at all in v1, or infer mapping type purely from observed tuples?

## References

- `docs/design/networking-design.md` §0, §4.4 (all sub-sections), §5.2 (`report_path`,
  `report_observed`), §8 (soak), §10 Q3/Q4.
- `docs/audit/2026-12-20-baseline-audit.md` §5.
- Card `t_73ceb5df`.
