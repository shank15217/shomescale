# ADR-0005: Exit node — separate interface, kill switch, armed revert

- **Status:** Proposed (skeleton — blocked on operator ruling Q2: may the directory server be an exit node)
- **Date:** 2026-12-20
- **Deciders:** operator (Q2), programmerpaul, skepticsammy
- **Cards:** `t_5a7db662` (S3 exit node — carded; its scope depends on Q2, so this ADR stays a skeleton)
- **Depends on:** ADR-0003 (route manager), ADR-0004 (forwarding + MSS)

## Context

An exit node routes a client's *default* traffic through a trusted peer. Three facts make this the
riskiest feature in the parity set:

1. **The control plane already holds every private key** at `de20b84`
   (`shomescale_rotation.py:69–119`, `server.py:72–79`). Adding an exit node to that design turns the
   directory server into a universal traffic-intercept point (design §0.2/§3 T2/T6).
2. **The control path shares the default route.** If a client sends `0.0.0.0/0` into `wg0`, the
   connection to the coordination server goes through the tunnel that depends on it, and a broken
   exit peer locks the node out permanently (design §4.3.2, T7).
3. **Leaks are silent.** DNS via `resolv.conf`, IPv6 traffic, and rp_filter/routing-table state can
   each bypass the tunnel while the interface looks healthy (design §4.3.3–4.3.6, T13).

## Decision drivers

1. A failed exit node must never cost the operator their management path.
2. The exit has to be a *mode*, not a mutated `wg0`: entering/exiting must be atomic and observable.
3. "No leak" must be a testable property (v4, v6, DNS) on the real kernel, not a doc claim.
4. Whatever the exit node intercepts must be defensible in the threat model — which is why Q2 matters.

## Considered options

| Option | Assessment |
|---|---|
| **A. Push `0.0.0.0/0` into the existing `wg0` mesh peers** | Rejected: makes the mesh interface carry a default route, destroys split-tunnel semantics, and the control path rides the same interface it depends on. |
| **B. A second interface `wg-exit0` with its own peer config, `ip rule`/table, kill-switch chain, and `PreDown` teardown** | **Chosen.** Mode is atomic (`wg-quick up/down wg-exit0`), control traffic keeps its own path via a rule that bypasses the exit table, and the kill switch is a nftables policy tied to the interface lifetime. |
| **C. Exit node as a separate protocol feature that rewrites the peer list** | Rejected: conflates data model with policy, and cannot be atomic. |
| **D. Recommend a commercial VPN for the public-WiFi case** | Out of scope, but honest: if the only requirement is "hide my traffic at a café", an exit node built on an escrow-key control plane is not obviously better. This is what Q2 must settle. |

## Decision (proposed)

Exit mode is a per-client, per-time-window mode using a dedicated `wg-exit0` interface:
`AllowedIPs = 0.0.0.0/0, ::/0` (or v4-only per policy), a policy rule that pins control-plane
traffic to the physical path, rp_filter/`ip_forward` set per-interface, an nftables kill switch armed
with the exit interface, DNS forced to the exit peer (or explicitly documented as leaked), and the
whole operation under the armed revert timer (ADR-0009). The directory server **may not** be an exit
node by default; allowing it requires an explicit operator ruling that also accepts the threat-model
consequence.

## Consequences

**Positive**
- The highest-risk feature gets the strongest guardrails, and the guardrails are reusable (S2 uses
  the same armed revert).
- Atomic enter/exit makes the failure mode "you are back on the café Wi-Fi", not "you are offline".

**Negative / costs**
- Two interfaces, two route tables, per-interface sysctls: more state for the route manager to own.
- DNS/IPv6 leak policy is a product decision that the design can only expose, not make.
- If Q2 says "server may be an exit node", the threat model must be rewritten to state that the
  operator has accepted a universal MitM.

**Follow-ups**
- Card S3 (does not exist yet).
- `docs/operations/` runbook for "exit node wedged / kill switch stuck".
- Decide the leak policy default: hard-fail (no DNS without the tunnel) vs allow-with-warning.

## Verification / exit criteria (design §9 S3)

| Check | Gate |
|---|---|
| Control path (T7) | with the exit active, coordination + SSH from the management LAN still work; a `DROP` of the exit path does not lock the node out |
| Kill switch | on exit-peer failure, non-tunnel traffic is dropped (not leaked) and recovers automatically |
| Leak tests | v4, v6 and DNS leak checks are green in the L2 harness; documented if intentionally leaked |
| Atomicity | `wg-exit0` up/down leaves `wg0` peers untouched |
| Revert | a deliberately broken exit reverts in < 3 min with no human action |
| Threat model | the exit node's interception point is described in `docs/design/threat-model.md` |

## Open questions

- **Q2**: may the directory server be an exit node? (Design recommends no; needs a ruling.)
- v6 policy: `::/0` through the exit, or block v6 entirely while the exit is up?
- Is the exit-node kill switch mandatory or opt-out? (Design proposes mandatory with
  `--safe-mode` refusing default-route changes.)

## References

- `docs/design/networking-design.md` §4.3 (all sub-sections), §6.2, §6.4, §6.5, §7.4.
- `docs/audit/2026-12-20-baseline-audit.md` §2 (finding 1/2), §4.1.
- `docs/design/deployment-operations.md` §6 (firewall policy) — exit traffic changes it.
