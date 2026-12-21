# S5-0 measurement results

Status: **bench blocked on this host** (userspace-UDP eBPF egress firewall;
see README.md "Environment blocker"). Structural findings below are fully
verified; the numbers table is pending a run on a policy-clean host.

## Verified qualitatively (this host, tcpdump/wg-level)
| Check | Scenario | Result |
|---|---|---|
| Blind lane relay carries kernel-WG `handshake_init` end-to-end | A | PASS (tcpdump: `10.99.0.1x.51820 → 10.99.0.1:4001x`, relay parses nothing) |
| External-process lane punch | A | FAIL — relay learns puncher's ephemeral tuple, forwards die (negative result kept: `punch_a.py`) |
| WG-sourced lane claim (dummy self peer + 1 pkt/s ping) | A | claim packets observed; full-session completion blocked by UDP egress firewall at the relay's forward |
| dst-key relay bootstrap without advertisement | B | FAIL — fresh-pair deadlock (negative result documented in ADR §2.4) |
| Underlay + netem + bridge topology | all | PASS (`build` green, ICMP rtt ≈ 2×10 ms through relay leg) |

## Table (to fill from `results.json` after `netlab.py bench`)
| metric | direct | A (lanes) | B (header+shim) |
|---|---|---|---|
| flood pps (ping -f) | — | — | — |
| iperf3 TCP Mbit/s | — | — | — |
| iperf3 UDP pps @300M | — | — | — |
| relay CPU % (flood) | — | — | — |
| RTT avg ms (relay path) | — | — | — |
| MTU max DF payload | — | — | — |

Expected relations (for QA sanity once measured): RTT_A ≈ RTT_B ≈
RTT_direct + 2×netem(10 ms); MTU_B ≈ MTU_A − 70; relay CPU B ≈ A at equal
pps (both O(1) per packet), node-side cost B > A (shim hop).
