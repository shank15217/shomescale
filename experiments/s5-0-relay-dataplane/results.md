# S5-0 measurement results

All rows are **measured on this host** (orange-pi01, Linux 7.0.0-44-generic)
via `python3 netlab.py build && python3 netlab.py bench` on 2026-12-21.
Raw per-run JSON in `results.json` (this file's numbers are the last three
entries; earlier broken runs archived as `results-run1-broken.json` /
`results-run2-partial.json`). Topology: 3 netns nodes + 1 relay over a bridge
underlay, 10 ms netem on the relay leg (=> +~20 ms RTT through any relay path),
kernel-WireGuard mesh 10.77.0.0/24, mesh loss 0% on all six pairs in all three
scenarios before measurement.

## Table

| metric | direct | A (lanes, relay_a v2) | B (header+shim) |
|---|---|---|---|
| RTT avg ms (n1→n3) | **0.897** | **21.459** | **22.233** |
| RTT min ms | 0.350 | 20.900 | 21.385 |
| flood pps (ping -f, 5 s) | 1199.4 (tx 5997 / rx 5996) | 92.8 (tx 464 / rx 462) | 81.2 (tx 406 / rx 404) |
| iperf3 TCP Mbit/s | **557.1** (0 retransmits) | **87.6** (182 retransmits) | **81.8** (28 retransmits) |
| iperf3 UDP @300Mbit/s | 299.9, **0 %** loss, 27 415 pps | 300.0, **6.5 %** loss, 27 418 pps | 300.0, **15.8 %** loss, 27 417 pps |
| relay CPU % during flood | — | **2.0 %** | **1.9 %** |
| node-side proc CPU % during flood (dummy pings A / shims B) | — | 0.0 % | **3.4 %** (3 shims) |
| whole-system busy % during flood | 4.5 % | 6.3 % | 10.1 % |
| added latency vs direct | — | +20.6 ms | +21.3 ms |
| MTU max DF ping payload | 1392 | 1392 | **1392 — via outer fragmentation, see note** |

## How to read the rows

- **Added latency** is netem (+2×10 ms) plus relay work: A +20.6 ms, B +21.3 ms
  — the relay framing itself costs ≈0.7 ms RTT (B over A) at ping load; both
  match the predicted `RTT_A ≈ RTT_B ≈ RTT_direct + 2×netem` within 0.8 ms.
- **flood pps** is sender-limited on this ARM SBC (rx ≈ tx at 99.6% in every
  scenario — the flood never saturated the relay); it ranks A ≥ B as expected
  but the absolute numbers are host-limited, not dataplane ceilings.
- **TCP through a relay** drops ~6.4× (557 → ~85 Mbit/s): that is the 21 ms
  RTT on the WG TCP path, not relay CPU (relay sits at ~2% of one core).
- **UDP @300 Mbit/s** exposes the user-space hops: A's relay (Python, per-lane
  select) drops 6.5%; B's chain relay+2×shim drops 15.8%. A production relay
  would not be a Python `select` loop; the number ranks the overhead ORDER
  (B ≈ 2.4× A packet loss at equal load), not a ceiling.
- **Relay CPU B ≈ A at equal pps** (1.9 vs 2.0 %): confirms both are O(1) per
  packet blind-forwarders; B's extra cost is node-side (3.4% shim CPU,
  +5.8 points of whole-system busy), exactly the ADR's predicted trade.
- **MTU note:** B's max DF *payload* equals A's (1392) only because the 70 B
  header pushes the OUTER UDP/IPv4 datagram past 1500 and the shim's kernel
  silently **IP-fragments the outer packet** (DF is set on the inner ping, not
  on the outer headers the shim creates). Without outer fragmentation the
  real B headroom is `A − 70 = 1322`. Consequence for S5a: the shim MUST set
  DF on egress (then the MTU probe would report 1322) or MSS-clamp; today it
  relies on fragmentation surviving the path.

## Structural findings completed this run (see ADR §2)

1. **A's naive form does not work at all** (relay_a v1: forward-from-lane,
   drop owner packets): WG replies to the last-seen source, so every reply
   lands back on the owner's own lane and is dropped as a keepalive — even a
   single pair never completes. Verified by trace (`fwd` grows, ping 100 %
   loss, lanes go silent).
2. **Working A needs per-flow state** (relay_a v2 = TURN-lite): first foreign
   packet on a lane allocates an ephemeral return socket R; because **WG roams,
   BOTH endpoints then send their data to R**, so the return socket must
   demux by source tuple (peer→owner, owner→peer). v2.0 forwarded everything
   to the peer and echoed the peer's own traffic back to it — caught by this
   bench (`handshake ok, relay fwd>0 dropped=0, ping 0 received`). A is not
   per-port-stateless; it is a stateful allocation relay with a first-wins,
   unauthenticated lane claim.
3. **`wg latest-handshakes` is an unreliable completion signal on responders**
   (stays 0 while `transfer: 148 B received, 240 B sent` proves the session) —
   the harness verdict is now functional ping, not wg timestamps.
4. **B works end-to-end with kernel WG** including roaming pinning, after
   fixing the shim's return path (inject from the peer's own loopback socket
   so WG's last-seen source is a socket the shim reads).
