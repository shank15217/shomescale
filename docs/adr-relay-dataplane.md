# ADR: shomescale relay data-plane framing (S5-0)

- Status: **Accepted and implemented** — option-B relay/control-plane and
  framed fallback are merged on `main` (R6.2 series, PRs #8–#11/#13);
  measurement table: **measured** — see
  `experiments/s5-0-relay-dataplane/results.md` (all AC rows filled, 2026-12-21)
- Date: 2026-12-21
- Deciders: programmerpaul (proposal); reviewed/QA'd through the R6.2
  implementation and adversarial review cycle; blocking delta D5 from R1
  (`shomescale-r1-research-delta.md` §2.4/2.5/D4/D5/D11)
- Experiment: `experiments/s5-0-relay-dataplane/` (netns harness, relay/shim prototypes)

## 1. Context

shomescale's data plane is **kernel WireGuard**. A kernel WG data packet is
`[type=4][4-byte receiver index][8-byte counter][ciphertext]`: the destination
peer's public key appears nowhere in the clear, and the receiver index is a
per-interface value meaningless to a third party. A relay that forwards
datagrams toward a destination identified only by a learned source tuple
therefore **cannot tell where a kernel-WG packet is going**. Tailscale's
relays never have this problem because the destination is in their framing:
DERP `FrameSendPacket` carries a clear 32-byte destination key; peer relays
multiplex allocations by a Geneve VNI sealed by a disco handshake.

Any relay design for shomescale must import destination identity from
somewhere. The three candidate framings and their ceilings:

| | Destination known by | Ceiling / structural cost |
|---|---|---|
| **A. One UDP lane per node** (`relay_port = BASE + slot`, forward to last-seen source tuple) | arrival port | ~28–32 k slots usable below the ephemeral range per relay IP; no per-pair semantics (cannot express *A↔B* vs *A↔C*); no pair authentication; lane claims are source-tuple-based and spoofable (DoS); a lane owner must keep its tuple fresh with periodic self-directed traffic |
| **B. Clear overlay header + node-side shim** (`magic+ver+VNI+32B src+32B dst`, 70 B, then the untouched WG datagram; shim speaks plain WG to the kernel over loopback UDP) | the header | a user-space hop on every relayed packet (+2 syscalls +1 copy per node hop, +70 B MTU); shim needs one loopback socket per peer |
| **C. B over TLS** (DERP-shaped frame stream) | the frame | B's costs + TLS record framing/keepalives; adds TCP/TLS traversal for UDP-blocked networks |

## 2. Evidence from the harness (what is actually verified)

The netns lab (`netlab.py`, 3 nodes + 1 relay, bridge underlay with 10 ms
netem WAN delay, kernel WG mesh, `iperf3`/`ping` benches) verified:

1. **A blind per-node-lane relay carries kernel-WG sessions end-to-end** —
   `netlab.py bench scenario A_lanes` passes with 0 % mesh loss on all six
   pairs, RTT 21.5 ms through the relay, TCP 87.6 Mbit/s, relay CPU 2.0 %
   (`results.md`). The relay parses no payload: the design is feasible at the
   WG level, the relay only needs the port, never the payload. But note the
   *price of "works"*: this is `relay_a` **v2**, a per-flow stateful relay
   (finding 6). Run-1's end-to-end claim here was a harness bug (lanes
   unbound; packets arriving at nobody) and v1's "obvious" relay design is
   provably non-functional — details below and in `results.md`.
2. **A cannot be frameless.** The lane-owner tuple must be advertised *from
   the kernel WG socket's own source tuple*. A first prototype used a
   separate UDP "puncher" process; the relay then learned a tuple nobody
   listens on (the puncher's ephemeral port) and every forward died. The fix
   is a **dummy self-endpoint WG peer** + 1 pkt/s pings — i.e. an implicit,
   unauthenticated in-band *claim frame* (`dbg_a.py` phase1 output). Any
   production claim must also carry authorization, which is a real frame.
3. **A's claim ordering is load-bearing and hostile.** A lane is claimed
   first-come-first-served by the first packet seen on it. If X's traffic
   reaches lane *Y* before Y's own claim, the lane is poisoned (X's tuple
   recorded as Y). This is only DoS-grade (WG crypto still gates data), but
   it forces join-ordering: claim-before-first-use, slot rotation on
   suspicion. (Harness phase-1/phase-2 split exists specifically to make
   this ordering deterministic — evidence the ordering is not natural.)
4. **B cannot bootstrap without framing either.** A "pure" B relay that only
   forwards by the header's dst key **deadlocks on a fresh pair**: the first
   frame from n1 is dropped (dst tuple unknown), and nothing ever teaches the
   relay n1's or n3's tuples. The prototype needs a 1 Hz self-advertisement
   frame (src=dst=self) — framing again is unavoidable at the edges. Tailscale
   solves the same bootstrap with a proper 3-way disco-sealed bind handshake
   ([16][17]); DERP solves it because the destination's TCP/TLS control
   connection to the relay already registered its tuple.
5. **Pair identity (AC4).** Port-lanes (A) authenticate *nothing*: the header
   in B is cleartext and equally attacker-writable. Authentication therefore
   lives **outside the packet, at allocation time** — per D11: control-plane
   grants a *pair-bound* allocation `(src_pub, dst_pub, vni, generation)`,
   the relay forwards only frames whose `(vni, src, dst)` matches a granted
   allocation, and each side proves possession with a server-chosen challenge
   echoed in its bind (Tailscale's `BindUDPRelayEndpoint`→`Challenge`→`Answer`
   pattern). WG's own crypto remains the per-packet payload authentication;
   the allocation prevents a relay from being *made* to forward to third
   parties and prevents ungranted nodes from allocating at all. The VNI field
   in B's header exists precisely to be that sealed allocation id.
6. **A's naive form is provably broken; working A is a stateful allocation
   relay** (`relay_a` v1→v2, measured). v1 (forward from the lane socket,
   drop owner-sourced packets as keepalives) never completes even ONE pair:
   kernel WG replies to the *last-seen source*, so every lane-owner reply is
   addressed to the relay socket the owner saw — arriving on the owner's own
   lane, where v1 drops it. The minimal working form (v2) allocates an
   ephemeral *return socket* per flow and, crucially, must **demux the return
   socket by source tuple** (peer→owner, owner→peer) because WG *roams*: after
   the first forward both endpoints pin their data to the return port. v2.0
   (forward-everything-to-the-peer) echoed the peer's own post-handshake
   traffic back to it — the exact signature `handshake ok, relay fwd>0
   dropped=0, ping 0 received`. Consequences for the decision: (a) A is not
   "just a port mapping" — the relay carries per-flow state, ephemeral-port
   allocation, idle GC, and a first-wins unauthenticated claim; it needs a
   bind/allocation protocol anyway, which erases A's only structural
   advantage; (b) A's flows are keyed by *source tuple*, so pair identity
   remains absent even in the working form (§2.5's problem is unchanged);
   (c) WG's responder-side `latest-handshakes` timestamp can stay 0 while the
   session carries traffic — harnesses must verdict on the data plane, and so
   must production health checks.

## 3. Option A's node-count ceiling (AC3), stated exactly

- Hard ceiling: `65535 − BASE − 1` lanes per relay IP; with Linux default
  `ip_local_port_range = 32768 60999` and BASE at 32768, **~28 k usable
  slots per relay IPv4 address** (lane binds collide with outgoing ephemeral
  ports otherwise; a relay should own a dedicated IP).
- **What breaks first is NOT the port count.** At N ≈ 100–1000 (far below the
  ceiling), the first failures are: (a) no pair semantics — the relay cannot
  express or authorize *A↔B* distinctly from *A↔C*, so per-pair ACLs and
  per-pair accounting are impossible (D11 cannot be satisfied); (b) the
  unauthenticated first-wins lane claim (finding 3 above); (c) one tuple per
  node means a node roaming its source tuple mid-session black-holes until
  the next claim refresh; (d) fd and socket-buffer scaling is per node
  (fine at homelab N, unlike relay-side memory at 28 k — each lane socket
  carries rcvbuf). The port ceiling (~28 k) is the *asymptotic* breakage,
  reached only after semantics break. The measured working relay (v2) adds a
  second, sharper consumption: every *active flow* also holds an ephemeral
  return port (`ip_local_port_range`, ~28 k) — lanes plus flows must fit one
  65 535-port space per relay IP, and the fd/rcvbuf cost is per flow, not per
  node. At 300 Mbit/s UDP the Python prototype already lost 6.5 % of packets
  at ~2 % CPU (socket buffer/scheduling limits), so A's practical per-relay
  ceiling on modest hardware is throughput-bound long before it is
  port-bound.

## 4. Decision

**Choose B as the relay data plane, with C as the same framing downgraded to
a TCP/TLS transport when UDP is blocked.** Concretely:

- 70-byte cleartext header `magic(2)=0x5348 | ver(1) | vni(3) | src_pub(32) | dst_pub(32)`,
  then the opaque WG datagram (the relay never parses it);
- allocation-authorized relay: pair-bound allocations checked against
  `(vni, src, dst)` before any forward; allocation handshake mirrors
  `BindUDPRelayEndpoint`/`Challenge`/`Answer` with `BindLifetime` /
  `SteadyStateLifetime`;
- per-node shim: loopback inject port per peer (dest identity on the
  client side comes from the socket, not from parsing WG), underlay socket
  to the relay, 1 Hz self-advertisement replaced by the bind allocation
  handshake in production;
- C = same shim writing frames over a TLS connection to the relay instead
  of UDP (DERP's shape), selected by the netcheck-equivalent (D6) when UDP
  is classified blocked.

**Why not A.** Its only real advantage — no user-space hop — is already
false at the *node* edge once you add lane claims (§2.2, §2.3), and it
structurally cannot carry the D11 pair-binding (§2.5, §3) that the parent
research made a blocking requirement. It buys the ceiling (§3) and buys
nothing else. For a homelab of N ≤ 50 it "works"; shomescale is meant to
grow past its author's LAN, and the S5a card is written against a framed
relay. **Why not pure C first.** TLS-on-relay is the fallback tier, not the
default path: UDP-first is the reference architecture (D4 — DERP is
UDP-first, framed second); C is B minus UDP, not a separate datapath.

## 5. Consequences

- Relayed packets gain one user-space hop per endpoint and 70 B — overlay
  MTU behind a B-relay = `underlay − 70` (WG's own 60 B + UDP/IP unchanged).
  The harness MTU probe exists to quantify this (`netlab.py bench`,
  `mtu_payload_max` per scenario).
- `docs/adr-relay-dataplane.md` supersedes design §4.5 "Mode 1 recommended"
  from t_05848605 (per D4's "explicit documented acceptance" alternative —
  we decline that alternative).
- S5a (t_8cf58e0d) proceeds against the framed relay; T8's static relay
  token is replaced by allocation-time control-plane admission (D11).

## 6. Measurement status — and the full retraction history, honestly

The pps/throughput/CPU/latency/MTU table (AC2) is **measured and filled** in
`experiments/s5-0-relay-dataplane/results.md` (direct / A lanes / B
header+shim, same topology, one bench run). The history of why it was not
filled on the first three tries, in order, because each layer was blamed on
the wrong thing:

1. **The "systemd eBPF UDP egress firewall" claim was false** and is hereby
   retracted. The `sd_fw_egress` programs attach only to
   `systemd-{udevd,journald,logind}` cgroups (verified with
   `bpftool cgroup tree`), never to lab processes; the `EPIPE`/`ENOTCONN`
   symptoms came from test probe code calling `sendto` on bare
   `socket.socket()` — which in Python is **TCP**, not UDP.
2. Three harness bugs behind that were fixed and documented in the
   experiment `README.md` ("Retraction"): trafficless
   `latest-handshakes` polling, A's lane bind range vs endpoint mismatch, and
   leaked self-directed ping processes.
3. Even after those fixes the A/B benches still failed — and the remaining
   cause was **not the environment at all, but real design bugs in the
   prototypes**: `relay_a` v1 dropped every owner reply (§2.6), `shim_b` was
   fed base64 keys where it parsed hex and had a black-holed return path, and
   the harness verdict trusted a WG responder-side timestamp that stays 0 on
   live sessions. All fixed; all four failures reproduced and re-verified by
   trace (`dbg_a7..dbg_a10.py`, `results.md` "Structural findings").

Measured numbers support the §4 decision quantitatively: relay CPU B ≈ A
(1.9 vs 2.0 % at flood), added latency B over A ≈ 0.8 ms RTT, node-side shim
cost 3.4 % CPU + 2.4× A's UDP loss at 300 Mbit/s, B's real MTU headroom
A − 70 B (currently masked by outer fragmentation — S5a must set DF/MSS-clamp
in the shim). The decision does not depend on these margins: A cannot express
pair bindings at any cost (§2.5, §2.6, §3), and working A is itself a
stateful allocation relay, so "A avoids framing" is false at both edges.

## 7. Reproduction

```
cd experiments/s5-0-relay-dataplane
python3 netlab.py build   # 4 netns: sw0(bridge)+relay+n1..n3, netem 10ms
python3 netlab.py smoke   # handshakes + connectivity for A and B
python3 netlab.py bench   # rtt, flood pps, iperf3 tcp/udp, MTU probe, CPU%
python3 netlab.py down
```
Results append to `results.json`; a summarized run goes in `results.md`.
