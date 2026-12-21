# ADR: shomescale relay data-plane framing (S5-0)

- Status: **Accepted** (decision); measurement table: **blocked-in-environment**, see §7
- Date: 2026-12-21
- Deciders: programmerpaul (proposal), pending QAQuinn review; blocking delta D5 from R1 (`shomescale-r1-research-delta.md` §2.4/2.5/D4/D5/D11)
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

1. **A blind per-node-lane relay can carry kernel-WG handshakes to the lane
   port** — `tcpdump` at the relay shows nodes' WG `handshake_init` arriving
   at `BASE+node_index` lanes with no payload inspection by the relay. (Run-1
   of this experiment claimed *end-to-end* completion here; that was a
   harness bug — the relay had the lanes unbound and the observed packets
   were arriving at nobody. End-to-end completion is what `netlab.py bench`
   now measures; see `results.md`.) The design is feasible at the WG level:
   the relay only needs the port, never the payload.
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
  reached only after semantics break.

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

## 6. Measurement status and a retracted environment claim

The pps/throughput/CPU/latency/MTU table (AC2) is produced by
`experiments/s5-0-relay-dataplane/netlab.py bench` on this host. An earlier
revision of this ADR blamed missing numbers on a host-wide systemd eBPF UDP
egress firewall; that diagnosis was **wrong** (the programs are attached only
to `systemd-{udevd,journald,logind}`, and the EPIPE symptoms were bare
`socket.socket()` = TCP in probe code). The true blockers were three harness
bugs, fixed and documented in `experiments/s5-0-relay-dataplane/README.md`
("Retraction"). The decision above stands on the structural evidence (§2,
§3), which does not depend on the overhead numbers: B is chosen even if its
shim costs ~2× A's relay CPU, because A cannot express the pair bindings at
any CPU cost.

## 7. Reproduction

```
cd experiments/s5-0-relay-dataplane
python3 netlab.py build   # 4 netns: sw0(bridge)+relay+n1..n3, netem 10ms
python3 netlab.py smoke   # handshakes + connectivity for A and B
python3 netlab.py bench   # rtt, flood pps, iperf3 tcp/udp, MTU probe, CPU%
python3 netlab.py down
```
Results append to `results.json`; a summarized run goes in `results.md`.
