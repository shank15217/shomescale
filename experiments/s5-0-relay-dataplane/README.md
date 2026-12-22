# S5-0 relay dataplane experiment

Netns harness + prototypes for the relay framing decision.
See `docs/adr-relay-dataplane.md` for the decision; this dir is the evidence.
**Measured results: `results.md`** (raw: `results.json`; broken earlier runs
archived `results-run1-broken.json`, `results-run2-partial.json`).

## Files
- `netlab.py` — lab driver: `build | smoke | bench | down`. 4 netns
  (`sw0` bridge + `relay` + `n1..n3`), 10.99.0.0/24 underlay, 10 ms netem on
  the relay leg, kernel-WireGuard mesh on 10.77.0.0/24, scenarios
  `direct` / `A_lanes` / `B_header_shim`, benches: rtt, `ping -f` flood pps,
  iperf3 TCP + UDP, DF-bit MTU probe, relay-process CPU% vs node-side proc
  CPU% (`/proc/<pid>/stat`). Verdict function = **functional ping**, not wg
  timestamps (see finding 5).
- `relay_a.py` — option A relay **v2** (the minimal *working* form): lane per
  node (`BASE+slot`), first packet claims the owner, first foreign packet on
  a lane allocates an ephemeral per-flow **return socket**, and that socket
  demuxes **by source tuple** (peer→owner, owner→peer) because kernel WG
  roams. Never parses payloads; per-flow state + idle GC. v1's design (drop
  owner packets as "punch refresh") is proven non-functional — ADR §2.6.
- `relay_b.py` — option B relay: single port, `0x5348|ver|vni|src32|dst32`
  (70 B) header, learns src-pubkey → tuple, forwards on dst key.
- `shim_b.py` — option B node shim (v2): one loopback socket per peer carries
  **both** directions (ingress is injected from the peer's own inject socket
  so kernel WG's last-seen source is a socket the shim actually reads);
  1 Hz self-advertisement frame (required for bootstrap — ADR §2.4).
  Keys are HEX here; `netlab.py` converts base64→hex.
- `punch_a.py` — **superseded negative result**: external UDP puncher
  advertises the wrong tuple; the working claim is the dummy self-endpoint WG
  peer + 1 pkt/s ping (see `netlab.py scenario_a`).
- `dbg_a*.py`, `dbg_direct.py` — step-through traces. `dbg_a9/a10` capture
  the two decisive negative traces (lane silence + `reply R=… -> peer` echo
  loop) that produced ADR §2.6.

## Findings (all verified on this host)
1. Blind per-lane relay carries full kernel-WG mesh end-to-end — **only in
   relay v2 form**; with A's naive semantics nothing completes (ADR §2.6).
2. Option A needs a WG-sourced claim frame per lane (external puncher = wrong
   tuple) and per-flow return-port allocation → A is neither frameless nor
   stateless; the claim is unauthenticated and first-wins.
3. Option B's dst-key relay deadlocks on a fresh pair without a
   self-advertisement frame → framing is unavoidable at edges.
4. WG `Endpoint=`/last-seen-source pinning *is* the routing brain for both
   options: every relay-side design bug this experiment hit was a
   consequence of WG replying/roaming to whatever source it last heard from.
5. `wg show latest-handshakes` stays `0` on the **responder** side even while
   the session carries traffic (`transfer: 148 B received, 240 B sent`) —
   never verdict sessions on it; ping the data plane.
6. B's 70 B header currently rides via **outer IP fragmentation** (DF set on
   inner ping only): the DF-MTU probe reports the same 1392 for A and B, but
   B's real headroom is A−70. S5a shim must set DF on the outer datagram or
   MSS-clamp.

## Reproduce
```
python3 netlab.py build && python3 netlab.py bench && python3 netlab.py down
```
Requires root (netns/veth/wg), `wg`, `iperf3`, `tcpdump`. ~3 min.

## Retraction: the "eBPF egress firewall" was a test bug
An earlier revision of this README blamed failed `sendto(UDP) -> EPIPE` on a
host-wide systemd eBPF egress firewall (`sd_fw_egress`). That diagnosis was
**wrong**: `bpftool cgroup tree` shows those programs attached only to
`systemd-{udevd,journald,logind}.service`, never to the lab's cgroups, and a
clean scope (`systemd-run --scope --slice=s5lab.slice`) behaves identically
to a bare shell. The EPIPE/ENOTCONN symptoms came from **the test code
itself**: bare `socket.socket()` in Python creates a **TCP (SOCK_STREAM)**
socket; `sendto()` on an unconnected TCP socket returns `EPIPE`, and
`recvfrom()` on a listening-less TCP socket returns `ENOTCONN`. The real
harness bugs were three, all fixed in `netlab.py`:
1. `wait_handshakes()` polled `latest-handshakes` without generating traffic
   (kernel WG handshakes are on-demand -> guaranteed deadlock) and ignored
   the raw-epoch output format (`0` means *never*). Later superseded entirely
   by a functional-ping verdict (finding 5 — even the fixed timestamp check
   produced false negatives on responders);
2. scenario A bound lanes `BASE+1..BASE+slots` while endpoints were
   `BASE+node_index` (40011..40013) -> every lane-claim died as ICMP
   port-unreachable;
3. self-directed dummy-lane/MTU pings to unroutable addrs never exit and
   accumulated across runs (`down()` now sweeps them).
What remained after these fixes was not an environment blocker but prototype
design bugs (ADR §6 layer 3): relay_a v1 owner-drop, the ret-socket echo
loop, and shim_b's key encoding + return path.
