# S5-0 relay dataplane experiment

Netns harness + prototypes for the relay framing decision.
See `docs/adr-relay-dataplane.md` for the decision; this dir is the evidence.

## Files
- `netlab.py` — lab driver: `build | smoke | bench | down`. 4 netns
  (`sw0` bridge + `relay` + `n1..n3`), 10.99.0.0/24 underlay, 10 ms netem on
  the relay leg, kernel-WireGuard mesh on 10.77.0.0/24, scenarios
  `direct` / `A_lanes` / `B_header_shim`, benches: rtt, `ping -f` flood pps,
  iperf3 TCP + UDP, DF-bit MTU probe, relay-process CPU% (`/proc/<pid>/stat`).
- `relay_a.py` — option A relay: one UDP lane per node (`BASE+slot`), blind
  forward to the lane's last-seen owner tuple. Never parses payloads.
- `relay_b.py` — option B relay: single port, `0x5348|ver|vni|src32|dst32`
  (70 B) header, learns src-pubkey → tuple, forwards on dst key.
- `shim_b.py` — option B node shim: kernel WG ↔ loopback inject ports
  (egress dest identity = socket), prepends/strips the 70 B header,
  1 Hz self-advertisement frame (required for bootstrap — see ADR §2.4).
- `punch_a.py` — **superseded**: first option-A bootstrap attempt. External
  UDP puncher advertises the WRONG tuple (not the WG socket's). Kept as the
  negative result; the working claim is the dummy self-endpoint WG peer +
  1 pkt/s ping (see `netlab.py scenario_a`).
- `dbg_a.py` — step-through debug of scenario A with tcpdump.

## Findings (verified here)
1. Kernel-WG handshakes flow through a blind per-lane relay (tcpdump-verified).
2. Option A needs a WG-sourced claim frame per lane (external puncher = wrong
   tuple, forwards die) → A is not frameless, and the claim is unauthenticated.
3. Option B's dst-key relay deadlocks on a fresh pair without a
   self-advertisement frame → framing is unavoidable at edges.
4. WG `Endpoint=` (static) wins for reply direction; each node's peer config
   pins the *destination's* lane/inject port.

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
   the raw-epoch output format (`0` means *never*);
2. scenario A bound lanes `BASE+1..BASE+slots` while endpoints were
   `BASE+node_index` (40011..40013) -> every lane-claim died as ICMP
   port-unreachable (this is why run-1's tcpdump saw handshake_init *arriving
   at unbound ports* — "lane carries WG" was never end-to-end then);
3. self-directed dummy-lane/MTU pings to unroutable addrs never exit and
   accumulated across runs (`down()` now sweeps them).
