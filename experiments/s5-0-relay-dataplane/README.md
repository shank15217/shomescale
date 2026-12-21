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

## Environment blocker for the bench numbers (AC2)
On the orange-pi01 gateway the bench cannot complete: a systemd eBPF egress
firewall (`sd_fw_egress`/`sd_fw_ingress`, hooks `cgroup_inet_egress/ingress`)
is attached such that userspace `sendto(UDP)` returns `EPIPE` host-wide in
persistent windows (both root ns and child netns; C vs Python: same;
`systemd-run --scope` in a fresh slice: same → attached at/above the common
ancestor). Kernel-WG sockets are unaffected (hence finding 1 was measurable).
Symptom repro: any UDP `sendto` (even 127.0.0.1 to an open port) →
`BrokenPipeError [Errno 32]`, while ICMP and WG datagrams flow.
`bpftool prog list | grep sd_fw` shows the programs.
Consequence: run `netlab.py bench` on a lab host without this policy.
