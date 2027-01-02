# Path diagnostics — "why is this pair local / public / relayed / blocked?"

v1.1.0 runs the adaptive connection ladder on every default client.
This page is the operator answer sheet: given one peer on one node, the
commands below explain the pair's CURRENT rung and the HISTORY that got
it there — including the v1.0.0 "blackholed LAN" case.

## The ladder (user-facing names; rung tokens are stable machine labels)

```
LAN_DIRECT (lan_same_subnet | lan_routed)
  > OBSERVED_DIRECT      (endpoint proven by observed traffic)
  > PUBLIC_DIRECT        (peer's directory public endpoint — a DIRECT rung)
  > PEER_RELAY           (reserved stub: relay via another mesh node;
                          no grant machinery yet)
  > RELAY_UDP            UDP relay — blind framed UDP 42042 through the
                         coordinator/relay host, used when the direct
                         rungs fail but UDP is permitted
  > RELAY_TLS            TLS relay — the same relay role carried inside
                         TLS over TCP 443, for networks that block UDP
                         entirely (only TCP/DNS get through). Both
                         relays carry end-to-end WireGuard-encrypted
                         payloads: the relay host sees connection
                         metadata and ciphertext only.
  > BLOCKED (reason)     terminal, ALWAYS with a blocked_reason code
```

Internal developer shorthand: **UDP relay = "Option B"**, **TLS relay =
"Option C"**. Those letters are dev-only; every user-facing surface says
UDP relay / TLS relay. Prerequisites (server side): UDP relay = inbound
UDP 42042 (+3478 STUN / +3479 observer); TLS relay = inbound TCP 443
with a certificate — clients pin its SHA256 (published in the netmap) or
verify it against a public CA. Full operator guide:
[docs/RELAYS.md](RELAYS.md).

`blocked_reason` codes (closed set, pinned by tests): `no_path`
(no candidate rung ever materialised) and `all_rungs_dead` (the ladder
bottomed out on dead evidence).

**R22 — IPv6-only gap (documented, not fixed in v1.1.0):** a peer whose
only candidates are IPv6 gets NO rung: the directory v4 endpoint field
stays empty (registration canonicalizes to IPv4), local IPv6 candidates
fail the IPv4 aim guard, and there is no IPv6 transport for any rung
yet. The pair lands in `BLOCKED` with `blocked_reason=no_path` — an
honest terminal state, never a fake rung. The TLS relay dials IPv4
endpoints today; watch for IPv6 support in follow-up work.

**UDP-blocked networks:** the UDP relay cannot exist there by
definition; the **TLS relay** (v1.1.x) is the shipped relay path — the
ladder bottoms out on it when the directory advertises one
(`server --relay-tls`) and both peers were provisioned a pair. Without
an advertised TLS relay the honest bottom stays
`RELAY_UDP`-or-`BLOCKED`.

## Answer the question from the node itself

Both surfaces are local file reads — they work during a control-plane
outage and never round-trip to the coordinator.

```
shomescale status --json     # machine-readable: paths block (see below)
shomescale diag              # human-readable connection ladder + why
```

`diag` prints, per peer:

```
  node-b: tier=PUBLIC_DIRECT aim=PUBLIC_DIRECT@71.1.1.1:40000 fails=0 ...
    ladder=LAN_DIRECT>OBSERVED_DIRECT>PUBLIC_DIRECT
    evidence: last_handshake_age=3.0 rx_bytes=1234 endpoint=... assumed=False
    last_transition: demote LAN_DIRECT->OBSERVED_DIRECT @1798000000.0
    why: LAN_DIRECT->PUBLIC_DIRECT via demote
    history: demote LAN_DIRECT->OBSERVED_DIRECT @1798000000.0
    history: demote OBSERVED_DIRECT->PUBLIC_DIRECT @1798000120.0
    kick: last=9s ago reply=False
  note: TLS relay ships since v1.1.x: the rung exists only when the directory advertises one (server --relay-tls); PEER_RELAY is still a reserved stub
```

`status --json` carries the same facts as data under `paths`:

```json
"paths": {
  "updated": 1798000300.0,
  "counts": {"PUBLIC_DIRECT": 1, "BLOCKED": 1},
  "thresholds": {"per_rung": {"LAN_DIRECT": {"handshake_max_age": 90.0, ...},
                              "PUBLIC_DIRECT": {"handshake_max_age": 240.0, ...}}},
  "peers": {
    "node-b": {"state": "PUBLIC_DIRECT", "sub_label": "public_direct",
               "endpoint": "71.1.1.1:40000", "handshake_age_s": 3.0,
               "rx_bytes": 1234, "tx_bytes": 987, "transfer_age_s": 1.5,
               "reason": "LAN_DIRECT->PUBLIC_DIRECT via demote",
               "transitions": [{"kind": "demote", "from": "LAN_DIRECT",
                                "to": "OBSERVED_DIRECT", "ts": 1798000000.0}]},
    "node-c": {"state": "BLOCKED", "blocked_reason": "no_path",
               "reason": "blocked: no_path", "ladder": []}
  },
  "note": "TLS relay ships since v1.1.x: the rung exists only when the directory advertises one (server --relay-tls); PEER_RELAY is still a reserved stub"
}
```

`thresholds` is the machine-readable HYSTERESIS table (flat pre-R10
keys + `per_rung` entries keyed by EVERY ladder rung name) — the exact
timings the machine enforces, so the diag output and the engine can
never disagree.

## The blackholed-LAN fallback (the v1.0.0 failure, now answerable)

Scenario: a peer's LAN endpoint stops delivering (VLAN ACL, firewall,
roamed away) while the WG session looks "established".

What the operator sees, in order:

1. `kick: last=…s ago reply=False` — the ladder actively kicked the
   peer (ping through the mesh address) and got nothing back; a
   handshake still completing elsewhere would show `reply=True`.
2. `history: demote LAN_DIRECT->OBSERVED_DIRECT` within ~3 probe ticks
   (≤ ~40 s at defaults) — LAN death detection uses the per-rung table
   (`per_rung.LAN_DIRECT`), much faster than the WAN backstop.
3. Final `why:` line names the CHAIN: `LAN_DIRECT->PUBLIC_DIRECT via
   demote`. The rung the pair rests on plus the reason string together
   answer "why is this pair public?" without touching the network.
4. When the LAN heals, the upward moves appear as
   `history: promote …` — a promotion only commits after a completed
   handshake with increasing transfer ON THE AIMED LEG (kicks never
   promote anything).

If every rung is dead you get `tier=BLOCKED blocked_reason=all_rungs_dead`
plus the full `history` — never silence, never a fake rung.

## Prometheus / health

From the node metrics textfile (`shomescale metrics write`, P7 registry):

```
# TYPE shomescaled_peer_path_rung gauge
shomescaled_peer_path_rung{peer="node-b"} 4     # 6=LAN 5=OBSERVED 4=PUBLIC
shomescaled_peer_path_rung{peer="node-z"} 0     # 0=BLOCKED
# TYPE shomescaled_peer_path_blocked gauge
shomescaled_peer_path_blocked{peer="node-z",blocked_reason="all_rungs_dead"} 1
# TYPE shomescaled_peer_handshake_age_seconds gauge
shomescaled_peer_handshake_age_seconds{peer="node-b"} 3.0
```

`RUNG_RANK` (6→0) is numeric on purpose: a transition UPDATES one
series instead of stranding stale per-rung label series; the families
are rebuilt from the complete snapshot every observability tick.
Alerting hint: `shomescaled_peer_path_rung < 4` = pair lost all direct
options; `shomescaled_peer_handshake_age_seconds > 300` with the rung
still > 0 = the ladder's own backstop will fire soon.

## Control-plane reporting: metadata only, never gating

`report_path` (coordinator dashboard, "why relayed?" across the fleet)
is sanitized on BOTH ends by `shared.sanitize_path_report`: rung names,
sub-labels, ladder, timings/ages, byte counts, reasons and compact
transitions (`kind/from/to/ts`) ONLY — ≤ 64 peers, ≤ 8 transitions per
peer, single-line bounded strings. Payloads, DNS names, key material,
PSKs and tokens cannot pass the whitelist (acceptance-tested), and the
coordinator re-sanitizes whatever a client claims anyway.

A failing report NEVER gates anything: the daemon wraps the send in a
swallow-and-retry (the snapshot stays due for the next tick), the
ladder is telemetry-blind, and sync of aims to the interface happens
regardless. Metric bridging failures are likewise swallowed.

**ACL-blocked peers leave NO trace:** the ladder only tracks peers the
(netmap-filtered) directory gives it. A peer blocked by policy is absent
from `paths` / diag / metrics entirely — no probe traffic, no rung, no
diagnostic entry.

## Quick triage table

| Symptom | Look at | Meaning |
|---|---|---|
| pair is LAN-fast | `state=LAN_DIRECT`, `sub_label=lan_same_subnet/lan_routed` | top rung, expected at home |
| pair is public though same site | `history: demote LAN_DIRECT->…` + `kick … reply=False` | LAN blackholed; ladder demoted honestly |
| pair is relayed | `state=RELAY_UDP`/`RELAY_TLS`, `relayed=true` | all direct rungs dead/deny; check netcheck cache in `diag` |
| pair is BLOCKED | `blocked_reason` | `no_path` (IPv6-only gap R22, or no candidates) / `all_rungs_dead` |
| UDP-blocked network | ladder ends at `RELAY_TLS` when the directory runs `--relay-tls`; best direct or `BLOCKED` otherwise | the UDP relay can't cross a UDP block by definition; the TLS relay is the shipped path (no TLS relay advertised = honest `BLOCKED`) |
| peer missing from diag entirely | directory/ACL | peer not in your netmap (ACL-blocked / unapproved) — by design |
