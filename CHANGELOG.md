# Changelog

## Unreleased — v1.1.0

### Adaptive path engine is now the default (contract change)

- **`adaptive_path: true` is a new default-on feature key** (decision
  t_3c1ed27c D3). A default client now runs the connection ladder with
  **local-first bring-up**: same-VLAN and routed-local candidates
  advertised via `local_endpoints[]` are preferred; on handshake/probe
  failure the client automatically re-aims to the next rung — including
  the v1.0.0 "blackholed LAN" case, which now demotes within ~3 probe
  ticks (≤40 s) instead of pinning to the dead LAN endpoint forever.
  **The long-standing "byte-identical feature set with all flags off"
  guarantee ends at this release**: the rendered effective feature set
  of a default client changes (`adaptive_path=on`,
  `port_spray=on`); goldens re-recorded accordingly. Ladder behavior is
  still fully disabled by explicitly setting `adaptive_path: false` and
  `nat_traversal: false`.
- **Ladder (7 rungs):** `LAN_DIRECT > OBSERVED_DIRECT > PUBLIC_DIRECT >
  PEER_RELAY > RELAY_UDP > RELAY_TLS > BLOCKED`. `PUBLIC_DIRECT` is the
  peer's directory public endpoint, moved out of the `RELAY_TLS` slot —
  a public endpoint is a DIRECT rung, not a fake TLS relay. `RELAY_TLS`
  is the reserved Option-C slot and never materialises in v1.1.0
  (`DERP_RELAY` remains an import alias).
- **Per-rung timings** (exported via `client_path.HYSTERESIS`): LAN
  demote_after=2, handshake_max_age=90 s, promote_hold=0 s, cooldown
  floor 120 s after 2 LAN demotes in 600 s; WAN/relay unchanged at 3 /
  270 s / 300 s. Exit-BLOCKED hold 0 s.
- **Active handshake kick:** on a settled rung whose latest handshake
  is older than 2× probe interval, the client sends ≤1 packet/tick to
  the peer's internal IP (skipped on relay rungs; never promotion
  evidence). Mid-session dead-path detection drops from the measured
  240–290 s to ~20–30 s.
- **Roaming:** link watch polls the local IP/interface table every ~2 s
  (cooldown-exempt re-arm); endpoint change now also forces netmap
  re-fetch, subnet re-derivation, re-probe and kick. Transition-forced
  refetches are bounded per node (token bucket: burst 3, ≥15 s gap).
- **`path_profile`** config key (`desktop` default | `mobile`): mobile
  backs idle probes off to 30 s and never sprays while idle.
- `safe_mode` semantics unchanged; the ladder still runs in safe mode.

## v1.0.0 — 2026-12-31

First versioned shomescale release.

- Self-hosted WireGuard mesh with direct/LAN/NAT traversal and encrypted relay fallback.
- Coordinator directory service with authenticated control plane, policy v3 compiler,
  DNS policy, exit nodes, Serve, SSH certificates, and web/REST API.
- Operations: Prometheus metrics/health, structured logs, hash-chained audit, HA on PostgreSQL,
  packaging (`.deb` + tarball, combined client/coordinator package), state backup/restore, and systemd lifecycle.
- Security remediation train completed (peer auth/ACL/authz, exit, relay, packaging, API/policy/exit lifecycle).
