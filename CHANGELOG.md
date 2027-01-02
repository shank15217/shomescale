# Changelog

## Unreleased — v1.2.0

### Added

- **TLS relay (`RELAY_TLS` materialized, v1.1.x, t_78be214a).** The
  bottom ladder rung now exists: the same framed relay role carried
  inside TLS over TCP 443, for networks that block UDP entirely (every
  UDP except DNS dropped) where the UDP relay cannot exist at all.
  Server: `shomescaled serve --relay-tls --relay-tls-cert/--relay-tls-key
  [--relay-tls-port 443] [--relay-tls-advertise host:port]
  [--relay-tls-state FILE]`; the certificate's SHA256 pin ships inside
  the authenticated netmap (pin-only verification for private CAs, CA
  fallback when no pin is published). Client: `client_relayc` shim —
  one live TLS connection per node, per-allocated-peer loopback
  injection port, WG handshake completion still the only commit
  evidence. Control plane mirrors the UDP relay's bounds: live-shim-only
  capability, lazy pair allocations auto-created on mutual appearance,
  instant teardown on logout/rotate/revoke (live relay connections
  close now), hourly GC that skips on store failure rather than prune.
  Two dead-path defects fixed while wiring the first real client:
  the framed relay's server accepted TLS-configured sockets but NEVER
  terminated TLS, and the client kept its connect timeout on the
  long-lived reader (idle > timeout flapped the connection) — both now
  covered (bounded TLS handshake, TCP keepalive, blocking reads,
  reconnect backoff 0.25 s → 30 s). The v1.1.0 "no TLS relay tier"
  caveat is retired: diagnostics and docs state the rung exists wherever
  the directory advertises one. Operator guide:
  [docs/RELAYS.md](docs/RELAYS.md). Naming: user-facing **UDP relay** /
  **TLS relay**; "Option B/C" are internal dev shorthand only.

### Changed

- **Clock discipline (R11-Q8).** New `shared.Clock` contract: monotonic
  `now()` for every deadline/cadence, `wall()` only for persisted/wire
  timestamps. The last wall-driven deadlines in `client_daemon` (netcheck
  + report-path cadences, DNS resync, stub-UI retry, peer-check interval,
  path-state throttle) are now monotonic — an NTP step can no longer
  stall or storm daemon cadences (R10-AUDIT-CODE §3.8).
- **Config precedence + validation (R11-Q9).** `docs/CLI.md` gained the
  full env/flag/file precedence table. The coordinator now REFUSES to
  start when `SHOMESCALE_RELAY_MAP` points at a broken map (previously a
  routing-deciding object silently degraded to "no map"); at runtime
  `get_relay_map` distinguishes broken from absent, keeping the cached-
  map fallback contract. `client_daemon.load_config` warns on unknown
  top-level state-file keys (warn-only) instead of silently defaulting.
- **Plaintext hatch deprecation is now CI-falsifiable (R11-Q10).** Every
  plaintext-coordination deprecation notice (`--allow-plaintext`,
  `--insecure-plaintext`) names the new `shared.PLAINTEXT_HATCH_REMOVAL`
  constant (currently `1.2.0`) instead of a vague release promise.
  `tests/test_plaintext_hatch_deprecation.py` fails the build when
  `shared.VERSION` reaches the removal release, forcing the hatch's actual
  removal or a consciously rewritten promise.

### Fixed

- `server.get_relay_map_object()` deadlocked the first `get_relay_map`
  request whenever `SHOMESCALE_RELAY_MAP` was set: it held the
  non-reentrant map lock while `load_relay_map()` re-entered it via
  `set_relay_map()`. The lazy load now runs outside the lock
  (regression test with a watchdog thread).

### Tests

- `shomescaled` entry-point smoke (argv surface, unregistered refusal,
  real start/stop pair with pid-file publish/cleanup in a tmp state dir);
  `shomescale_policy_v3` KEEP decision recorded in `pyproject.toml` and
  pinned unit-side; literal-port-bind gate with a self-staling allowlist
  and a canonical `tests/helpers.free_port()`. (R11-Q11)

## v1.1.0 — 2027-01-01

### Adaptive path engine is now the default (contract change)

- **`adaptive_path: true` is a new default-on feature key** (product decision). A default client now runs the connection ladder with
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

### Path observability & operator diagnostics (v1.1.0)

- **"Why is this pair local/public/relayed/blocked?" is now answerable
  from the node alone** (`shomescale status --json` → `paths` block;
  `shomescale diag` → per-peer `why:` / `history:` / `kick:` lines;
  both are local file reads that work during a control-plane outage).
  See [docs/PATH-DIAGNOSTICS.md](docs/PATH-DIAGNOSTICS.md).
- Per-peer diag fields: active rung + sub-label, endpoint, last
  handshake/transfer ages, rx/tx bytes, candidate ladder, blocked
  reason (`no_path` | `all_rungs_dead`), bounded transition history
  (ring of 8 real rung changes that survives the report drain), kick
  activity (last kick age + reply), and a plain-language `reason`.
- `HYSTERESIS["per_rung"]` gains entries keyed by EVERY ladder rung
  name (`LAN_DIRECT`, `OBSERVED_DIRECT`, `PUBLIC_DIRECT`, `PEER_RELAY`,
  `RELAY_UDP`, `RELAY_TLS`) so timings are quotable by the same names
  the ladder prints.
- Prometheus (node textfile): `shomescaled_peer_path_rung` (numeric
  rank 6=LAN … 0=BLOCKED), `shomescaled_peer_path_blocked{blocked_reason}`
  and `shomescaled_peer_handshake_age_seconds`, rebuilt from the full
  snapshot each observability tick (no stale series). Fixed:
  `peer_connections{state="offline"}` now actually counts BLOCKED peers
  (rung names are uppercase; the old compare matched nothing).
- **Privacy bound (acceptance-tested):** `report_path` is metadata-only
  — rung/sub-label/ladder/timings/reasons, ≤64 peers, ≤8 transitions
  per peer, single-line bounded strings — sanitized at the daemon AND
  re-sanitized by the coordinator (client input is untrusted). Payloads,
  DNS names and key material cannot pass the whitelist. Telemetry
  failure never gates path selection or mesh sync.
- **Honesty:** README/ROADMAP no longer claim relay
  fallback shipped working in v1.0.0 (the code existed but the default
  ladder was off/unwired). **v1.1.0 release note: UDP-blocked networks
  (networks that block UDP outright) have NO relay path until the
  Option-C TLS shim** —
  `RELAY_TLS` is reserved-empty and diagnostics render it as such,
  never a fake rung. IPv6-only pairs have no rung in v1.1.0 and land in
  `BLOCKED` with `blocked_reason=no_path`.

### Fixed (v1.1.0 review follow-ups)

- **Total-partition descent sawtooth:** with
  EVERY rung blackholed mid-session and a frozen `latest-handshakes`
  from the just-live session, the ladder could re-promote off the next
  rung back onto the just-condemned one (LAN promote hold 0 s; the
  endpoint-evidence gate is inert while zero packets flow anywhere).
  Promotion back ONTO a rung condemned during this lifetime now
  requires a handshake completed after the condemnation — mirroring the
  existing `blocked_since` guard. Descent is exactly one transition per
  rung, zero promotes, terminating in BLOCKED. The live-leg case
  is unchanged: real recovery there completes a new handshake.
- **RELAY_UDP pin — no auto-recovery after relay fallback:** relayed keepalives roamed the kernel WG endpoint off
  the aimed direct endpoint, so the aim-evidence gate vetoed every
  upward promotion while the relay binding was alive (daemon restart
  was the only way back). Upward promotion now rides attributed
  evidence (strike-ledger rung rotation, windowed evidence clock,
  rx-flat gap tolerance up to 3 probe ticks); the commit path still
  requires healthy + hold + on-aim attribution + not-condemned.
  Live-verified recovery RELAY_UDP → PUBLIC_DIRECT in 311 s and
  RELAY_UDP → LAN_DIRECT, one transition each, cooldown ladder intact.
- **Aim-guard own-address rejection and candidate-seam cap:**
  the aim guard now rejects ALL own physical-interface addresses as
  promotion evidence, and `peer_local_candidates()` is capped at
  `MAX_LOCAL_ENDPOINTS` (defence-in-depth).
- **NAT observer/STUN port hygiene:** `--observe-port` help and
  `PassiveObserver` now agree with the documented 3479 default, and the
  server rejects equal non-zero STUN/observer ports at startup instead of
  failing later with `EADDRINUSE`.
- **Coordinator slowloris:** every accepted socket read is now bounded;
  a slow client could previously pin handler threads indefinitely.

## v1.0.0 — 2026-12-31

First versioned shomescale release.

- Self-hosted WireGuard mesh with direct/LAN/NAT traversal and encrypted relay fallback.
- Coordinator directory service with authenticated control plane, policy v3 compiler,
  DNS policy, exit nodes, Serve, SSH certificates, and web/REST API.
- Operations: Prometheus metrics/health, structured logs, hash-chained audit, HA on PostgreSQL,
  packaging (`.deb` + tarball, combined client/coordinator package), state backup/restore, and systemd lifecycle.
- Security remediation train completed (peer auth/ACL/authz, exit, relay, packaging, API/policy/exit lifecycle).
