# shomescale P7: metrics, health object, structured logs

One page: what is exposed, from where, and with which guarantees.

## `/metrics` (Prometheus text format)

Served by **both** long-running processes, opt-in:

| process  | enable                                   | default bind  |
|----------|------------------------------------------|---------------|
| server   | `server.py start --metrics-port N [--metrics-bind ADDR]` | `127.0.0.1` |
| daemon   | `config.json` key `"metrics_port": N` (+ optional `"metrics_bind"`) | `127.0.0.1` |

**G4 bind rule (no override):** an address is accepted only if it is
loopback or inside `100.64.0.0/10` (the reserved CGNAT range — e.g. the
quad100 address `100.64.0.100`). Wildcards (`0.0.0.0`, `::`, empty) and
every public address are refused at construction with a `ValueError`;
the daemon logs the refusal and continues serving the mesh, the server
refuses to start. `shomescale_metrics.assert_bind_allowed()` is the
gate and is unit-tested.

### Families (all prefixed `shomescaled_`)

| family | type | labels |
|---|---|---|
| `advertised_routes` | gauge | — |
| `approved_routes` | gauge | — |
| `inbound_packets_total` / `inbound_bytes_total` | counter | `path` |
| `outbound_packets_total` / `outbound_bytes_total` | counter | `path` |
| `inbound_dropped_packets_total` / `outbound_dropped_packets_total` | counter | `reason` |
| `health_messages` | gauge | `type` |
| `peer_connections` | gauge | `state` |

Closed label sets (the vendor's split, enforced in code):

* `path` = `direct_ipv4` | `direct_ipv6` | `relay`
* `reason` = `acl` | `multicast` | `fragment` | `too_short` |
  `unknown_protocol` | `error`
* `state` = `online` | `offline`

Every family always renders with `# HELP` + `# TYPE` (header-only while
no sample exists), verified in-test by a strict parser
(`tests/test_metrics_health_logs.py::strict_parse`).

### Where the numbers come from (honesty notes)

* **bytes** — `wg show transfer` deltas, folded per peer through the
  connection-ladder path label (`PathManager.path_labels()`); a peer
  counter regression rebaselines instead of going negative.
* **packets / drops** — `MetricsRegistry.observe_packet()` classifies
  the raw IP packet (`classify_packet`: too_short → multicast →
  fragment → unknown_protocol) and the caller's ACL verdict adds `acl`;
  `error` is for faults the caller caught itself. The kernel-WG data
  plane does not expose per-packet hooks, so packet counters ride on
  the observe API (relay/soft-path consumers call it per packet).
* **classification order is pinned by tests** — do not reorder without
  flipping `test_classification_matrix`.

## Textfile collector (`node-exporter`)

The daemon atomically publishes `metrics.prom` next to `config.json`
every heartbeat tick; `health.json` alongside it.

```
shomescale metrics print           # show current exposition
shomescale metrics write <file>    # atomic copy for the collector dir
```

Atomicity contract (`shomescale_metrics.write_textfile`): temp file in
the target directory (dot-prefixed, no `.prom` suffix so collectors
ignore it) → `fsync` → `os.replace`. A SIGKILL at any instant leaves
exactly one complete generation on the live path — verified with 8
mid-write `SIGKILL`s in `TestTextfile`.

## Health object

`shomescale_health.HealthRegistry` — the single source for both the
`shomescaled_health_messages{type}` gauge and the `health` array of
`shomescale status --json`. Codes are a **closed registry**
(`HEALTH_CODES`): adding an unregistered code raises `HealthError`, so
"orphan codes" are structurally impossible. Invariants (tested):

* gauge sum == number of active messages; every registered code renders
  (explicit zeros);
* every registry message is visible in `status --json` (the CLI reads
  the daemon's `health.json` snapshot and adds locally observed
  conditions — `daemon_stopped`, `interface_down`, `not_registered` —
  which are also registered codes);
* the message set is bounded (oldest evicted at 64).

Daemon-side codes raised automatically: `coordination_unreachable`
(heartbeat/connect failure, cleared on success), `interface_down`
(`wg show` down), `store_unavailable` (degraded server). Snapshot
persistence survives restarts via atomic `health.json`.

## Structured logs

`shomescale_logging.setup_logging(component, logfile=…)` gives the root
logger one-line-JSON output with size-based rotation
(`RotatingFileHandler`, 5 MiB × 5 default).

Line shape — machine keys are mandatory (`no free-text-only fields`):

```json
{"ts": "2026-12-22T21:40:02.113Z", "level": "INFO",
 "component": "shomescaled", "event": "peers_applied",
 "ids": {"peer": "n1"}, "fields": {"reason": "acl"}}
```

* new code: `log_event(logger, "info", "packet", "inbound_drop",
  ids=…, fields=…)` — `event` is a snake_case token, ids/fields are
  structured;
* legacy `logger.info("text %d", n)` keeps working: the text rides in
  `fields.detail`, the line still carries ts/level/component/event.

**Redaction** runs over the final serialized line, so exceptions,
`repr()` of config dicts and third-party log output are covered too:
`*token|secret|password|privkey|fingerprint|… = value` pairs
(key-suffix matching), `ssk_…` API keys, `sat1.…` OAuth tokens,
WireGuard-style 44-char base64 private keys, and any exact value
registered with `shomescale_logging.register_secret(...)`. The fixture
corpus sweep in `TestLogging` asserts none of them reach disk.

## R6.10a — coordinator families (`shomescale_coord_*`) + health object

Server-side families served by the **coordination server** metrics
listener (`server.py start --metrics-port N`, same G4 bind rule, plus a
`GET /healthz` JSON view of the health object). Implemented in
`shomescale_coord_metrics.py` on the P7 registry, bind guard and
exposition rules.

**Name stability is a contract:** the set below is pinned by
`tests/test_coord_metrics_r610a.py::test_stable_name_set_pinned`. Add
families freely; renaming or removing one is breaking.

| family | type | labels | meaning |
|---|---|---|---|
| `shomescale_coord_netmap_nodes` | gauge | — | active nodes served in the netmap (not revoked, not pending) |
| `shomescale_coord_known_nodes` | gauge | — | all known nodes incl. pending (excl. revoked) |
| `shomescale_coord_connected_nodes` | gauge | — | active nodes marked online by liveness |
| `shomescale_coord_key_earliest_expiry_seconds` | gauge | — | seconds until the earliest active-node key expiry (negative = past); no sample when no key carries an expiry |
| `shomescale_coord_keys_expiring` | gauge | `window` | active nodes whose key expires within the window |
| `shomescale_coord_pending_registrations` | gauge | — | nodes waiting for device approval (registration queue depth) |
| `shomescale_coord_pending_route_approvals` | gauge | — | advertised subnet routes awaiting approval |
| `shomescale_coord_lease_allocations` | gauge | `kind` | leases in use: `ip_address` (mesh IP allocations held) / `writer_ha` (S6b writer lease, 1 while held; only sampled when a lease is wired) |
| `shomescale_coord_audit_chain_length` | gauge | — | audit hash-chain head sequence (events appended) |
| `shomescale_coord_audit_chain_valid` | gauge | — | 1 = last verify passed, 0 = problems; no sample before first verify |
| `shomescale_coord_audit_last_verify_timestamp` | gauge | — | unix seconds of last verify (0 = never) |
| `shomescale_coord_health_messages` | gauge | `type` | coordinator health messages by code (closed `HEALTH_CODES`; codes this service can emit are zero-rendered) |
| `shomescale_coord_scrape_stale` | gauge | — | 1 = last-known data served (store unreachable at scrape time) |
| `shomescale_coord_scrape_age_seconds` | gauge | — | age of the values served by this scrape |
| `shomescale_coord_scrapes_total` | counter | `result` | scrapes served: `fresh` \| `stale` \| `starting` |

Closed label sets (enforced in code): `window` = `24h` | `7d` | `30d`;
`kind` = `ip_address` | `writer_ha`; `result` = `fresh` | `stale` |
`starting`. Coordinator health codes used: `store_unavailable`,
`audit_chain_invalid`, `writer_standby`, `key_expiry_soon` (plus any
registered code the server reports).

### Scrape semantics during restart (acceptance: never errors, never hangs)

A Prometheus scrape of the coordinator `/metrics` follows exactly three
outcomes (`shomescale_coord_metrics.CoordinatorMetricsService.scrape`):

1. **fresh** — store readable: `200`, current values, `scrape_stale 0`.
2. **last-known** — the store became unreadable (restart, store
   failover) **after** at least one fresh scrape: `200` with the last
   known values plus `shomescale_coord_scrape_stale 1` and
   `shomescale_coord_scrape_age_seconds`. Dashboards should alert on
   `scrape_stale == 1`, not on missing data.
3. **starting** — no fresh scrape has ever completed (cold start):
   `503` with `Retry-After: 5`. The endpoint answers immediately in all
   cases: collection is dict/file reads, every fault is caught, and the
   expensive audit-chain verify runs on a background daemon thread
   (`start_verifier`) — a scrape only reads the cached verdict, so a
   slow or broken verify can never stall or hang a scrape.

### Honesty notes

* `connected_nodes` reflects the store's liveness flag (heartbeat
  freshness), not an independent probe.
* `key_earliest_expiry_seconds` is computed at scrape time from stored
  `key_expires_at`; a key that expires between scrapes is caught by the
  next scrape (staleness window = scrape interval).
* `audit_chain_*` never triggers verification inline (see above);
  `audit_chain_valid` can lag reality by up to `verify_interval`
  (default 300 s).
* `writer_ha` is sampled only when the deployment runs the S6b writer
  lease; plain single-writer servers show no `writer_ha` sample.

## Out of scope (P7 card)

Flow accounting (P8, `t_45b8bd65`), metric ingestion/alerting
(operator's Prometheus), packet counters for the kernel-WG path (no
hook point exists — see honesty note).
