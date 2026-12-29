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

## Out of scope (P7 card)

Flow accounting (P8, `t_45b8bd65`), metric ingestion/alerting
(operator's Prometheus), packet counters for the kernel-WG path (no
hook point exists — see honesty note).
