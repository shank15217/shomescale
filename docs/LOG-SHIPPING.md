# R6.10c — JSONL log/audit shipping

One generic sink for shomescale audit and flow records: **newline-delimited
JSON** to a **file**, **socket** (TCP or unix) or **HTTP endpoint** — plus
an example collector config (vector / rsyslog) that takes it the rest of
the way to a SIEM. Deliberately **no** built-in SIEM integration, cloud
SDK, hosted retention or dashboards (R6.10c scope).

Module: `shomescale_logship.py` · CLI: `shomescale-logship` ·
Tests: `tests/test_log_shipping.py`

## Run it

```console
$ shomescale-logship --config /etc/shomescale/logship.json          # daemon
$ shomescale-logship --config /etc/shomescale/logship.json --once   # cron mode
```

The shipper is a **separate read-only process**: it tails
`audit.jsonl` and opens the flow DB (`mode=ro`, WAL-safe) and never
imports or blocks the coordinator. It can also be embedded
in-process later via `LogShipper.submit()`, which is non-blocking by
construction.

## Wire schema (`shomescale.log/1`)

Every shipped line is one JSON object — the *envelope* — around the
producer record:

| field    | type   | meaning |
|----------|--------|---------|
| `schema` | string | stable schema id, `shomescale.log/1` (bump integer only on breaking change) |
| `ts`     | string | observation time, ISO-8601 UTC (`Z`) — audit/flow records carry their own event time inside `record` |
| `source` | string | emitting component, e.g. `coordinator-01` (from config) |
| `kind`   | string | `audit` \| `flow` \| `event` \| `logship_drop` |
| `seq`    | int    | audit-chain `seq` when the record is an audit event; absent otherwise |
| `record` | object | the sanitized producer record (audit event verbatim; flow row; free-form) |

Example (`kind:"audit"`, record fields are the hash-chained audit event
verbatim — `v`, `seq`, `prev_hash`, `hash`, `actor`, `action`, `target`,
`diff`, `details`, `policy_*`):

```json
{"kind":"audit","record":{"action":"device_approved","actor":{"id":"node-1","type":"device"},"hash":"9f4c…","prev_hash":"6a11…","seq":42,"ts":"2026-12-23T21:10:04.131222Z","v":1},"schema":"shomescale.log/1","seq":42,"source":"coordinator-01","ts":"2026-12-23T21:10:05.02Z"}
```

Flow records (`kind:"flow"`) carry the aggregated row: `flow_key`,
`node`, `src_node`, `dst_node`, `src_ip`, `dst_ip`, `src_port`,
`dst_port`, `proto`, `bytes`, `packets`, `ts_first`, `ts_last`,
`direction`, `path`, `provenance`, `exit_node`. Flow rows are
**aggregates**: a row re-ships with higher counters when the flow grows
(treat as updates keyed by `flow_key`, latest wins).

Drop summaries (`kind:"logship_drop"`, `record.dropped`) are emitted
ahead of the first record after a drop episode so downstream can see
exactly how much was lost.

## Delivery semantics

* **At-least-once per sink.** The worker retries with exponential
  backoff up to `retry_budget` seconds, then drops (counted).
* **Bounded buffer, never blocks.** `submit()` is a `put_nowait`; when
  the buffer (`buffer.max_buffer`, default 10 000 records) is full the
  **newest** record is dropped and counted. A dead downstream costs the
  coordinator zero blocking — verified by test.
* **Sinks are isolated.** One lane (queue + worker) per sink: a dead
  HTTP endpoint fills only its own buffer; the healthy file lane keeps
  shipping.
* **Rotation without loss.** `FileSink` rotates at `max_bytes` by
  renaming whole files (`path → path.1 → … → path.N`), so a line is
  never split; an externally rotated file (logrotate `mv`+`create`) is
  detected via inode change and reopened. Shipped files are `0600`.
* **Secrets never ship.** Every record is schema-walked before encoding:
  keys whose (normalized) name contains `privkey`, `privatekey`,
  `password`, `secret`, `token`, `psk`, `preshared`, `authorization`,
  `cookie` or `apikey` are removed; every string value passes through
  `shomescale_logging.redact` (registered secret values + wireguard /
  API-key patterns). Depth, width and string length are bounded.
  Sink auth headers come from the environment (`"Authorization":
  "env:SHOMESCALE_SINK_TOKEN"`), never from the config file; secrets to
  scrub are named via `secret_env` (variable **names**, values stay in
  the environment).

## Config reference (`logship.json`)

```json
{
  "source": "coordinator-01",
  "buffer": {"max_buffer": 10000, "retry_budget": 60},
  "sinks": [
    {"type": "file", "path": "/var/log/shomescale/shipping.jsonl",
     "max_bytes": 10485760, "backup_count": 5, "fsync": false},
    {"type": "socket", "host": "127.0.0.1", "port": 9515},
    {"type": "socket", "path": "/run/vector/in.sock"},
    {"type": "http", "url": "https://siem.example/ingest",
     "headers": {"Authorization": "env:SHOMESCALE_SINK_TOKEN"}}
  ],
  "sources": {
    "audit": {"path": "/var/lib/shomescale/audit.jsonl",
              "from": "head", "interval": 1},
    "flows": {"path": "/var/lib/shomescale/flows.db", "interval": 5}
  },
  "secret_env": ["SHOMESCALE_API_SECRET"],
  "stats_interval": 300
}
```

`sources.audit.from`: `"head"` (default — ship events appended after
start) or `"genesis"` (ship the existing chain first).
Stats (`submitted / shipped / dropped / retry_dropped / errors` per
sink) go to stderr periodically and to `--stats-file` as JSON.

## Collector examples

* `docs/examples/logship.json` — the config above, trimmed.
* `docs/examples/vector.toml` — vector tails the shipped JSONL and
  forwards to a remote HTTP collector; or listens on the unix socket
  vector already ingests.
* `docs/examples/rsyslog-shomescale.conf` — rsyslog `imfile` tail of the
  shipped file forwarding raw JSONL to a remote collector over TCP
  (`omfwd`, `TCP, syslog-protocol not required since we keep one JSON
  object per line`).

## Security notes

* The shipped file is a **copy**; the tamper-evident artifact remains
  the hash-chained `audit.jsonl` (+ checkpoints). Verify the chain
  before treating shipped audit records as evidence.
* Shipped output is `0600`; treat off-host copies with the same care as
  the control-plane backup, and note that although the schema walk
  strips secret **keys** and redacts secret **values**, flow records do
  contain internal IPs/ports by design.
* The shipper opens the flow DB read-only and never writes to
  `audit.jsonl`.
