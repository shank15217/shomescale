# P8 — Opt-in local flow visibility (`shomescale flows`)

One flow subsystem, per R4: netflow does NOT live in the R2.7 audit log;
it lives here, opt-in, local-only.

## What it is
5-tuples plus node ids, the S4 path label and byte/packet counts. Rows
are observed by each endpoint locally (`provenance=local`) or ingested
from a peer report (`provenance=reported`). **No payload, ever. No DNS
QNAMEs, ever. No credentials, ever** — enforced structurally (see
"Privacy model"), not by scrubbing.

## Opt-in and configuration (config.json, daemon)
| key | default | meaning |
|---|---|---|
| `flows_enabled` | **false** | master switch. Off ⇒ no FlowStore is constructed at all: no DB file, no rows, no active call site. |
| `flows_retention_days` | 7 | age prune, enforced on every observability tick |
| `flows_max_rows` | 200000 | row cap, newest wins |
| `flows_exit_fields` | false | exit-node / external-destination columns stay NULL unless explicitly enabled |

## Reading it
```
shomescale flows                    # table of recent rows
shomescale flows --json             # machine-readable
shomescale flows --reconcile        # double-entry pairing hint
shomescale flows --since 24         # last 24 hours only
shomescale flows --export rep.json  # hand a peer your local rows
shomescale flows --ingest rep.json  # peer rows => provenance=reported
```

## Double-entry + provenance rules
* Ingested reports are **clamped**: identity comes from the transport
  (`--from-node` / report envelope), never from the row payload;
  `provenance` is forced to `reported`; `path` and node-id fields pass
  closed validators.
* A reported row that would shadow this node's own `local` row
  (attacker claiming our node id) is dropped and counted
  (`shadowed_local`). Local observations are immutable ground truth.
* `--reconcile` pairs the two ends of a flow by canonical (direction-
  sorted) key and reports `matched / mismatch_bytes / only_local /
  only_reported`. A mismatch is a **hint, not a verdict** — reported
  fields are spoofable by design (vendor parity, R3 §4.10).

## Privacy model (structural, L1-e)
* `bytes` per row = wire size only; the payload is never sliced,
  stored or stringified (`parse_datagram_5tuple` touches ≤ 40 header
  bytes).
* IP columns run through `ipaddress.ip_address` — hostnames cannot be
  stored, so DNS QNAMEs are **structurally impossible**.
* Node-id columns (`node`, `src_node`, `dst_node`, `exit_node`) accept
  only `[A-Za-z0-9._-]{1,64}`; smuggled free text (payload fragments,
  hostnames, secrets) fails the validator and the whole row is
  rejected. tests/test_flows.py sweeps the raw DB bytes (main + WAL)
  for a hostile corpus on every fixture transfer.
* Exit-node fields are NULL unless `flows_exit_fields=true`.

## Measured numbers (replacing the card's unverified placeholders)
* **Off-by-default overhead** — disabled `observe_datagram` vs a
  shape-identical no-op callable, median of 7×20 000 calls on the
  runner: delta at/below the measurement floor (measured ≈ −15 %…+0 %
  across runs, i.e. indistinguishable from noise). The disabled path is
  one attribute check and a return; the card threshold was "< 3 %", the
  measured claim is "not measurable". Asserted in
  `TestOffByDefault::test_off_mode_overhead_measured_below_threshold`.
* **Size budget** — simulated 10-node week (10 × 500 flows/day × 7
  days, plus double-entry peer reports = 70 000 rows): **33.3 MB**
  including WAL, under the 50 MB budget with headroom; the row cap
  bounds it independently of time.
  Asserted in `TestRetention::test_ten_node_week_stays_under_size_budget`.
* **Enabled per-packet cost** — a dict accumulator update; SQLite is
  written in batches (≥ 512 active rows or on the daemon tick), never
  per packet.

## Honest limitation (same class as P7's wg-show caveat)
Per-flow rows come from the soft-path datagram hook
(`FlowStore.observe_datagram`) — scripted fixtures today, and the
relay dataplane (S5a/b) should call it alongside P7's
`observe_packet`. Kernel-WireGuard traffic exposes only aggregate
`wg show` bytes per peer; there is **no per-flow source on that path**
and no fake flow rows are invented for it. Aggregate per-path bytes
for the kernel path remain P7's metrics. A future conntrack/nft-
counter observer can fill the gap without changing this schema.

## Out of scope (deliberately)
Payload capture (never), DNS QNAME logging (never), hosted
streaming / SIEM export (a homescale box is not a log pipeline).
