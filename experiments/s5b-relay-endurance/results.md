# S5b — option-B relay endurance: 1 000 pkt/s × 10 min — **PASS**

Card t_4364a5bd (inherited acceptance row from superseded t_9c063ef1):
*“1 000 pkt/s for 10 min: bounded memory, no drops beyond the configured
queue policy, latency distribution recorded.”*

* **Target:** `shomescale_relayb.RelayBServer` (ADR option B, R6.2a) at
  commit `20afbc6` on `feat/s5b-relay-endurance-t_4364a5bd` (module under
  test unmodified at `4b1cd0c`). CONFIGURED defaults, no tuning:
  per-source token bucket 1000 pps / burst 200, per-destination queue
  bound 256 drop-oldest.
* **Host:** orange-pi01 (Linux 7.0.0-44-generic, aarch64), Python 3.14.9.
* **Topology:** relay in its own process (`bench_relay.py`, ephemeral
  loopback port); two bound peers = two `ShimB` shims + loopback WG-stub
  sinks (`bench_run.py`). Shim underlays source from **127.0.0.1 and
  127.0.0.2** so each direction gets its OWN per-source bucket (the
  bucket is keyed by source IP; one shared IP would cap the *exchange*
  at 1000 pps total). Challenge fetch/STATS/STOP ride a loopback TCP
  channel standing in for the node control connection. All loopback,
  ephemeral, nothing installed or persisted.
* Run 2026-12-29 15:31–15:42 EST, raw data committed alongside
  (`run-full/`: `run.log`, `run_meta.json`, `rss.jsonl`, `phase_*.json`,
  `summary.json`; machine-checked verdict `ok=true, failures=[]`).

## Run commands

```bash
cd experiments/s5b-relay-endurance            # branch feat/s5b-relay-endurance-t_4364a5bd @ 20afbc6
python3 bench_run.py --quick --out /tmp/s5b-smoke   # smoke (~35 s), same checks
python3 bench_run.py --out run-full                  # the acceptance run below
# warm 5 s @ 100 pps/dir → MAIN 600 s @ 1000 pps/dir → overshoot 40 s @ 2000 pps/dir
```

## Acceptance checks

| Row | Result | Evidence (main phase, 600 s, 1 000 000 datagrams total) |
|---|---|---|
| 1 000 pkt/s for 10 min | **PASS** | offered-rate windows `1000.0 pps` sustained every 5 000 packets, both directions; 600 000/dir sent |
| Bounded memory | **PASS** | relay RSS 24 896 kB → 24 912 kB over 10 min (60 samples @10 s; min 24 896, max 24 912 kB; growth 0.05 %; regression drift 0.14 MB over the phase). Threads constant at 5 — no writer-thread or queue growth |
| No drops beyond configured policy | **PASS** | 1 200 000/1 200 000 delivered, 0 missing, 0 duplicates, 0 bad payloads. Relay deltas `rx_data = enqueued = fwd = 1 200 000`; `rate_limited / queue_drops / unknown_dest / send_errors` all **absent (zero)** |
| Latency distribution recorded | **PASS** | end-to-end (sender stamp → sink recv, same CLOCK_MONOTONIC), below |
| Spoof counters 0 under clean load | **PASS** | `spoofed_header = spoofed_vni = ungranted_tuple = 0` (not present in any phase delta) |
| Drops are policy-attributed (bonus leg) | **PASS** | 2× over-offer (2 000 pps/dir): every missing datagram accounted by the token bucket — see below |

## Latency through the full shim path (main phase)

| Direction | p50 | p95 | p99 | max | >100 ms | >400 ms |
|---|---|---|---|---|---|---|
| A→B | 0.738 ms | 1.122 ms | 1.735 ms | 500.2 ms | 1 | 1 |
| B→A | 0.766 ms | 1.675 ms | 1.840 ms | 57.1 ms | 0 | 0 |

Path per datagram: WG-stub → inject socket → shim → underlay → relay
(parse → bucket → bounded queue → writer) → underlay → peer shim → inject
→ sink. **Tail finding:** exactly 1 packet in 600 000 (dir A) took ~500 ms
— the relay writer waits on a shared `Condition` with `timeout=0.5` and a
single `notify()`; a wakeup can be consumed by the wrong destination’s
writer, making the packet wait out the poll timeout. Cosmetic at
1-in-600 000; a per-destination notify (or `notify_all`) would remove it.
Not papered over: it is the max, and it is in `phase_main.json`.

## Overshoot leg — policy attribution (40 s @ 2 000 pps/direction)

Offered 160 000; relay `rx_data 160 000`, `rate_limited 79 604`,
`enqueued = fwd 80 396`; sinks received 80 396.

* Missing 79 604 **equals** the `rate_limited` counter — `unaccounted: 0`.
* Delivered per direction 40 198 ≈ bucket allowance
  40 s × 1000 pps + 200 burst = 40 200 (2-packet delta = tail of burst
  window) — the bucket enforces its configured rate, nothing else drops.
* Queue bound (256, drop-oldest) never engaged even here — the writer
  keeps up at 1 000 pps/direction; `queue_drops` stayed 0.
* CPU during main phase: ≈3.9 s CPU per 10 s window (one relay process,
  aarch64 Pi core, 2 000 pps aggregate) — comfortable headroom.

## Verdict

The sustained-load acceptance row is **met**: flat RSS (±0.05 % over
10 min), zero non-policy drops at the configured rate, zero spoof counters,
complete latency distribution recorded, and a 2× over-offer proving drops
occur *only* via the per-source token bucket, exactly at its configured
allowance. No kernel-WG/netns leg here — this exercises the option-B
userspace data plane as shipped (the netns leg is
`tests/test_netns_relayb.py`).
