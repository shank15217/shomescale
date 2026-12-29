# S5b — option-B relay endurance bench (card t_4364a5bd)

Acceptance row (from superseded t_9c063ef1): "1 000 pkt/s for 10 min:
bounded memory, no drops beyond the configured queue policy, latency
distribution recorded."

`bench_run.py` spawns `bench_relay.py` (the relay, unmodified
`shomescale_relayb.RelayBServer` defaults: 1000 pps/source token bucket,
burst 200, per-destination queue bound 256 drop-oldest) as a separate
process, binds two shims (source IPs 127.0.0.1 / 127.0.0.2 so each
direction gets its OWN per-source bucket — the bucket is keyed by IP),
and drives full-duplex UDP through the relay.

Run commands (exact, from the repo root of branch
feat/s5b-relay-endurance-t_4364a5bd):

    cd experiments/s5b-relay-endurance
    python3 bench_run.py --quick --out /tmp/s5b-smoke     # smoke, ~35 s
    python3 bench_run.py --out run-full                   # acceptance leg:
        # warm 5 s @100 pps/dir, main 600 s @1000 pps/dir,
        # overshoot 40 s @2000 pps/dir (policy-attribution proof)

Outputs per run dir: run_meta.json, run.log, rss.jsonl (relay RSS/threads/
CPU + full relay stats every 10 s), phase_{warm,main,overshoot}.json
(counters, drop accounting, latency p50/p95/p99/max, slow-tail counts),
summary.json (machine-checked acceptance). Exit 0 iff all checks pass.

See `results.md` for the recorded acceptance run (PASS, 2026-12-29).
