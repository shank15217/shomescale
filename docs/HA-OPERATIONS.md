# shomescale S6 — HA operations (epochs, IP leases, multi-server)

## Topology

```
 clients ──TCP──> stateless API front(s)  (server.py --backend pg)
                        │
                        ▼
              Postgres (authoritative store, single writer)
              tables: peers, ip_leases, keys, approvals, meta(config_epoch)
```

The API front holds **no mutable local state**. All linearizable
operations (IP allocation, approval, epoch bumps) happen inside the
store. Any number of fronts may run against one Postgres.

## Invariants

- **No duplicate `internal_ip`, ever.** `ip_leases.internal_ip` is the
  PRIMARY KEY. Allocation is one `INSERT … SELECT … WHERE NOT EXISTS …
  RETURNING`; two fronts racing for the same free address abort the loser
  on the PK and it retries the pick (`_ALLOC_RETRIES = 8`). There is no
  in-process counter anywhere.
- **`config_epoch` is monotonic per cluster.** Every membership/key/ACL/
  approval mutation bumps it inside the same transaction it certifies.
  `get_peers` returns the epoch read in the *same* REPEATABLE READ
  transaction as the peer rows.
- **Clients refuse regressions.** Each client persists `last_good_epoch`
  (`state/epoch.json`) and drops any `get_peers` payload whose epoch is
  lower, logging at ERROR (`shomescale_ha.EpochGuard`). A lagging
  replica can therefore never roll back a revocation or an ACL
  tightening.
- **A degraded front (no store) serves reads only**, with `epoch: null`
  (uncertified). It answers 503 `store_unavailable` for register /
  hello / rotate / get_keys. On reconnect it adopts the **store's**
  epoch — the replica never owns an epoch of its own.
- **Control-plane outage ≠ mesh outage.** The last good peer set is
  cached on disk (`state/peers_cache.json`) and re-applied on daemon
  start; `*.shomescale` records are materialised into dnsmasq from that
  cache (`/var/lib/shomescale/peer-hosts`, addn-hosts), so DNS and
  AllowedIPs survive the directory being down for arbitrarily long.

## Deploying a second front

1. One Postgres (any HA mechanism you like: pgBackRest, streaming
   replica for *read failover only* — writes go to the primary).
2. On each front host:
   `python3 server.py start --pg --dsn "host=<pg> dbname=shomescale user=shomescale" --host 0.0.0.0`
   Without `--read-only`, a front that cannot reach Postgres at
   startup comes up **degraded** (snapshot reads, 503 mutations) and
   probes every 5 s; on reconnect it logs at ERROR and adopts the
   store epoch.
3. Clients: set `servers: [{host, port, identity}, …]` in
   `config.json`. The client walks the list with jittered exponential
   backoff and only accepts a candidate whose payload passes the epoch
   guard.

## Migrating from peers.json / keystore.json

```
python3 shomescale_migrate.py --peers peers.json [--keystore keystore.json] \
    --dsn "host=… dbname=shomescale" [--report report.json] [--dry-run]
```

- UUIDs, names, internal IPs and key **generations are preserved**;
  each IP becomes a BOUND `ip_leases` row — an IP that is already leased
  to someone else fails that row loudly (duplicate-lease guard), it is
  never double-assigned.
- Corrupt `privkey == pubkey` backfills
  (`shomescale_store.py:86-96`) are **never carried over**: the peer is
  RE-KEYED (generation bumped so it is strictly newer than the bogus
  one) and the client picks the fresh keypair on its next poll.
- Peers with no keystore entry get their first real keypair at the
  preserved generation (not a rotation).
- Re-running the migrator is safe: a peer whose store keypair is already
  healthy is skipped, never rotated twice.
- A persisted JSON epoch file (`peers.json.epoch.json`) floors
  `config_epoch`.

## Operational notes / open questions

- **Lease retention (open question, inherited from design):**
  `ip_leases.lease_expires` exists and unbound leases past their window
  become allocatable, but the retention duration is not yet chosen.
  Too short burns address space churn; too long lets a departed peer's
  IP squat. Default behaviour: bound leases are never auto-reclaimed.
- **Quorum-signed epochs — future work.** Epoch monotonicity protects
  against *lagging* replicas, not a *compromised* server that invents
  high epochs. Resistance to that requires epochs signed by a quorum of
  pinned server identity keys (out of scope for S6 by design).
- **Key rotation is per-peer and client-initiated** (S0). The legacy
  `rotate_keys` (all-online-peers-at-once) still exists for API
  compatibility but on a multi-front deployment it is a self-inflicted
  mesh-wide outage; do not run it against production meshes.
- Heartbeats (`hello`) deliberately do **not** bump the epoch: liveness
  churn must not refetch the world.
- **Degraded start is permanent until RESTART for DNS + dashboard.**
  `start_server` hands `api.get_store()` to the DNS server and the web
  dashboard **at startup**. If the store is down at that moment (or the
  front was started with `--read-only`), both receive `store=None` and
  stay dead for the life of the process — the 5 s reconnect probe heals
  the *coordinator front* (API actions adopt the store and adopt the
  store's epoch), but it does **not** re-bind DNS or the dashboard.
  Operating rule: **start the store before the front; if a front started
  degraded, restart the front after the store heals** — do not assume
  `store RECONNECTED` in the log means DNS/dashboard came back.
  (Observer is correctly store-conditional at startup, same caveat.)
- **Monitoring:** grep fronts' logs for `store RECONNECTED` (epoch
  adoption), `STALE` / `stale_epoch` on clients (someone served an old
  view), and 409 `pool_exhausted` (address space planning).

## Test matrix

- JSON backend: full suite, always (`uv run --with pytest --with
  dnspython python -m pytest tests/ -q`).
- Postgres backend: same contract tests parametrized over both backends
  plus real-frontend integration (two fronts, leader kill, pool
  exhaustion, degraded replica). An ephemeral cluster is
  initdb'd/started by `tests/conftest.py` on a random port; tests skip
  cleanly when Postgres binaries or a driver are absent:
  `uv run --with pytest --with dnspython --with "psycopg[binary]" python -m pytest tests/ -q`
  → 112 passed, 0 skipped (this repo's S6 run).
