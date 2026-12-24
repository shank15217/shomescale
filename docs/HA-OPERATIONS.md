# shomescale S6b — HA operations (single writer per tailnet)

> HA keeps a writer **up**; it does not restore lost state. For
> backup/restore of the control plane (R6.10b, gate G16) see
> **docs/operations/dr.md**.

S6b corrects the S6 topology: the coordination server is a low-latency
message bus, so **exactly one instance writes one tailnet's netmap at a
time**. Standbys hold a warm cache and take over via a writer lease.
The epoch guard from S6 is kept; multi-writer fronts are gone.

## Topology

```
 clients ──TCP──> ONE writer front  ──> store (peers.json or Postgres)
                  standby front(s): warm cache, lease not held
```

- JSON backend: the writer lease is a sidecar file
  (`peers.json.lease`) carrying the holder instance id + host + pid.
- Postgres backend (`--backend pg`): the lease is the `writer_lease`
  table; `ip_leases` (PK on `internal_ip`) stays the allocator —
  unique IPs across failover is exactly what a transactional lease
  table is for.

## Invariants

- **Single writer.** A store that cannot acquire the lease boots
  STANDBY (loud ERROR log naming the current holder). A standby
  serves **no mutations and no netmap reads**: `get_peers`,
  `watch_netmap`, `register`, `hello`, rotate and ACL changes all
  answer the typed `503 store_unavailable` (`reason:
  writer_lease_unconfirmed`). This replaces S6's degraded-replica
  behaviour of serving an uncertified `epoch: null` snapshot — a
  standby-served netmap is precisely the stale data clients must
  never cache.
- **Takeover window (documented, explicit):**
  - *Same-host holder with a dead pid:* **immediate**. A live pid on
    the same host is authoritative even past the TTL (an idle writer
    keeps its lease); a pid that is provably gone makes the lease
    stale instantly.
  - *Otherwise (holder on another host, or unreachable):*
    `LEASE_TTL_SECONDS = 15s` of renewal silence, then the next
    standby's `acquire_writer_lease()` wins.
  - On takeover the new holder **reloads peers/epoch/seq from the
    store** before serving, so the allocator, `policy_epoch` and
    `netmap_seq` continue from authoritative state.
- **Fencing beats double-writing.** A writer that loses the lease
  (a newer holder took over) demotes itself to STANDBY *before*
  mutating. `force=True` takeover is the operator/live-migration
  path and logs a loud ERROR.
- **No duplicate `internal_ip`, ever.** Postgres: `ip_leases`
  PRIMARY KEY. JSON: the survivor reloads disk truth on takeover, so
  its allocator cursor cannot issue the departed holder's last IP.
- **Two counters, one name each.** `netmap_seq` advances on ANY
  netmap change — including an endpoint **roam** at unchanged policy
  — and drives resumable delivery. `policy_epoch` certifies policy
  and guards regressions only; heartbeats/roams do not bump it. The
  legacy per-cluster config-epoch name is fully renamed (the HA-05
  grep gate keeps its token count at zero).
- **Resumable netmap stream.** `watch_netmap(since_seq)` returns
  `{seq, epoch, kind: full|delta, lease_confirmed: true}`. A cursor
  inside the retained window (last `NETMAP_WINDOW = 64` frames) gets
  a delta; a cursor older than the window — or any cursor after a
  writer restart — gets the full map. `server.py` exposes this as the
  `watch_netmap` stream action after peer auth.
- **Clients refuse regressions** (kept from S6): `last_good_epoch`
  in `state/epoch.json`; a lower `policy_epoch` payload is dropped at
  ERROR (`shomescale_ha.EpochGuard`). A payload is trusted only from
  an authenticated (pinned-identity) server whose response is stamped
  `lease_confirmed`.
- **Durable peer cache is key-bound** (KEY-05, threat-model delta 3).
  `state/peers_cache.json` is written with `expires_at = min(config
  TTL, node key expiry)` and an HMAC integrity tag under the node
  key. Every refusal path logs a loud NAMED warning
  (`PEER-CACHE REFUSED (…)`): key revoked/expired, past
  certification, digest mismatch, tag stripped or mismatched, or
  cache epoch below a known revocation epoch. Revocation also wipes
  the durable cache. Local write access alone can never re-grant
  revoked access.
- **Reserved mesh addresses (ADR-0014).** The allocator skips every
  entry of `shared.RESERVED_MESH_IPS` — the register is DATA, not
  code; first entry `100.64.0.100` (the P4 device-local stub
  resolver). Deployments extend it via the store's `reserved=`
  constructor argument. The S4 observer beacon (`100.64.0.254`) is
  additionally never allocated.
- **Control-plane outage ≠ mesh outage.** Clients surface
  `StoreUnavailable` as a typed error (connection failures and 503
  bodies both map), keep running on the cached mesh, and re-fetch on
  reconnect. Peers registered during the outage do NOT materialize
  from cache.

## Running a standby (second server)

1. Point both instances at ONE store (same `peers.json` path on one
   host, or the same `--dsn`).
2. Start the standby the same way as the writer; it logs
   `started as STANDBY — writer lease held by …` and answers 503 for
   every read/write until takeover applies.
3. Failover is automatic: when the documented window applies, the
   standby's next mutation attempt acquires the lease
   opportunistically (`_require_writer`), or an operator calls the
   takeover path explicitly. Grep for `HA TAKEOVER COMPLETE`.
4. Graceful stop of the writer releases the lease instantly
   (`release_writer_lease` on shutdown) — a planned cutover costs no
   TTL wait.

## Migrating from peers.json / keystore.json

```
python3 shomescale_migrate.py --peers peers.json [--keystore keystore.json] \
    --dsn "host=… dbname=shomescale" [--report report.json] [--dry-run]
```

- UUIDs, names, internal IPs and key **generations are preserved**;
  each IP becomes a BOUND `ip_leases` row — a duplicate-lease
  collision fails that row loudly, never double-assigns.
- Corrupt `privkey == pubkey` backfills are never carried over: the
  peer is RE-KEYED (generation bumped) and the client picks the fresh
  keypair on its next poll.
- Peers with no keystore entry get their first real keypair at the
  preserved generation (not a rotation). Re-running is safe.
- A persisted JSON epoch sidecar floors `policy_epoch` on import; a
  pre-rename Postgres schema is upgraded in place without data loss.

## Operational notes

- **Lease retention:** bound `ip_leases` rows are never
  auto-reclaimed; `lease_expires` on unbound rows is the designed
  hook, retention duration still an open question inherited from the
  design.
- **Quorum-signed epochs — future work.** Epoch monotonicity plus
  the writer lease protects against lagging or confused replicas, not
  a *compromised* writer inventing high epochs; that needs quorum
  signatures over epochs (out of scope by design).
- **Key rotation is per-peer and client-initiated** (S0). The legacy
  `rotate_keys` (all-online-peers-at-once) still exists for API
  compatibility but on a multi-front deployment it is a self-inflicted
  mesh-wide outage; do not run it against production meshes.
- Heartbeats (`hello`) deliberately do **not** bump `policy_epoch`:
  liveness churn must not refetch the world. Roams advance
  `netmap_seq` only.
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
- **Monitoring:** grep fronts' logs for `HA TAKEOVER COMPLETE` (a
  failover happened), `started as STANDBY` (topology surprise),
  `demoting to STANDBY` (fencing event — two writers were prevented),
  `PEER-CACHE REFUSED` (key/cache trouble), `store RECONNECTED` (epoch
  adoption), `STALE` / `stale_epoch` on clients (someone served an old
  view), 503 `store_unavailable` (a standby was asked to serve), and
  409 `pool_exhausted` (address space planning — the beacon and the
  reserved register both reduce capacity).

## Test matrix

- `tests/test_s6b_single_writer.py` — AC1..AC6 + reserved register;
  runs in the default suite on every change.
- `tests/acceptance/test_ha_failover_key_expiry.py` — HA-01..07,
  KEY-03..08 (`-m acceptance`; chaos subset `-m chaos`).
- JSON backend: full suite, always (`uv run --with pytest --with
  dnspython python -m pytest tests/ -q`).
- Postgres backend: contract tests parametrized over both backends
  plus real-front integration (takeover failover, pool exhaustion,
  standby refusals). `tests/conftest.py` initdb's an ephemeral
  cluster on a random port; tests skip cleanly when Postgres
  binaries or a driver are absent — add `--with "psycopg[binary]"`
  to run them.
