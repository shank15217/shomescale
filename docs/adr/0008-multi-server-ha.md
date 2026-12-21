# ADR-0008: Multi-server HA — Postgres store, IP leases, monotonic epochs

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator (Q3: mesh size target; lease retention), programmerpaul
- **Cards:** `t_2c659c24` (S6, branch `feat/ha-epochs-leases-t_2c659c24`, 112 collected tests);
  `t_ee7697a8` (S6b) owns the lease allocator and the reserved-address register (ADR-0014)
- **Depends on:** ADR-0001 (sequencing — S6 last), ADR-0003 (route manager)

## Context

The directory server is a single writer over one JSON file:

- `ip_counter` is recomputed at load and incremented under a process lock
  (`shomescale_store.py:28,149`); state is one file rewritten whole (`:99–112`).
- Two servers sharing that file produce duplicate `internal_ip` values (design F6).
- The server is the only member of the control plane, so its death is a total outage: peers keep
  working until the next peer fetch, then cannot rotate, register or resolve DNS changes.
- The mesh address plan is `100.64.0.0/24` (`shared.py:9–10`) — 254 addresses — while the
  architecture HTML advertises `100.64.0.0/10`. The HA design's lease table depends on which is true.

ROADMAP already calls the single point of failure "High" severity (ROADMAP:37); the deployment design
compensates with backup/restore only (§9), explicitly "no HA yet" (§2).

## Decision drivers

1. No duplicate IPs, ever — the failure is silent and permanent for the affected node.
2. Clients must be able to fail over without a config change and without regressing state.
3. Epochs must be monotonic; a client must reject a stale server rather than adopt stale routes.
4. The store must stop being a single-writer file *before* a second server exists, or the second
   server does not help.

## Considered options

| Option | Assessment |
|---|---|
| **A. Two servers sharing the JSON file over NFS/SeaweedFS** | Rejected: last-writer-wins on a whole-file rewrite; duplicate IPs and lost registrations are guaranteed. |
| **B. Postgres-backed store with an `ip_leases` table, config epochs, stateless API workers, DNS materialisation** | **Chosen (proposed).** The database serialises allocation; epochs give clients a total order; the API becomes stateless, so N servers behind one address are possible. Implemented on the S6 branch. |
| **C. Leader election (etcd/consul) + the JSON file** | Rejected: solves availability of the writer, not correctness of allocation; adds a second distributed system. |
| **D. Stay single-server, harden backup/restore** | Acceptable as *v1 supported deployment* (deployment design §9), explicitly not parity. Keep as the documented fallback until B is proven. |
| **E. SQLite + Litestream/replication** | Worth considering if Postgres is too heavy for a Pi-class host; loses multi-writer but keeps durability. Not designed yet — record as an option if Q3 says "one small server only". |

## Decision (proposed)

Retire the single-writer JSON store in favour of a Postgres-backed store with explicit IP leases,
monotonic config epochs and a stateless request path; clients fail over between configured servers
and refuse to regress epochs. Provide a JSON→Postgres migration. DNS answers are materialised from
lease state so a DNS server restart cannot renumber the mesh.

## Consequences

**Positive**
- Allocation becomes a transaction, not a lock-and-hope.
- Failover is a client-side concern with a clear contract (epoch guard), not a data-repair exercise.
- Unlocks "more than one directory server", which is the only way to remove the ROADMAP's High item.

**Negative / costs**
- New runtime dependency (Postgres) in a project that is deliberately stdlib-only at runtime
  (`pyproject.toml` `dependencies = []`). Packaging and backup story both change.
- Epoch logic is easy to get subtly wrong; a stale-epoch client must fail closed, and that path needs
  tests, not review.
- Migration from existing `peers.json`/`keystore.json` is a one-way door for those files; the
  keystore disappears under ADR-0002, so sequencing matters (S6 after S0).

**Follow-ups**
- Answer Q3 (mesh size). If `/10` is the target, the lease table must be designed for ~4M addresses
  and the `internal_ip` allocation policy changes.
- Decide lease retention (design proposes 30 days offline) and whether relay byte counters are kept.
- Backup/restore docs must be rewritten: Postgres dumps replace `peers.json` snapshots.

## Verification / exit criteria (design §9 S6)

| Check | Gate |
|---|---|
| Allocation | 100 concurrent registrations produce 100 distinct `internal_ip` values |
| Failover | leader kill ⇒ < 30 s unavailability, no epoch regression, clients reconnect without manual action |
| Partition | 5 min with the control plane down: existing peers keep their paths; no client adopts a stale epoch |
| Migration | a real `peers.json` + `keystore.json` pair migrates with all peers online and IPs preserved |
| DNS | DNS materialisation returns the same answers before/after a server restart |

## Open questions

- **Q3**: `/24` or `/10`? (Blocking schema work.)
- Lease retention period; relay counters retention (privacy vs capacity).
- Is Postgres acceptable for a 10-Pi deployment, or is option E (SQLite + replication) the right
  size? This is a cost/complexity judgement the operator should make explicitly.

## References

- `docs/design/networking-design.md` §4.6 (decomposition, IP allocation, epochs, failover, split-brain).
- `docs/audit/2026-12-20-baseline-audit.md` §3.2 (M6, M10), §5.
- `docs/design/deployment-operations.md` §2 ("no HA yet"), §9 (backup as the mitigation).
- Card `t_2c659c24` (branch adds `docs/HA-OPERATIONS.md`).
