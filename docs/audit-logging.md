# Configuration audit log (R2.7)

Always-on, hash-chained record of **configuration changes** — who changed
policy, who approved a device or route, who rotated/revoked a key, and which
policy version produced a given state. Modeled on Tailscale's configuration
audit logging (always-on, full policy diff, 90-day window). Network **flow**
accounting is deliberately NOT part of this subsystem: it lives in the single
flow-accounting card (P8 / ADR-0013) so the box has one source of truth for
traffic counters, not two.

## Files (all alongside `peers.json`, all 0600)

| File | Role |
| --- | --- |
| `audit.jsonl` | the live chain: one JSON record per line, `hash = sha256(canonical(event_without_hash))`, `prev_hash` chains to the previous event |
| `audit-archive.jsonl` | retention archive (90-day default); events are **archived, never silently dropped** |
| `audit.anchor.json` | where the live chain resumes after an archival pass |
| `audit.checkpoints.jsonl` + `audit.key` | keyed-BLAKE2b checkpoint chain: detects tail truncation, which the hash chain alone cannot |
| `lifecycle-events.jsonl` / `policy-events.jsonl` | RAW (no seq/hash) event trails — they must **never** share `audit.jsonl`; covered by the chain via **sidecar anchoring** (below) |

## Guarantees

- **Actor is the authenticated identity.** Events are emitted only after the
  server's own auth gate passed (`shomescale-auth-v1`: wg-keyproof peer proof,
  admin-HMAC + scope, enrollment-token gate). There is no code path that puts
  a client-supplied string into `actor`; hostile claim fields (`actor`,
  `uuid`, device names) are recorded as DATA in `details`/`target` only.
- **Exactly one event per mutating endpoint, success or failure.** The
  `ROUTE_TABLE` in `server.py` is the single classification of the protocol
  surface (`config` / `read` / `telemetry`); a test enumerates it against the
  dispatchable action set, so a new endpoint cannot dodge audit. Refused
  config calls are audited too (evidence of intent).
- **Reads and telemetry emit nothing.** Heartbeats, peer lists, path/observer
  reports and route *advertisements* are not configuration changes (the
  audited change is the admin approval).
- **Startup refusal on a broken chain.** `start_server` verifies before
  binding anything and exits non-zero; `server.py audit verify` reports the
  first broken seq (exit 0 clean, 1 broken).
- **Rejected policy applies are audited verbatim.** `policy_applied` carries
  the byte-identical before/after text; `policy_rejected` carries the exact
  rejection reason and the `policy_version`/`policy_hash` of the still-live
  policy (proving the running policy did not move).

## CLI

```
server.py audit verify    [--audit-log PATH]
server.py audit export    [--since T] [--until T] [--format jsonl] [--out FILE]
server.py audit archive               # explicit retention pass, no silent drop
server.py audit checkpoint            # sign the head (truncation evidence)
```

`server admin create|revoke` write `admin_created` / `admin_revoked` into the
same chain (actor `server/cli@<host>`).

## Dashboard

Read-only view: `GET /api/audit` (filters `action`, `since`, `until`,
`limit`) and `GET /api/audit/verify`. The handler class has no POST verb;
event bytes are served verbatim and escaped client-side like every other
field (same XSS discipline as the t_06a69027 dashboard hardening).

## Sidecar anchoring (t_52940d6f)

`lifecycle-events.jsonl` (R2.5 key lifecycle) and `policy-events.jsonl`
(R2.3 PolicyManager legacy sink) are raw event streams without seq or
hash. Writing them into `audit.jsonl` would corrupt the chain (its
`head()` reads the tail line and refuses non-chain records), so the raw
trails keep their own files and the chain covers them by **anchoring**:

- At startup `server.wire_sidecar_anchors(store, audit)` attaches to both
  writers; an HA replica that starts degraded re-wires the store object
  it adopts at reconnect/failover time (`run_store_reconnect`), so no
  store is ever served with unanchored sidecars — and an adoption that
  cannot be wired logs CRITICAL instead of passing silently (Review-D2).
  Wiring is idempotent per (store, chain): a re-adopted store gets no
  duplicate baseline anchor and no per-line seq reset. Existing lines
  are covered once, whole-file: a
  `sidecar_anchored` chain event carries `scope:"file"`, the line count
  and the sha256 of the file bytes.
- Every sidecar line appended afterwards lands as **exactly one**
  `sidecar_anchored` event carrying `sidecar`, the 1-based line number
  `seq`, the sidecar `event` name and the sha256 of the exact record
  bytes (line without the trailing newline).
- Offline verification can then prove tampering: a rewritten sidecar line
  no longer matches its anchored digest, while the chain itself verifies
  unchanged. Anchors are ordinary chain events — replay, `verify`,
  checkpoints and export cover them like any other event.
- Anchor failure never breaks the serving path and never loses the raw
  line (the `_emit_audit` CRITICAL log fires); unwired store-level use
  (unit tests, embedded use) behaves exactly as before, with zero chain
  events.

The `dns_audit.jsonl` trail (P2) is the same shape and can be wired the
same way; it is NOT yet anchored (stated honestly).

## Known limitations (stated honestly)

- **Off-box checkpoint shipping is an operational follow-up.** Tail
  truncation is detectable only while the checkpoint file **and** `audit.key`
  survive together with the log. Ship `audit.checkpoints.jsonl` + key to a
  separate host (or sign checkpoints with an external key) for real
  tamper-resistance against an attacker with disk write access.
- **Audit-append failure does not roll back the mutation.** If the append
  fails after the configuration change succeeded, the server logs
  `CRITICAL` (never silent) and the response still goes out: the single-event
  design (one record per call, success or failure) was chosen over
  attempt+result double-entry to keep gate G8's "exactly one record" testable.
- **Single-writer scope.** The chain is bound to one server directory; HA
  replicas read the primary's state, and multi-writer chains are out of scope
  here.
- **Action catalogue completeness is now test-pinned**: every CONFIG-class
  `ROUTE_TABLE` audit name must exist in `ACTION_CATALOG`
  (`test_config_audit_names_are_in_the_action_catalog`); the train once
  shipped 14 names whose events `AuditLog.append` silently refused
  (logged CRITICAL, evidence missing — fixed t_52940d6f). The `ssh_*`,
  `funnel_*`, `acme_*` and `lock_*` families remain pre-registered per
  the R5 §7.7 table (verbatim names) and the R2.6 lock family; R5
  explicitly declines session-level audit (issuance-time is the
  accountable gate). The P5 API credential plane is audited on its own
  chain (`api_audit.jsonl`) by design and is excluded from the main-chain
  pin.
