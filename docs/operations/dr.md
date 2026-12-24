# shomescale control-plane DR runbook (R6.10b, gate G16)

HA (docs/HA-OPERATIONS.md) keeps one writer **up**; this runbook is about
**restoring** the control plane after the state directory is lost,
corrupted, or must move to another host. HA is not DR: a standby shares
the same files — a corrupt store or a deleted state dir takes both down.

Gate **G16** (enforced by `tests/test_dr_backup.py`): a restored control
plane must (1) verify its hash-chained audit log, (2) never move the
config epoch backwards, and (3) reproduce the pre-backup netmap exactly.
Any failing check aborts the restore **before** the live store is
touched; the live store is byte-for-byte unchanged after a refusal.

## What a backup contains

`shomescale-admin backup` sweeps the server state directory
(`$SHOMESCALE_STATE_DIR`, default `/var/lib/shomescale`) into one tar
bundle, every member 0600:

| Captured | Why it is the control plane |
|---|---|
| `peers.json` + `peers.json.epoch` + `peers.json.seq.json` | the netmap + the two monotonic counters (policy epoch, netmap seq) |
| `ca.key.json` / `ca.crt`, `ca_ssh.key.json` / `ca_ssh.crt` | node-certificate and SSH-certificate CA seeds (0600) |
| `server_identity.json` | broker/tailnet signing key |
| `devices.json`, `keys.json`, `settings.json` | device records, enrollment auth keys, approval setting |
| `keystore.json` / `pubkeys.json` | key generations + revocation flags (and the v1 escrow quarantine, if any) |
| `lock.json` | Tailnet Lock AUM relay (opaque carrier) |
| `audit.jsonl` + `audit-archive.jsonl` + `audit.anchor.json` + `audit.checkpoints.jsonl` + `audit.key` | the hash-chained audit evidence + truncation proofs |
| `dns_policy` / `dns_audit` sidecars, `acls.json`, `policy-events.jsonl`, `lifecycle-events.jsonl`, route state | policy documents + counters (policy version rides in the manifest) |

**Deliberately NOT captured:** `peers.json.lease` (a stale writer lease
would boot the restored store STANDBY), `.bakN` rotations, `.tmp-*`,
`*.pid`. The restored store acquires its own lease and rebuilds
rotations.

**Mesh allocator state** needs no separate capture: allocation is a pure
function of `peers.json` (allocated IPs), the validated pool derived
from `shared.INTERNAL_NETWORK`, and the ADR-0014 reserved register — all
inside the bundle.

## Backup procedure

```sh
systemctl stop shomescale-server        # quiesced state = simplest L0 path
shomescale-admin backup                 # default: <state-dir>-backups/<utc>.tar
systemctl start shomescale-server
chmod 0600 <bundle>                     # the CLI already does this
```

- The bundle **is a secret**: CA private seeds, the broker key, escrow.
  Move it to offline secret storage (encrypted media / a secrets
  manager) the same shift. `*.shomescale-backup.tar` is gitignored —
  **never commit a bundle, never open a support ticket with one
  attached.**
- Backup refuses to run against an audit chain that does not verify —
  that is an incident, not a backup: investigate first
  (`server audit-verify` / `shomescale-admin` diagnostics).
- Frequency: the control plane changes are sparse (enrollments,
  rotations, revocations, policy edits). Nightly + **immediately after
  every revocation or lock publication** is the standing rule: those
  are the events a stale restore would silently undo.
- Live backup without stopping the server is acceptable as a best
  effort (files are written atomically, so each file is intact; a
  cross-file snapshot is not atomic). Prefer the quiesced path; take
  the live one only between quiesced backups.

## Restore procedure (lost host / corrupted state)

```sh
# 1. provision the DR host: same repo/version, NO server process yet
install -d -m 0700 /var/lib/shomescale

# 2. restore (refuses on tamper, broken chain, or stale epoch)
shomescale-admin restore --bundle /secure/dr-2026-12-23.tar
#    exit 0 = restored; exit 2 = REFUSED, live store untouched

# 3. verify BEFORE serving (G16 report values):
#    policy_epoch / netmap_seq / audit head printed by the CLI

# 4. first boot
systemctl start shomescale-server
journalctl -u shomescale-server -b | grep -i 'audit chain\|STANDBY'
shomescale state ...   # or dashboard: netmap matches the pre-DR view
```

Post-restore checks (the printed report pins them):

1. `audit_head` equals the head recorded at backup time (printed).
2. `policy_epoch` / `netmap_seq` equal the backup's counters.
3. `get_peers` on the DR host shows exactly the pre-backup membership;
   revoked peers are still revoked (revocation flags live in
   `pubkeys.json`, inside the bundle).
4. If the old front could have written anything after the backup, do
   NOT restore onto its live directory: the epoch guard will refuse a
   stale bundle (that refusal is correct — take a fresh backup of the
   live state first, then decide).

### Restore onto a still-populated directory

Allowed only when the bundle is **not older** than the live counters.
Any live file not present in the bundle is moved to a sibling
`<state-dir>.pre-restore-<utc>/` quarantine, never deleted.

## Failure modes and what G16 does about them

| Attack / accident | Gate behaviour |
|---|---|
| Bundle file edited (any file) | sha256 vs manifest → `RESTORE REFUSED`, live untouched |
| Audit event edited or removed | chain verify fails → refused |
| Audit chain rebuilt "valid" with different events | head ≠ manifest-recorded head (and checkpoint MACs won't line up) → refused |
| Bundle older than the live plane | `STALE: policy_epoch/netmap_seq …` → refused (no resurrected revoked peers) |
| Bundle chain behind/forking a live chain | evidence-truncation/fork check → refused |
| Backup of a corrupted state dir | `create_backup` refuses up-front |
| Interrupted restore | per-file `os.replace` + pre-install verification; a refusal never installs |

## Drills and lifecycle

- Quarterly **restore drill** into a scratch container: restore the
  latest bundle, boot the server, diff the netmap and audit head
  against the manifest (`shomescale-admin restore --json`). A backup
  that has never been restored is a rumor.
- Retention: keep the latest 7 daily + 4 weekly bundles off-site;
  destroy superseded bundles containing the CA seed when they age out.
- CA seed rotation is NOT part of DR: a restored CA continues to
  validate already-issued node certificates; if the CA seed is
  suspected leaked, treat it as a CA-rotation incident
  (docs/KEY-LIFECYCLE.md), not a restore.

## Known gaps (honest)

- **Postgres HA backend**: the file sweep captures the JSON backend.
  For `--backend pg`, pair every bundle with
  `pg_dump -Fc shomescale > dr-<utc>.dump` on the coordinator, restore
  with `pg_restore --clean --no-owner`; the sidecar files (audit chain,
  CA keys) still come from the bundle. G16 currently covers the JSON
  backend (see `tests/test_dr_backup.py`).
- **TPM-sealed state** (`--encrypt-state`): the bundle carries the
  sealed envelope, which unseals only on the same TPM. Cross-host DR on
  sealed state needs plaintext state or a re-seal step on the DR host.
- Audit chain events emitted **after** the last backup are, by
  definition, outside the restored chain — the runbook's "restore onto
  a live directory" rule is what prevents laundering that gap.
