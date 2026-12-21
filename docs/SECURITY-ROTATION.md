# Security rotation record — WG-2026-001

## What leaked
| Field | Value |
|---|---|
| Secret | WireGuard **private** key, interface `pi-cluster01-wg` (100.64.0.1, 100.64.0.0/24 lab mesh) |
| Key fingerprint | sha256(raw 32 bytes) = `070e21a51672b10bcba99ba1f8eb112402bf176dd0538738ed307e3a8a428dc3` |
| First leaked in | `22a2eb9` (initial commit, 2026-04-10) via tracked `wg0.conf` (`PrivateKey = …`) **and** `config.json` (`privkey`) |
| Removed from tree | `d3f0296` (v2 refactor). No tip of any branch contains the key today. |
| Affected blobs | `3950b38da0f7ba1a00d2999114ac5b4283aba084` (`wg0.conf`), `450e0eefef209708760943dc46b2115f6125f0c2` (`config.json`) — both reachable only via `22a2eb9` |
| Reach | **all 38 local/remote refs** descend from `22a2eb9`, incl. `origin/main`. A full-history fetch of any branch recovers the key. |
| Working-tree copies | untracked `config.json` / `wg0.conf` in the dev checkout (same key) — neutralized 2026-12-21 |

## Live-usage check (2026-12-21)
`wg show` empty and zero file copies of the key on 192.168.35.211/.212/.213 and the
gateway host; every `peers.json` entry has `online:false` with `last_hello` ≈ 2025-09.
The v1 mesh was already decommissioned, so **no active tunnel depends on the key**.

## Rotation performed (2026-12-21, task t_73a31da5)
1. Old key declared **revoked / retired** — must never be reused, even though no
   interface was live at discovery time.
2. Fresh keypair minted with `wg genkey` on the gateway; **private key stored
   outside any repo checkout** at `/root/.shomescale/pi-cluster01-wg.key` (0600).
   The new key was never written into the repo, into git, or into this record.
3. Untracked `config.json` / `wg0.conf` in `/root/shomescale` rewritten to remove
   the old private key (placeholder references the external key file).
4. Gate added so it cannot silently happen again:
   `scripts/secret_scan.py` + `tests/test_secret_hygiene.py` + CI `secret-scan`
   job. R4 gate G1 is satisfied for *new* keys; the *historical* copy still needs
   the rewrite below.

## Residual exposures (outside repo scope, flagged to operator)
- `~/.hermes/sessions/*.json` transcripts from 2026-04 contain the key string
  (they echoed the config during original development). Rotating kills its value;
  pruning those transcripts is an operator hygiene decision.
- Any clone/fork/backup taken before this record — see
  `SECRET-HISTORY-REMEDIATION.md` for the blast radius.

## Approval gate (NOT yet exercised)
History rewrite is **pending explicit operator approval**. See
`docs/SECRET-HISTORY-REMEDIATION.md`. Nothing in this change rewrites or
force-pushes shared history.
