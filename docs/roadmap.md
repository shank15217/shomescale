# Roadmap: Tailscale-parity staging

- **Status:** Draft (skeleton) · **Owner:** operator + programmerpaul
- **Last verified at:** `main@de20b84` (2026-12-20)
- **Update trigger:** any stage merge, any ADR status change, any branch created/abandoned
- **Supersedes:** `ROADMAP.md` (kept until P2 of `docs/README.md` §4, then replaced by this file)

This file is the *status* view. The *why* lives in `docs/adr/`; the detailed design lives in
`docs/design/networking-design.md`; the evidence for today's status is
`docs/audit/2026-12-20-baseline-audit.md`.

## 1. Where we are

| | |
|---|---|
| Merged baseline | `de20b84` — 81 tests pass in ~29 s, CI green (py3.9–3.13 + ruff/mypy), **no security features** |
| Unmerged work | 9 branches, 102–218 collected tests each (see §3) |
| Hard gate | **S0** — no parity feature merges before the control plane authenticates callers and identity is enforced on the wire (ADR-0001) |
| Missing | S3 exit node and S5 relay have **no branch** |

## 2. Stages

Status: `Design` (text only) · `In branch` (implemented, unmerged) · `Merged` · `Blocked (Q#)`

| Stage | Goal | Status | Branch / card | Tests collected | Gate (must be proven) | ADR |
|---|---|---|---|---|---|---|
| **S0** | Authenticated control plane, on-wire identity, client-held keys, real revocation | **In branch** | `sec/coord-auth-t_4ccdc1b6` `t_4ccdc1b6`; `feat/revocation-e2e-t_33124c08` `t_33124c08`; `qa/peer-validation-tests` `t_6e265d11`; aggregator `integration/security-train` | 112 / 102 / +22-red / 100 | anonymous `get_keys`/`get_peers` ⇒ 401; ACL applied without a client-supplied name; keys never leave the node; revoked peer cannot fetch keys and is not rotated back in | 0002 |
| **S1** | Route manager, feature flags, `shomescale-net` snapshot/restore, diag | **In branch** | `feat/s1-route-manager-t_6236478a` `t_6236478a` | 139 | one-pass convergence; snapshot/restore byte-identical; **no behaviour change with flags off** | 0003, 0009 |
| **S2** | Subnet routing: advertise → approve → `AllowedIPs` closure, router-side ACL, MSS clamp, `mode=nat\|route` | **In branch, blocked (Q1)** | `feat/s2-subnet-routing-t_2d878af3` `t_2d878af3` | 218 | reachability + router-side enforcement + antispoof + MTU in netns; rollback ≤ 60 s | 0004 |
| **S3** | Exit node: `wg-exit0`, control-path bypass, rp_filter, kill switch, v6/DNS policy, armed revert | **Design, blocked (Q2)** | *no card yet* | — | control path survives; kill switch holds; leak tests green (v4/v6/DNS) | 0005 |
| **S4** | NAT traversal: observed endpoints, STUN classifier, path state machine, `report_path` | **In branch** | `feat/s4-nat-traversal-t_73ceb5df` `t_73ceb5df` | 189 | EIM direct path proven; EDM/ symmetric falls back without flapping; 1 h soak clean | 0006 |
| **S5** | Relay: UDP port-demux (v1), DERP-style TCP/443 (v2), tokens/quotas, ≥2 relays | **Design, blocked (S4 telemetry)** | *no card yet* | — | relayed session survives direct-path DROP; token + quota refusals; selection driven by path state | 0007 |
| **S6** | HA: Postgres store, `ip_leases`, epochs, stateless API, client failover, DNS materialisation | **In branch, blocked (Q3)** | `feat/ha-epochs-leases-t_2c659c24` `t_2c659c24` (adds `docs/HA-OPERATIONS.md`) | 112 | 100 registrations ⇒ no duplicate IPs; leader kill ⇒ < 30 s, no epoch regression | 0008 |

Counts are `pytest --collect-only -q` on each branch at the audit date. **Collected ≠ passing**;
per-branch pass status must be quoted from the card, not from this table (audit §5).

## 3. Cross-cutting work that is not a stage

| Item | Where | Why it blocks the roadmap |
|---|---|---|
| Test tiers L0–L4 + netns job in CI | ADR-0010 | every stage gate in §2 is a kernel behaviour; today's suite cannot see it |
| Doc structure + one home per fact | `docs/README.md` | README currently claims two protections the code does not have; that must not survive the S0 merge |
| Deployment/ops packaging (I-1…I-12) | `docs/design/deployment-operations.md` §14, card `t_a18d5608` | per-node rollout needs units, flags (`--state-dir`, `--config`), health gate; none exist |
| Control-plane auth (I-6) & committed-key purge (I-11) | same §12/§14 | release gate; the key is in git history at `22a2eb9` and still live on the server host (audit §3.4 D3) |
| Git hygiene / peer validation regressions | `t_6e265d11` | 22 known-red defects at baseline become L3 regressions |

## 4. Blocking operator rulings

| # | Question | Blocks | Default if unanswered |
|---|---|---|---|
| Q1 | Subnet routing mode default: NAT or routed (`option:121`) | S2 → Accepted; ADR-0004 | stay in branch; no "supported LAN access" claim |
| Q2 | May the directory server be an exit node? | S3 card creation; ADR-0005 | assume **no** (design recommendation) |
| Q3 | Mesh size target `/24` (implemented) or `/10` (HTML claim) | S6 schema; ADR-0008 | stay `/24`, fix the HTML |
| Q4 | IPv6-first before NAT traversal, if the deployment has v6 | S4 ordering; ADR-0001/0006 | keep S4 as designed |
| Q5 | Canonical directory-server host (README says Rocky `.141`, Hetzner, and the design says orange-pi01) | `docs/topology.md`; S0 firewall assumptions | none — this one must be answered before calling anything "supported" |

**Recommended answers, options, costs and the exact change list for all five:** `decisions/2026-12-20-operator-rulings.md`
(decision memo, signature block in §6). Nothing in §2 moves to `Accepted` until §6 is signed.

## 5. Documentation obligations per stage (do not defer)

| Stage | Docs that must change in the same PR |
|---|---|
| S0 | README Features/Protocol (ACL, revocation, auth claims flipped); `docs/adr/0002` → Accepted; `docs/reference/protocol.md` created; `docs/design/threat-model.md` committed |
| S1 | `docs/reference/cli.md` (`shomescale-net`); `docs/operations/upgrade-rollback.md`; `docs/adr/0003`, `0009` → Accepted |
| S2 | README "subnet routing" + `docs/topology.md` (Q1 decision); approval runbook; `docs/adr/0004` → Accepted |
| S3 | README warning about what an exit node can see; leak-policy doc; `docs/adr/0005` → Accepted |
| S4 | README honest wording ("observed endpoints, not STUN punching"); path-state reference; `docs/adr/0006` → Accepted |
| S5 | Threat-model relay entry; `docs/adr/0007` → Accepted |
| S6 | `docs/operations/backup-restore.md` rewritten for Postgres; `docs/HA-OPERATIONS.md` integrated; `docs/adr/0008` → Accepted |
| any | `docs/testing.md` count regenerated; ROADMAP line for the stage updated; no count typed by hand |

## 6. Non-goals (stated so they stop being implied)

- Userspace WireGuard in v1 (design §10 Q3) — revisit after S4 telemetry.
- UPnP / NAT-PMP (ADR-0006 option C).
- Per-host ACLs inside an advertised subnet (design §4.4.5; ADR-0004 open question).
- IPv6-first traversal until Q4 is answered.
- Birthday-paradox / key-rotation attacks as a v1 concern (design §4.4.5).
