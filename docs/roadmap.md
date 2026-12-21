# Roadmap: Tailscale-parity staging

- **Status:** Living · **Owner:** operator + programmerpaul (stages), longtermlarry (this file)
- **Last verified at:** `main@de20b84` (2026-12-21)
- **Update trigger:** any stage merge, any ADR status change, any branch created/abandoned, any card moves wave
- **Supersedes:** `ROADMAP.md` at the repo root, which still describes `main` only and cannot see any branch.
  The root file is kept as the front door until the P2 phase of `docs/README.md` §4; from now on **this** file
  is the status of record and the root file links here.

This file is the *status* view. The *why* lives in `docs/adr/`; the *map* (which doc is worth what, which cards
implement which capability, where the documents disagree) lives in `docs/design/parity-index.md`; the
*evidence* for today's status is `docs/audit/2026-12-20-baseline-audit.md` and the frozen plan is
`docs/design/r4-parity-roadmap.md`. Test counts are in `docs/testing.md` and are never repeated here.

## 1. Where we are

| | |
|---|---|
| Merged baseline | `main@de20b84` — **81 tests pass** in ~29 s (`pytest tests/ -q`); CI green on py3.9–3.13 + ruff/mypy; **no security features** |
| Unmerged work | **13 branches carrying commits**, 100–218 tests collected each (§3). None is an ancestor of `main`. |
| Placeholder branches | `feat/dns-correctness-t_9aad7f2f` and `feat/s5-0-relay-dataplane` point at `de20b84` — created, no commits yet |
| Hard gate | **S0** — no parity feature merges before the control plane authenticates callers and identity is enforced on the wire (ADR-0001) |
| Integration order | **Integration-first** (ADR-0011): security train, then network train. Every new card bases on the network train. |
| Board | 69 cards: 36 todo, 1 ready, 8 running, 4 blocked, 20 done (**50 open**) |
| Security gates | 4 of 10 red on `main` (G1, G3, G4, G5); G10 red on the train — full register in `docs/design/parity-index.md` §5 |
| Rulings | Q1–Q5 memo written but **unsigned** (`docs/decisions/2026-12-20-operator-rulings.md` §6) |

Two facts are worth stating plainly because they drive everything else:

1. **`main` contains none of the work.** Seven feature/train heads were checked with
   `git merge-base --is-ancestor` — not one is in `main`. The board says several cards are `done`; their commits
   are not shipped. Parity is therefore scored against `main`, and branch-only capability counts as
   *partial (branch)*, not delivered (parity index §3).
2. **`server.py` is touched by all six feature branches.** Integration is the critical path, not a formality.
   `shomescale_dns.py` is untouched by all of them, which is why the DNS card (P1, `t_9aad7f2f`) is the single
   card allowed to start off `main`.

## 2. Stages

Status: `Design` (text only) · `In branch` (implemented, unmerged) · `Merged` · `Blocked (Q#)` / `Blocked (card)`

Collected test counts are in `docs/testing.md` §3 and are not repeated here (one fact, one home). Write
"see `docs/testing.md`" rather than a number.

| Stage | Goal | Status | Branch / card | Gate (must be proven) | ADR |
|---|---|---|---|---|---|
| **S0** | Authenticated control plane, on-wire identity, client-held keys, real revocation, no key escrow | **In branch**, mid-merge | `sec/coord-auth-t_4ccdc1b6` `t_4ccdc1b6`; `feat/revocation-e2e-t_33124c08` `t_33124c08`; `peer-identity-acl` + `qa/peer-validation-tests` `t_6e265d11`; aggregator `integration/security-train` `t_80745a8a` | anonymous `get_keys`/`get_peers` ⇒ 401; ACL applied without a client-supplied name; keys never leave the node; revoked peer cannot fetch keys and is not rotated back in | 0002 |
| **S1** | Route manager, feature flags, `shomescale-net` snapshot/restore, diag | **In branch** | `feat/s1-route-manager-t_6236478a` `t_6236478a` | one-pass convergence; snapshot/restore byte-identical; **no behaviour change with flags off** | 0003, 0009 |
| **S2** | Subnet routing: advertise → approve → `AllowedIPs` closure, router-side ACL, MSS clamp, `mode=nat\|route` | **In branch, blocked** | `feat/s2-subnet-routing-t_2d878af3` `t_2d878af3`; follow-on `t_a40a8466` (S2b: identical-prefix HA routers) | reachability + router-side enforcement + antispoof + MTU in netns; rollback ≤ 60 s | 0004 |
| **S3** | Exit node: `wg-exit0`, control-path bypass, `rp_filter`, kill switch, v6/DNS policy, armed revert | **Design, carded, not started** | `t_5a7db662` (**exists** — the earlier "no card yet" was wrong; drift D10) | control path survives; kill switch holds; leak tests green (v4/v6/DNS) | 0005 |
| **S4** | NAT traversal: observed endpoints, STUN classifier, path state machine, `report_path` | **In branch, blocked** | `feat/s4-nat-traversal-t_73ceb5df` `t_73ceb5df`; follow-ons `t_64ade272` (S4b ladder), `t_1cbfe699` (S4c netcheck/PCP) | EIM direct path proven; symmetric/EDM falls back without flapping; 1 h soak clean | 0006 |
| **S5** | Relay: UDP port-demux (v1), DERP-shaped framing (v2), tokens/quotas, ≥2 relays | **Framing decision in flight, carded** | decision `t_429aca04` (S5-0, running); `t_8cf58e0d` (S5a relay map + framed protocol); `t_9c063ef1` (S5 relay, gated on both) — branch `feat/s5-0-relay-dataplane` is empty | relayed session survives a direct-path DROP; token + quota refusals; selection driven by path state | 0007 |
| **S6** | HA: Postgres store, `ip_leases`, epochs, stateless API, client failover, DNS materialisation | **In branch, blocked** | `feat/ha-epochs-leases-t_2c659c24` `t_2c659c24` (adds `docs/HA-OPERATIONS.md`); follow-on `t_ee7697a8` (S6b single-writer + resumable netmap) | 100 registrations ⇒ no duplicate IPs; leader kill ⇒ < 30 s, no epoch regression | 0008 |

**S3 and S5 now have cards.** ADR-0005's "no card yet" and ADR-0007's "no card yet" were corrected in this
branch's ADR index; see `docs/design/parity-index.md` §9 D10.

### Product-plane and hardening work outside the S-stages

Not in the S sequence but tracked on the same board — these close the parity gaps that are not dataplane
features. Full mapping: parity index §3 and §7.

| Work | Cards | ADR |
|---|---|---|
| DNS correctness → policy → resolver adapters → stub resolver | `t_9aad7f2f` (P1), `t_e5c44446` (P2), `t_58bbde0e` (P3), `t_d5c2e80d` (P4) | 0014 |
| Control-plane API + scoped credentials, console, observability | `t_ea0fe4c0` (P5), `t_974540ab` (P6), `t_f56901cb` (P7), `t_45b8bd65` (P8) | 0012, 0013 |
| Packaging, lifecycle, upgrade, restore | `t_afa9df49` (P9) | — |
| Identity substrate beyond S0 | `t_171dcd62` (TLS), `t_275ba4fc` (key hierarchy v2), `t_4f29e7d0` (policy v3), `t_5d275094` (enrollment), `t_2e23ad0f` (expiry/rotation), `t_44f8f284` (audit chain) | 0002, 0012 |
| Unmerged security/hardening work that is in **no** train | `fix/dashboard-security` `5bae8f3` (`t_06a69027`); `harden/resources-acl-dns-t_b3cd4fe1` `b229bb7` (`t_b3cd4fe1`) | 0011 (open questions) |

`fix/dashboard-security` matters more than its size: it is the fix for the dashboard binding `0.0.0.0:8080`, and
because it is in neither train, gate **G4 is still red on `main`** even though its card is marked done.

## 3. Waves (execution order)

Waves are the merge order from R4 §6, adjusted so every card sits in the wave its capability belongs to. The
per-card table with statuses is `docs/design/parity-index.md` §7 — that is the one to read when you want
"what can I pick up next". This is only the shape.

| Wave | Theme | Exits when |
|---|---|---|
| **W0** | Integration + leaked key | security train green; key rotated and purged from history; G1 and G10 pass |
| **W1** | Identity substrate + DNS answer correctness | anonymous access impossible; audit chain verifies; P1's DNS answers conform to the wire |
| **W2** | Policy and enrollment | policy v3 compiles per node; auth keys / tags / approval exist |
| **W3** | API + DNS policy + resolver adapters | `/api/v1` with scoped credentials; device DNS preferences honoured |
| **W4** | Network features (S2–S6, relay, ladder) | each stage gate proven in netns, not in unit tests |
| **W5** | Operator surface (console, metrics, stub resolver, packaging) | an operator can upgrade and roll back without a runbook in their head |
| **W6** | Optional / deferred by ruling (lock, Serve, SSH certs, public ingress, flow visibility) | scope ruled, or cancelled by ADR-0012 |

Two ordering constraints are not obvious and should not be reversed:

- **P3 (resolver adapters) cannot precede P1 (DNS answers).** Ship adapters before the answers are correct and
  every node picks up a wrong resolver automatically. That edge exists on the board (`t_9aad7f2f → t_58bbde0e`).
- **S5 cannot precede its framing decision.** `t_429aca04` decides whether the relay is a UDP port-demux over
  kernel WireGuard or a userspace DERP-shaped path; the relay map (`t_8cf58e0d`) and implementation
  (`t_9c063ef1`) both depend on it.

## 4. Blocking operator rulings

| # | Question | Blocks | Default if unanswered |
|---|---|---|---|
| Q1 | Subnet routing mode default: NAT or routed (`option:121`) | S2 → Accepted; ADR-0004 | stay in branch; no "supported LAN access" claim |
| Q2 | May the directory server be an exit node? | S3 implementation; ADR-0005 | assume **no** (design recommendation) |
| Q3 | Mesh size target `/24` (implemented) or `/10` (HTML claim) | S6 schema; ADR-0008, ADR-0014 | stay `/24`; the HTML is corrected in this branch rather than the mesh widened |
| Q4 | IPv6-first before NAT traversal, if the deployment has v6 | S4 ordering; ADR-0001/0006 | keep S4 as designed |
| Q5 | Canonical directory-server host (README says Rocky `.141` and Hetzner; the design says orange-pi01) | `docs/topology.md`; S0 firewall assumptions | none — this one must be answered before calling anything "supported" |
| Q‑R5.1 | Is any public inbound exposure acceptable? | `t_88c5feb9` (implement or cancel) | no — Serve-only |

**Options, costs and the exact change list for Q1–Q5:** `docs/decisions/2026-12-20-operator-rulings.md`
(signature block in §6). **The memo is unsigned** — nothing in §2 may move to `Accepted` until §6 is signed,
and every "recommended" answer above is a recommendation, not a ruling.

## 5. Documentation obligations per stage (do not defer)

| Stage | Docs that must change in the same PR |
|---|---|
| S0 | README Features/Protocol (ACL, revocation, auth claims flipped); `docs/adr/0002` → Accepted; `docs/reference/protocol.md` created; `docs/design/threat-model.md` committed |
| S1 | `docs/reference/cli.md` (`shomescale-net`); `docs/operations/upgrade-rollback.md`; `docs/adr/0003`, `0009` → Accepted |
| S2 | README "subnet routing" + `docs/topology.md` (needs Q1 and Q5); approval runbook; `docs/adr/0004` → Accepted |
| S3 | README warning about what an exit node can see; leak-policy doc; `docs/adr/0005` → Accepted |
| S4 | README honest wording ("observed endpoints, not STUN punching"); path-state reference; `docs/adr/0006` → Accepted |
| S5 | Threat-model relay entry; `docs/adr/0007` → Accepted |
| S6 | `docs/operations/backup-restore.md` rewritten for Postgres; `docs/HA-OPERATIONS.md` integrated into `docs/operations/` (it will land at `docs/` root and collide — drift D12); `docs/adr/0008` → Accepted |
| any | `docs/testing.md` counts regenerated; this file's stage row updated; no count typed by hand |

## 6. Non-goals (stated so they stop being implied)

- Userspace WireGuard in v1 (design §10 Q3) — revisit after S4 telemetry.
- UPnP / NAT-PMP (ADR-0006 option C).
- Per-host ACLs inside an advertised subnet (design §4.4.5; ADR-0004 open question).
- IPv6-first traversal until Q4 is answered.
- Birthday-paradox / key-rotation attacks as a v1 concern (design §4.4.5).
- **Taildrop** — out of scope because the vendor feature is *currently in alpha* and bypasses ACLs by design,
  not because of effort (ADR-0012; observed on the vendor page validated 2026-01-05).
