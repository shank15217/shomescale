# Parity design index

- **Status:** Living · **Owner:** longtermlarry (docs/ADR) · **Reports this:** `main@de20b84`
- **Last verified:** 2026-12-21 (UTC) — board snapshot and every count below were regenerated then
- **Update trigger:** a design doc is added/frozen; an ADR changes status; a wave or card moves; a gate
  is proven or waived. Never on the strength of a tape.

This is the **map** of the Tailscale-parity work: which design documents exist and what they are worth,
where the parity score comes from, which decisions are made and which are not, which gates block a merge,
which cards implement each capability, and where the documents and the cards currently disagree.

It is not a status report (`docs/roadmap.md`), not a decision (`docs/adr/`), and not a design (the frozen
files under `docs/design/`). It links all four.

---

## 1. The four-document contract

| Class | File(s) | Answers | Update trigger |
|---|---|---|---|
| **Index** | `docs/design/parity-index.md` (this file) | "what exists, what is scored how, who owns what, what disagrees" | a doc/card/gate changes |
| **Decisions** | `docs/adr/0001…0014` | "why this way, what was rejected, what would reverse it" | a decision changes (new ADR) |
| **Status** | `docs/roadmap.md` | "what is done, in branch, blocked, next" | any stage/branch/board change |
| **Intent, frozen** | `docs/design/*.md`, `docs/audit/*.md` | "what we believed at commit X" | never edited; superseded by a new file |

One fact, one home. If a number appears in two documents, one of them is a link.

---

## 2. Document inventory (what we have, and what it is worth)

| Document | Where | Card | Author | Date | Baseline | State |
|---|---|---|---|---|---|---|
| Networking design (880 lines) | kanban attachment `t_05848605` → `docs/design/networking-design.md` (P1 copy pending) | `t_05848605` | researchkat | 2026-12-18 | `e5a0e17` | frozen design; the technical backbone of S1–S6 |
| Deployment & operations design (276 lines) | kanban attachment `t_a18d5608` → `docs/design/deployment-operations.md` (P1 copy pending) | `t_a18d5608` | programmerpaul | 2026-12-18 | `e5a0e17` | frozen design; source of the leaked-key finding and I-1…I-12 |
| R1 — control plane, NAT, relay, HA research | kanban attachment `t_95a4c2c0` | `t_95a4c2c0` | researchkat | 2026-12-21 | — | research, 28 sources |
| R2 — identity, ACL, lock, SSH, ingress | kanban attachment `t_31943e6b` | `t_31943e6b` | researchkat | 2026-12-20 | — | research, 23 sources |
| R3 — product plane (DNS, API, packaging) | `~/.hermes/profiles/researchkat/artifacts/shomescale-r3-product-plane.md` | `t_1a6d9a93` | researchkat | 2026-12-20 | — | research, 26 sources |
| R4 — parity roadmap (487 lines) | **`docs/design/r4-parity-roadmap.md`** (body sha256 verified) | `t_3d584283` | researchkat | 2026-12-21 | `de20b84` | frozen plan; 68-row matrix, 6 waves, 10 gates |
| R5 — SSH certificates + public ingress (528 lines) | kanban attachment `t_ee6bcc08`, sha256 `fbeb496f…efed` | `t_ee6bcc08` | researchkat | 2026-12-21 | — | research + design, 23 sources |
| Threat model | `docs/THREAT_MODEL.md` on `integration/security-train` — **staged, uncommitted** | `t_4ccdc1b6` | programmerpaul | — | — | not in any commit; not readable from a clone |
| HA operations | `docs/HA-OPERATIONS.md` on `feat/ha-epochs-leases-t_2c659c24` | `t_2c659c24` | programmerpaul | — | — | committed on an unmerged branch; collides with `docs/operations/ha.md` when S6 lands |
| Baseline audit (313 lines) | `docs/audit/2026-12-20-baseline-audit.md` | `t_a5d7e3d0` | longtermlarry | 2026-12-20 | `de20b84` | frozen audit; 18 README + 13 HTML/ROADMAP + 11 + 6 design claims, 4 probes |
| Operator decision memo (317 lines) | `docs/decisions/2026-12-20-operator-rulings.md` | `t_a406b54c` | longtermlarry | 2026-12-20 | `de20b84` | **unsigned** (§6 checkboxes empty) |

**What is missing from the repo on purpose:** the two design attachments and the R1/R2/R5 research live on
the board, not in the tree; the P1 copy job in `docs/README.md` §4 is the fix and it has not run. R4 is the
first one copied (this branch), because the plan it contains is what the board is built on and a reader of
the repo could not otherwise see it.

**Dead pointer, fixed here:** `t_6fc75154` and `t_88c5feb9` bodies cite
`/root/.hermes/kanban/workspaces/t_ee6bcc08/shomescale-r5-ssh-certs-and-public-ingress.md`. That workspace
was scratch and has been cleaned; the durable copy is the attachment named above.

---

## 3. The parity matrix: 68 rows, and a correction to the published total

The matrix is R4 §2 (frozen, in this repo). **Scoring rule:** `implemented` = works on `main@de20b84`;
`partial (branch)` = coded on an unmerged branch and therefore **not shipped**; `bug` = exists and is
wrong; `missing` = no code; `out of scope` = a decision (ADR-0012) with a substitute.

R4 §2's summary line claims "54 rows" and gives per-verdict counts. Parsing §2's own tables gives **68
rows** (`C1–C9`, `D1–D13`, `I1–I17`, `N1–N14`, `O1–O15`, all contiguous). Re-derived tallies:

| Verdict | R4 §2 states | Re-derived from §2's rows |
|---|---|---|
| implemented | 2 | **3** (`C1`, `D1`, `N1`) |
| partial · shippable | 3 | **7** |
| partial (branch, unmerged) | 12 | **7** |
| bug | 5 | **8** |
| missing | 21 | **34** |
| out of scope | 11 | **8** |
| `[unverified]` | — | **1** (`D13` — direct-path success rate) |
| **total** | **54** | **68** |

**Which numbers to use:** the row-level verdicts (the plan used those), and 68 as the total. The row
verdicts were also scored against a branch set that has since grown by three branches (ADR-0011 §Context),
so "7 branch-only" is a floor, not a current figure. Re-score after the trains merge; nothing in the plan
depends on the tally, everything depends on the rows.

**Row group → decision → cards** (the mapping that makes the matrix actionable):

| Matrix rows | Plane | ADR | Cards |
|---|---|---|---|
| `C1–C9` | control plane (datapath, netmap, key hierarchy, leases, availability) | 0001, 0002, 0003, 0008, 0011 | `t_80745a8a`, `t_40ef4db5`, `t_275ba4fc`, `t_ee7697a8` |
| `D1–D13` | data plane (routes, subnet, exit, NAT, relay, ladder) | 0003, 0004, 0005, 0006, 0007 | `t_6236478a`, `t_2d878af3`, `t_a40a8466`, `t_5a7db662`, `t_73ceb5df`, `t_64ade272`, `t_1cbfe699`, `t_8cf58e0d`, `t_9c063ef1` |
| `I1–I17` | identity, policy, ingress | 0002, 0012 | `t_4ccdc1b6`, `t_182adb95`, `t_171dcd62`, `t_275ba4fc`, `t_4f29e7d0`, `t_5d275094`, `t_2e23ad0f`, `t_44f8f284`, `t_6fc75154` |
| `N1–N14` | DNS | 0014 | `t_9aad7f2f` (P1), `t_e5c44446` (P2), `t_58bbde0e` (P3), `t_d5c2e80d` (P4) |
| `O1–O15` | API, console, observability, packaging | 0012, 0013 | `t_ea0fe4c0` (P5), `t_974540ab` (P6), `t_f56901cb` (P7), `t_45b8bd65` (P8), `t_afa9df49` (P9) |

---

## 4. Decision register

Full text and rejected alternatives: `docs/adr/`. Two Accepted, twelve Proposed as of 2026-12-21.

| ADR | Decision (short) | Status | The assumption that moves it |
|---|---|---|---|
| 0001 | Dependency-ordered S0→S6 with S0 as a hard gate | Proposed | that no feature is worth shipping on an unauthenticated, key-escrowing control plane |
| 0002 | X25519 proof-of-possession + per-node tokens; retire escrow | Proposed | that one release of dual-accept is enough for ten nodes |
| 0003 | One route manager owns the dataplane | Proposed | that diffs can be reconciled without a route protocol marker |
| 0004 | Subnet routing: advertise → approve; ACL at the router | Proposed (Q1) | the NAT-vs-routed default |
| 0005 | Exit node on its own interface, kill switch, armed revert | Proposed (Q2) | whether the server may ever be the exit |
| 0006 | NAT traversal by observed endpoints; STUN classifies only | Proposed (Q4) | that kernel WG's socket is unavailable, so no true hole punching |
| 0007 | Relay: UDP port-demux first, DERP-shaped framing later | Proposed | the S5-0 framing decision `t_429aca04` |
| 0008 | HA: Postgres store, IP leases, monotonic epochs | Proposed (Q3) | pool size and whether Postgres is the right size for 10 Pis |
| 0009 | Feature flags default off; armed revert on every mutation | Proposed | that a 180 s revert window is long enough to prove reachability |
| 0010 | L0–L3 ladder; no dataplane claim without a netns test | Proposed | that L1 can run in CI or on the lab on demand |
| **0011** | Integration-first; all new work bases on the network train | **Accepted** | that the train converges (else fall back to per-branch integration) |
| 0012 | Scope in three tiers (never / deferred-with-trigger / carded-with-veto) | Proposed | Q‑R5.1 and the P8 veto |
| **0013** | One flow subsystem: audit chain owns records, P8 owns flows | **Accepted** | that P7's metrics do not already answer the question |
| 0014 | Reserved addresses are an allocator-owned register | Proposed (Q3) | the pool size; the exclusion itself is unconditional |

---

## 5. Security gate register (G1–G10)

Merge-blocking conditions from R4 §7. A card whose acceptance criteria do not name its gate is not ready.

| Gate | Condition (abbreviated) | Enforced by | Owner card | State today |
|---|---|---|---|---|
| **G1** | No private key in any server file/response; no key material in git history; secret scan in CI | schema walk + `gitleaks` + a rotation record | `t_73a31da5`, `t_f991fab9` | **failing** — `server.py:56-58` returns `privkey`; key in history at `22a2eb9` |
| **G2** | No plaintext listener by default; plaintext needs `--allow-plaintext` and warns; TLS 1.2 refused | config + connection tests | `t_171dcd62` | not implemented |
| **G3** | `filter_peers` and `is_allowed` agree, including `source=None` | property corpus | `t_84f17fc8` (QA-P) | **failing** — the two functions disagree (`shomescale_store_acls.py:110-112` vs `:182`) |
| **G4** | No unauthenticated non-loopback listener | route-enumeration test | `t_f991fab9` (QA-S) | **failing** — DNS binds `0.0.0.0:53`; dashboard `0.0.0.0:8080` until `5bae8f3` merges |
| **G5** | No process killing (`pkill`/`killall`) anywhere | CI grep | `t_58bbde0e` (P3) | **failing** — `client_dns.py:152` |
| **G6** | DNS adapters do not ship before DNS answers are correct | board edge `t_9aad7f2f → t_58bbde0e` | `t_89cf5be5` (QA-D) | enforced by the board |
| **G7** | Atomic, reversible state (`os.replace`, `verify()`/byte-identical `rollback()`) | fault injection + byte compare | `t_58bbde0e`, `t_afa9df49` | not implemented |
| **G8** | Every mutating endpoint emits exactly one audit record; the chain verifies | endpoint enumeration + chain verifier | `t_44f8f284` (R2.7), `t_f991fab9` | not implemented |
| **G9** | Relay is not open: unregistered allocation refused, non-registered destination refused, rate + queue bounds | netns test with a spoofed allocation | `t_9c063ef1`, `t_cf62afcf` (QA-N) | not implemented |
| **G10** | No feature branch base moves unless the train is green (pytest + ruff + mypy) | CI on the train | `t_40ef4db5` | **not met** — the train is mid-merge (see §9 D4) |

Four gates are red on `main` today (G1, G3, G4, G5) and G10 is red on the train. That is the honest starting
score, and it is the reason ADR-0011 sequences integration before features.

---

## 6. Test ladder and authoritative counts

The ladder (R4 §8, four levels — ADR-0010's body says "L0–L4" and is corrected when next touched):

| Level | What it proves | Where it runs |
|---|---|---|
| **L0** | unit/logic with `wg` mocked | CI, seconds |
| **L1** | real kernel datapath in netns / two containers, fake resolvers, nftables DROP | per-PR on a privileged runner or the lab |
| **L2** | the 10-node Pi cluster on `192.168.35.0/24` | operator-run |
| **L3** | operator acceptance ("does the lab feel finished") | operator |

**Authoritative counts live in `docs/testing.md`** and are regenerated, never typed. The single number the
front door may state is the baseline: **81 tests pass at `main@de20b84`** (`pytest tests/ -q`, ~26 s,
verified 2026-12-21). Per-branch collection counts are in `docs/roadmap.md` §3 and carry their command.

---

## 7. Card graph

Seven dependency-ordered waves (R4 §6). Every card below is placed in the wave R4 assigned, plus the QA
cards placed in the wave of the capability they gate. **Statuses are a snapshot**, not a live feed.

| Wave | Card | Title | Assignee | Pri | Status |
|---|---|---|---|---|---|
| W0 | `t_80745a8a` | integrate security branches into security train | programmerpaul | 100 | running |
| W0 | `t_73a31da5` | S0: remediate leaked WireGuard private key in git history | programmerpaul | 95 | todo |
| W0 | `t_bbf58bf7` | pre-integration security conflict review of security branches | skepticsammy | 95 | running |
| W0 | `t_9fac6f17` | independent review of security integration train | skepticsammy | 95 | todo |
| W0 | `t_429aca04` | S5-0: relay data-plane framing decision (kernel-WG socket constraint) | programmerpaul | 88 | running |
| W0 | `t_e67c9e4d` | pre-integration QA snapshot of merged baseline and branches | qaquinn | 85 | running |
| W0 | `t_05e161ce` | adversarial security review of parity roadmap | skepticsammy | 80 | running |
| W0 | `t_2dcfff25` | Tailscale-parity QA and acceptance matrix | qaquinn | 80 | running |
| W0 | `t_68ce175e` | QA-R: full-matrix verification run on the integration train | qaquinn | 80 | todo |
| W0 | `t_a406b54c` | operator decision memo for Q1-Q5 parity rulings | longtermlarry | 80 | done |
| W0 | `t_40ef4db5` | integrate networking S1/S2/S4/S6 branches into network train | programmerpaul | 75 | todo |
| W0 | `t_a5d7e3d0` | audit docs and prepare parity ADR skeleton | longtermlarry | 75 | done |
| W0 | `t_5c2f3659` | consolidate architecture decisions and parity design docs | longtermlarry | 70 | running |
| W1 | `t_171dcd62` | R2.1: TLS + pinned server identity on the coordination plane | programmerpaul | 90 | todo |
| W1 | `t_275ba4fc` | R2.2: client-generated key hierarchy v2 (device key + node key, retire escrow) | programmerpaul | 90 | todo |
| W1 | `t_9aad7f2f` | P1: DNS answer correctness and identity-stable records | programmerpaul | 88 | running |
| W1 | `t_f991fab9` | QA-S: identity/dashboard security suites, red-first (gates R2.2/P5/P6) | qaquinn | 86 | todo |
| W1 | `t_dd70dca0` | QA-H: acceptance fixture harness F1–F8 + CI markers (shomescale) | qaquinn | 85 | todo |
| W1 | `t_89cf5be5` | QA-D: DNS wire-conformance suite, red-first (gates P1 t_9aad7f2f) | qaquinn | 84 | todo |
| W1 | `t_84f17fc8` | QA-P: ACL symmetry property + policy-v3 migration equivalence suite | qaquinn | 82 | todo |
| W1 | `t_44f8f284` | R2.7: hash-chained audit log + opt-in netflow + read-only audit UI | programmerpaul | 80 | todo |
| W1 | `t_469a7782` | recover lost test_robustness.py DNS suite into a committed branch | qaquinn | 70 | todo |
| W2 | `t_4f29e7d0` | R2.3: policy file v3 (grants, tags, hosts, tests) + per-node compiler | programmerpaul | 85 | todo |
| W2 | `t_5d275094` | R2.4: enrollment — auth keys, tag identity, device approval, ephemeral nodes | programmerpaul | 85 | todo |
| W2 | `t_2e23ad0f` | R2.5: key expiry, client-driven rotation, and revocation propagation | programmerpaul | 80 | todo |
| W3 | `t_ea0fe4c0` | P5: authenticate the control channel and expose /api/v1 with scoped credentials | programmerpaul | 86 | todo |
| W3 | `t_e5c44446` | P2: DNS policy document (`dns.policy`) and device DNS preferences | programmerpaul | 84 | todo |
| W3 | `t_58bbde0e` | P3: client resolver adapters (resolved/NetworkManager/openresolv/resolv.conf, never pkill) | programmerpaul | 83 | todo |
| W3 | `t_e286f68a` | QA-L: deployment/state/upgrade lifecycle + P3 resolver fixtures | qaquinn | 75 | todo |
| W4 | `t_182adb95` | fix peer identity propagation and ACL enforcement | programmerpaul | 100 | blocked |
| W4 | `t_8cf58e0d` | S5a: relay map object + framed relay protocol (DERP-shaped) | programmerpaul | 85 | todo |
| W4 | `t_64ade272` | S4b: connection ladder v2 — relay-first bring-up, peer-relay tier | programmerpaul | 84 | todo |
| W4 | `t_ee7697a8` | S6b: single-writer-per-tailnet HA, cache key-expiry bound, resumable netmap stream | programmerpaul | 83 | todo |
| W4 | `t_1cbfe699` | S4c: netcheck-equivalent classification + PCP/NAT-PMP port mapping | programmerpaul | 82 | todo |
| W4 | `t_a40a8466` | S2b: identical-prefix HA subnet routers + route selection policy | programmerpaul | 80 | todo |
| W4 | `t_cf62afcf` | QA-N: NAT/relay ladder + route/exit-node failure-matrix harness | qaquinn | 80 | todo |
| W4 | `t_39b85312` | QA-X: HA failover chaos + cache-expiry-bound suite (gates S6b/R2.5) | qaquinn | 78 | todo |
| W4 | `t_2d878af3` | S2: subnet routing with router-side ACL enforcement | programmerpaul | 75 | blocked |
| W4 | `t_edc6cfde` | execute gated netns (S2) and Postgres (HA) test families | qaquinn | 75 | todo |
| W4 | `t_5a7db662` | S3: exit node on a dedicated interface | programmerpaul | 70 | todo |
| W4 | `t_73ceb5df` | S4: NAT traversal via observed endpoints and STUN classification | programmerpaul | 60 | blocked |
| W4 | `t_9c063ef1` | S5: encrypted relay fallback | programmerpaul | 50 | todo |
| W4 | `t_2c659c24` | S6: multi-server HA with epochs and IP leases | programmerpaul | 40 | blocked |
| W5 | `t_f56901cb` | P7: metrics, health object, and structured logs | programmerpaul | 78 | todo |
| W5 | `t_974540ab` | P6: authenticated console with audited actions | programmerpaul | 76 | todo |
| W5 | `t_d5c2e80d` | P4: device-local stub resolver and settings UI at a reserved address (100.64.0.100) | programmerpaul | 72 | todo |
| W5 | `t_afa9df49` | P9: packaging, service lifecycle, upgrade, and restore | programmerpaul | 65 | todo |
| W6 | `t_82ac8934` | R2.6: lock — TLKs, TKA/AUM chain, disablement secrets | programmerpaul | 75 | todo |
| W6 | `t_b654dff2` | R2.8: Serve — internal CA, per-node TLS, identity headers, edge ACL | programmerpaul | 70 | todo |
| W6 | `t_6fc75154` | R5.1: SSH access via short-lived OpenSSH certificates | programmerpaul | 62 | todo |
| W6 | `t_45b8bd65` | P8: opt-in local flow visibility (cancellable) | programmerpaul | 60 | todo |
| W6 | `t_88c5feb9` | R5.2: public ingress (Funnel analogue) — relay splice, ACME, abuse controls | programmerpaul | 58 | todo |

**Counting:** 69 cards exist on the `shomescale` board on 2026-12-21 (re-read from `kanban.db` in this pass)
— 36 todo, 1 ready, 8 running, 4 blocked, 20 done (**49 open**). 52 of them are placed in a wave above; the
other 17 are research/design provenance
cards (`t_95a4c2c0`, `t_31943e6b`, `t_1a6d9a93`, `t_3d584283`, `t_ee6bcc08`, `t_05848605`, `t_a18d5608`,
`t_0c8f0618`) and implementation cards that are `done` while their commits are unmerged (`t_4ccdc1b6`,
`t_33124c08`, `t_6e265d11`, `t_6236478a`, `t_b3cd4fe1`, `t_06a69027`, `t_625b7db3`, `t_947fb052`,
`t_f96d5651`) — the latter are W0 integration inventory, not plan work. R4's §9 mapped 39 open cards; the
QA wave has added eight since (QA-D, QA-H, QA-L, QA-N, QA-P, QA-R, QA-S, QA-X). Regenerate rather than
quote: §11.

---

## 8. Open rulings (nothing in the plan moves to Accepted without these)

| # | Question | Recommended | Blocks |
|---|---|---|---|
| Q1 | Subnet routing default: `nat` or routed | `nat` default, `route` opt-in | ADR-0004; S2's status |
| Q2 | May the directory server be an exit node | no | ADR-0005; S3's scope |
| Q3 | Mesh size `/24` or `/10` | `/24`; fix the HTML | ADR-0008, ADR-0014; lease schema |
| Q4 | IPv6-first before NAT traversal | no | ADR-0001/0006; S4's ordering |
| Q5 | Canonical directory-server host | orange-pi01, LAN-only v1 | `docs/topology.md`; S0's firewall assumption |
| Q‑R5.1 | Is any public inbound exposure acceptable | no (Serve-only) | `t_88c5feb9` (implement or cancel) |
| Q‑R5.2–4 | public domain + DNS credential; relay host sharing; funnel lease default | see R5 §4.10 | R5.2's schema and deployment |

The Q1–Q5 memo with options, costs and a signature block: `docs/decisions/2026-12-20-operator-rulings.md`.
**It is unsigned.** Every "recommended" above is a recommendation, not a ruling.

---

## 9. Drift register — where the documents, the cards and the code disagree

Each item was verified on 2026-12-21 and is listed with the document that will be corrected and the card
that owns the fix. This is the section that decays fastest; re-check it before citing any of them.

| # | Drift | Verified how | Correction home |
|---|---|---|---|
| D1 | R4 §2 says the matrix has 54 rows; it has 68, and no per-verdict count reproduces | parsed §2's tables | §3 above; R4 header C1; **comment posted on `t_3d584283`, id 27** |
| D2 | `t_44f8f284` (R2.7) title **and body** still carry "opt-in netflow", contradicting the de-dupe that gives flows to P8 | grep of the card body (4 hits) | ADR-0013; card body is its assignee's |
| D3 | R5 §5.2 imposes deltas on six card **bodies** that are not in them. **Re-verified row by row on 2026-12-21 — two of the original descriptions were overstated, corrected here:** `t_275ba4fc` has no `sshcert` envelope (no `ssh` at all); `t_4f29e7d0` **already has** the `ssh` policy block, and what is missing is only the **typed `check` refusal** (no `check` concept); `t_44f8f284` has no SSH audit event types (`ssh` appears once, only as "R2.8/R2.9 depend on this log"); `t_b654dff2` defines **one** CA and has no `ssh` — the missing piece is the **second (SSH) CA**; `t_8cf58e0d` has `80`/`443` **only** as `DERPPort`/`CanPort80` fields — what is absent is the **public-ingress listener, ACME path and abuse controls**, not the port numbers; `t_afa9df49` has no `sshd`, `KRL` or CA pubkeys | grep of each body for `ssh`/`sshcert`/`check`/`CA`/`80`/`443`/`sshd`/`KRL` | ADR-0012 follow-ups; **comments posted 2026-12-21, ids 28–33** |
| D4 | The security train is **mid-merge**: `UU client.py`, `UU client_daemon.py`, `UU server.py`, `docs/THREAT_MODEL.md` staged-uncommitted; `git ls-tree integration/security-train` has no `docs/` | worktree `git status`, `ls-tree` | `t_80745a8a`; `docs/design/README.md` already says "staged, uncommitted" |
| D5 | The reserved-address requirement was delegated by P4 to S6b, but S6b's body does not contain it | grep of `t_ee7697a8` body | ADR-0014; **comment posted 2026-12-21, id 23** |
| D6 | `harden/resources-acl-dns-t_b3cd4fe1` is `done` on the board while `b229bb7` is in no train and is not in R4's unmerged list | `merge-base --is-ancestor`, `diff --stat` | ADR-0011 open questions |
| D7 | R5.1/R5.2 card bodies point at a cleaned scratch path | `ls` of the path | ADR-0012 follow-ups; **comments posted 2026-12-21, ids 24–25** |
| D8 | A QA card body cites `t_73a3a31d` for the leaked key; the real card is `t_73a31da5` | text of `t_f991fab9` | **comment posted 2026-12-21, id 26**; card body is qaquinn's |
| D9 | ADR-0010 says "L0–L4"; four levels exist | ADR-0010 vs R4 §8 | ADR-0010 when next touched |
| D10 | `docs/roadmap.md` §2 said S3/S5 have "no card yet"; `t_5a7db662`, `t_429aca04`, `t_8cf58e0d`, `t_9c063ef1` exist | board query | fixed in this branch |
| D11 | The architecture HTML claimed 64 tests (twice) and a `/10` mesh; the suite is 81 and the mesh is `/24` | grep of `shomescale-architecture.html:295,341,347` | **fixed in this branch**: 64→81 ×2, `/10`→`/24`, drift banner. ADR-0008 §Context still says the HTML advertises `/10`; that premise is now historical, and after the correction Q3's remaining bite is the lease/schema question, not the HTML |
| D12 | `docs/HA-OPERATIONS.md` will land at `docs/` root when S6 merges, colliding with the `docs/operations/` runbook layout | `ls-tree feat/ha-epochs-leases-t_2c659c24` | `docs/README.md` §4 phase P2; noted here so the merge is not a surprise |

---

## 10. What this consolidation changed (2026-12-21)

Documentation only. No source file, no service, no host was touched; `main` is still `de20b84`.

**Verified in this pass (2026-12-21), not asserted:** `pytest tests/ -q` → **81 passed in 29.41 s** at `de20b84`; per-file collected counts sum to 81 (`docs/testing.md` §2); eleven code branches collected via `git archive` → **100–218** (`docs/testing.md` §3); `git merge-base --is-ancestor` confirms none of the thirteen non-`main` branches is in `main`; every relative link in the tree resolves (42 links, 26 files); all 52 card ids in §7 exist on the board.

| Change | Why |
|---|---|
| Added ADR-0011 (integration-first/base rule), 0012 (scope tiers), 0013 (one flow subsystem), 0014 (reserved addresses) | four decisions existed only in research artifacts or in one card's prose |
| Rewrote `docs/adr/README.md` index; corrected the card links and statuses of ADR-0005/0007/0008 | "not yet carded" was false for S3 and S5; skeletons were unlinked for S6b and S4b/S4c |
| Copied R4 into `docs/design/r4-parity-roadmap.md` with a provenance header and nine corrections (C1–C9); body byte-identical (sha256 checked) | the plan the board is built on was not readable from the repo, and its headline matrix counts do not reproduce |
| Wrote `docs/testing.md` (counts + commands + the collected≠passing rule) | README, ROADMAP and the HTML each carried a typed number; one of them was wrong |
| Rewrote `docs/roadmap.md` §1/§2/§3 (verified branch inventory, S3/S5 cards, wave alignment, test-count link) | the old table said "9 branches, 102–218 collected tests", which undercounted branches and mis-stated both bounds |
| Fixed `shomescale-architecture.html` (64 → 81 tests ×2, `/10` → `/24`, drift banner) | audit DOC-1/DOC-3; Q3's recommendation is to fix the HTML rather than move the mesh |
| Pointed README/ROADMAP test counts at `docs/testing.md` | §3.3 of `docs/README.md`: one fact, one home |

Not done, deliberately: the P1 migration in `docs/README.md` §4 (moving the three attachment documents into
`docs/design/`), `docs/topology.md` (blocked on Q5), `docs/operations/*` runbooks (they belong with the cards
that change the procedures), and no card body was rewritten — card bodies belong to their assignees, and
comments were posted instead.

---

## 11. Regenerating the numbers in this document

```bash
# board counts and the wave table (needs sqlite3 CLI or python3)
python3 - <<'PY'
import sqlite3, collections
c = sqlite3.connect("/root/.hermes/kanban.db")
print(collections.Counter(r[0] for r in c.execute("select status from tasks")))
print(c.execute("select count(*) from tasks").fetchone())
PY

# branch inventory and merge state (from a clone, no worktrees needed)
git fetch --all
for b in $(git for-each-ref --format='%(refname:short)' refs/remotes/origin | sed 's#origin/##'); do
  printf '%s %s %s\n' "$b" "$(git rev-parse --short $b)" \
    "$(git merge-base --is-ancestor $b main && echo merged || echo NOT-merged)"
done

# per-branch collection counts, without checking anything out
d=$(mktemp -d); git archive <branch> | tar -x -C $d
(cd $d && uv run --no-project --with pytest --with dnspython python -m pytest tests/ --collect-only -q | tail -1)

# the R4 body hash (must match the published artifact)
tail -n +75 docs/design/r4-parity-roadmap.md | sha256sum
```

Do not paste a new number into this document without pasting the command that produced it.
