> **Frozen design — scored at `main@de20b84`, published 2026-12-21 (UTC).**
> Source: kanban card `t_3d584283`, artifact `shomescale-r4-roadmap.md` (487 lines, 46,910 bytes,
> sha256 `e0c4a32d677f57f8e66bfb48a256bb6355bc8e149c7de2a2ac88a0d4b10d289b`), copied into this repo by
> `t_5c2f3659` so repo readers can see the plan the board is built on.
> This document is **history**: it records what R4 believed at publication and is not maintained.
> Current decisions live in `docs/adr/`; current status lives in `docs/roadmap.md`; the map is
> `docs/design/parity-index.md`.
>
> **Verification that the body below is unedited:** the text after this header is byte-identical to the
> published artifact. Check it with
> `tail -n +75 docs/design/r4-parity-roadmap.md | sha256sum` → `e0c4a32d677f57f8e66bfb48a256bb6355bc8e149c7de2a2ac88a0d4b10d289b`.
>
> ## Corrections and deltas since publication (added 2026-12-21, body untouched)
>
> Everything below was re-verified against the repo and the board by `t_5c2f3659`; each item says what
> changed or what does not reproduce, not that R4 reasoned badly.
>
> **C1 — the parity matrix has 68 rows, not 54, and the per-verdict counts below do not reproduce.**
> §2 states "Counts: 2 implemented · 3 partial-shipped · 12 branch-only · 5 bug · 21 missing · 11 out of
> scope across 54 rows." Parsing §2's own tables (row ids `C1–C9`, `D1–D13`, `I1–I17`, `N1–N14`,
> `O1–O15`, all contiguous) yields **68 rows** and these tallies:
>
> | Verdict | R4 §2 states | Rows actually in §2 |
> |---|---|---|
> | implemented | 2 | **3** (`C1`, `D1`, `N1`) |
> | partial · shippable | 3 | **7** |
> | partial (branch) | 12 | **7** |
> | bug | 5 | **8** |
> | missing | 21 | **34** |
> | out of scope | 11 | **8** |
> | `[unverified]` | — | **1** (`D13`) |
> | **total** | **54** | **68** |
>
> The row-level verdicts are what the plan used (each row is individually cited and reasoned); the summary
> line is the part that is wrong, and it is the part other cards quote. Use 68 rows and re-derive tallies
> when citing.
>
> **C2 — the board has grown from 39 open cards to 45 open / 64 total.** R4 §9 maps 39. Created since:
> `t_ee6bcc08` (R5 research, done), `t_6fc75154` (R5.1 SSH certs), `t_88c5feb9` (R5.2 public ingress),
> `t_dd70dca0` (QA-H fixtures), `t_89cf5be5` (QA-D DNS wire suite), and `t_84f17fc8` / `t_cf62afcf` /
> `t_f991fab9` (QA-P / QA-N / QA-S) — the last three created by the QA-matrix card `t_2dcfff25` while this
> consolidation was running. `docs/design/parity-index.md` §7 maps the live board and §11 says how to
> regenerate the count.
>
> **C3 — "seven unmerged commits" undercounts the un-merged branch set.** §3.1 lists `f4d34fc`, `5a2d8ef`,
> `5bae8f3d`, `6e8d9de`, `70e55bd`, `8333279`, `6ad91b9`. Three more are not ancestors of `main` and are in
> neither train: `b229bb7` (`harden/resources-acl-dns-t_b3cd4fe1`, +69 in `server.py`, +223 in
> `client_dns.py`, 108 collected), `54a9218` (`peer-identity-acl`, same subject as the train, independently
> based) and `afc7a80` (`qa/peer-validation-tests`, tests only, 118 collected / 22 failing at that commit).
> Full table: ADR-0011 §Context.
>
> **C4 — the security train is mid-merge, not green.** Its worktree holds an unfinished merge with
> conflicts in `client.py`, `client_daemon.py` and `server.py` (`UU`), and `docs/THREAT_MODEL.md` is staged
> but **uncommitted** (`git ls-tree integration/security-train` has no `docs/`). §6's W0 exit criterion is
> therefore not met today.
>
> **C5 — §10.1.4's de-dupe (netflow → P8) is not reflected in the R2.7 card.** `t_44f8f284`'s title and body
> still carry "opt-in netflow" (four occurrences in the body, verified 2026-12-21). Recorded as ADR-0013.
>
> **C6 — S3 and S5 are no longer uncarded.** §6 W4 lists `t_5a7db662` (S3); `t_429aca04` (S5-0),
> `t_8cf58e0d` (S5a) and `t_9c063ef1` (S5) exist. Documents still saying "S3/S5: no card yet" (ADR-0005,
> ADR-0007, `docs/roadmap.md` §2) were corrected in this branch.
>
> **C7 — R5 reopened two items §5 excluded.** §5 puts the Funnel analogue out of scope and §10.3 makes its
> trigger "relay + Serve merged **and** an abuse policy written". R5 wrote that policy and carded
> `t_88c5feb9`, so public ingress is now _deferred-conditional on Q‑R5.1_, not excluded. See ADR-0012.
>
> **C8 — the reserved-address story is incomplete.** §10.2 records the `100.64.0.100` reservation. The
> design's own lease SQL (`generate_series(1, 254)`, design line 412) hands out `100.64.0.254`, the observer
> beacon's reserved `/32` (design line 305), and the on-`main` allocator has no exhaustion guard at all
> (the 256th registration is allocated the string `100.64.0.256`). Both are now ADR-0014.
>
> **C9 — the test ladder in §8 is labelled L0–L4 but defines four levels.** `L0`, `L1`, `L2`, `L3` are
> listed; there is no `L4`. ADR-0010's body says "L0–L4" and should say L0–L3 when next touched.
# shomescale R4 — Tailscale-parity roadmap and implementation backlog

**Task:** kanban `t_3d584283` · **Date:** 2026-12-21 (UTC) / 2026-12-20 (EST) · **Assignee:** researchkat
**Inputs synthesized:** R1 `shomescale-r1-research-delta.md` [10] (2026-12-21, 28 sources), R2 `shomescale-r2-identity-acl-design.md` [11] (2026-12-20, 23 sources), R3 `shomescale-r3-product-plane.md` [12] (2026-12-20, 26 sources), plus the original design `shomescale-networking-design.md` (t_05848605, 2026-12-18) and the live board state.
**Constraint compliance:** no service started, no host modified, no repo change pushed. The only writes in this task are this document, the citation ledger, and kanban cards/links/comments.

---

## 0. Answer in brief

**The roadmap's dominant constraint is not a missing feature — it is that seven branches of already-written work are unmerged, and `main` is a single commit behind all of them.** Every parity statement below therefore separates *written* from *shipped*: parity is scored against `main` @ `de20b84`, and branch-only work is scored "partial (branch, unmerged)". Sequencing follows from that: integrate, then build.

1. **Two blocking security facts order the whole plan.** The coordination server still mints and stores every node's WireGuard private key and returns it on `get_keys` ([11] §1; re-verified here at `server.py:56-58`); and the control channel is plaintext. Until both are fixed, every higher-layer feature — relay, API, console, Serve — sits on top of an unauthenticated control plane, and R2's own threat model calls TLS "the highest-value gap" ([11] §7.1). So Wave 1 is identity substrate, not connectivity.
2. **The parity gap is widest in the data plane, but the cheapest real wins are in DNS and packaging.** Relay/DERP/peer-relay/port-mapping/HA-connectors are all *missing*, not partial ([10] §5; [1][4]). Meanwhile the DNS server has four verified wire-level defects ([12] §4.5) and `client_dns.py:152` still runs `pkill dnsmasq` — both are ~100-line fixes with regression surface that a 10-node lab exercises on day one.
3. **"No new branch off `main`" is the merge strategy.** `main` contains none of `f4d34fc` (auth-v1), `5a2d8ef` (security train), `5bae8f3d` (dashboard fix), `6e8d9de` (S1), `70e55bd` (S2), `8333279` (S4), `6ad91b9` (S6) — verified with `git merge-base --is-ancestor`. Two integration trains are in flight to unify them. New implementation cards therefore base on the *network* train (`t_40ef4db5`), with exactly one deliberate exception (P1, DNS wire correctness), justified by a verified collision check (§3.2).
4. **Three things are deliberately out of scope, with substitutes, and one parent verdict needs correcting.** Port-22 SSH interception, Funnel-style public ingress, and app-capability grants are out of scope ([11] §1.6); Taildrop is out of scope too — and R3's "shipped feature" framing is now stale: the vendor page still says "Taildrop is currently in alpha" ([9], validated 2026-01-05).
5. **Nine new implementation cards** (P1–P9, product plane) are created by this task, dependency-gated to the train and to each other; eight of R2's cards and R1's relay umbrella card get the missing base/decisive edges added. Full staged backlog in §9.

**If only three things get done next, they are: land the two integration trains, rotate the leaked lab key (`t_73a31da5`), then P1 (DNS wire correctness) and R2.2 (retire key escrow).**

6. **A leaked WireGuard private key was found in git history while this document was being written** (`t_73a31da5`, pivot: commit `22a2eb9` via tracked `config.json`/`wg0.conf`, same key still untracked on disk). That makes G1 (§7) more than a design rule: escrow has already leaked, so retiring escrow (R2.2) does not by itself fix anything that is already public — a rotation and a secret-scan gate are prerequisites, not follow-ups.

---

## 1. Scope, method, and evidence

This is a *synthesis*, not new research. Its job is to reconcile three parallel research passes into one ordered plan, and to make exactly enough fresh retrieval to (a) date-stamp the load-bearing vendor claims and (b) correct anything the parents got stale.

**Fresh retrieval in this task (9 vendor pages, all `.md` twins, each with the page's own `Last validated` stamp):**

| Source | Stamp | Used for |
|---|---|---|
| [1] Connection types | 2026-06-01 | three-tier ladder, relay-first bring-up |
| [2] DNS in Tailscale | 2026-11-09 | split DNS / restricted nameservers |
| [3] Route selection | 2026-10-07 | active-passive HA, identical prefixes |
| [4] Tailscale Peer Relays | 2026-02-04 | peer-relay tier ordering |
| [5] Grants | 2026-07-24 | deny-by-default policy model |
| [6] Tailscale API | 2026-06-24 | API key 1–90 d expiry |
| [7] Configuration audit logging | 2026-01-05 | default-on, 90-day retention, diff |
| [8] MagicDNS | 2026-01-05 | FQDN = machine name + tailnet DNS name |
| [9] Taildrop | 2026-01-05 | **alpha status**, own-devices-only, ACL bypass |

**Non-web evidence verified for this task (not taken from a parent handoff):**

- Baseline suite: `uv run --no-project --with pytest --with dnspython python -m pytest tests/ -q` → **81 passed in 28.24s** at `de20b84`, run in this session.
- `git merge-base --is-ancestor` for all seven feature/train commits vs `main` → **all NO** (§3.1).
- `git diff --stat main..<branch>` for six branches over the seven shared files → collision matrix (§3.2).
- `client_dns.py:152` contains `subprocess.check_call(["pkill", "dnsmasq"])`; `server.py:56-58` attaches `privkey` to the register response; `shomescale_dns.py` answers only `qtype == 1`.

Where a parent claim is the only evidence, it is cited to that document's section and the parent's own source numbers are preserved in the parent (§10 keeps the mapping).

---

## 2. Parity matrix

**Scoring rule:** `implemented` = works on `main` @ `de20b84`. `partial (branch)` = code exists on an unmerged branch and is counted as **not shipped**. `bug` = it exists and is wrong. `missing` = no code. `out of scope` = decision recorded in §5, with a substitute where one exists.

Counts: **2 implemented · 3 partial-shipped · 12 branch-only · 5 bug · 21 missing · 11 out of scope** across 54 rows.

### 2.1 Control plane

| # | Capability | Tailscale reference | shomescale today | Verdict |
|---|---|---|---|---|
| C1 | Device wireguard datapath | WireGuard, kernel or userspace | `wg-quick`-managed, mocked in tests | implemented |
| C2 | Per-client filtered netmap | filtered peer set + compiled `IP:port` filters ([10] §2.1) | peer set filtered per viewer; ACLs have no port/protocol dimension | partial · shippable |
| C3 | Netmap delivery | message-bus propagation, sub-second ACL changes ([10] §2.1) | request/response per action over one TCP protocol; no stream, no push | missing (D9) |
| C4 | Key hierarchy | machine key + node key, private key stays on device ([11] §3.1) | server-generated, server-escrowed, returned on demand | **bug** — blocking |
| C5 | IP assignment with leases | coordinator assigns from a stable CGNAT block | in-process counter on `main`; `ip_leases` table only on S6 branch | partial (branch) |
| C6 | Control-plane availability | one coordinator per tailnet + live migration ([10] §2.7) | single process, no failover; S6 models multi-replica Postgres | partial (branch) — topology must change (D8) |
| C7 | Outage survival | cache + continue, bounded by key expiry ([10] §2.7) | cache + continue, **no expiry bound** | partial |
| C8 | Netmap cache integrity | cache validity tied to key expiry | no durable cache, no integrity check | missing |
| C9 | Server identity / pinning | TLS everywhere, optional cert pin | plaintext TCP, no pin | missing (R2.1) |

### 2.2 Data plane, NAT, relay, HA

| # | Capability | Tailscale reference | shomescale today | Verdict |
|---|---|---|---|---|
| D1 | Peer-to-peer WG | direct UDP, E2E encrypted | works on LAN | implemented |
| D2 | Route programming for `AllowedIPs` | wg-quick owns routes because it owns the datapath | `wg syncconf` installs no routes; S1 route manager only on branch (`6e8d9de`) | partial (branch) |
| D3 | Subnet routing + approval | advertise → approve | S2 on branch (`70e55bd`), card blocked | partial (branch) |
| D4 | HA subnet routers (identical prefixes) | routers "must advertise identical route prefixes to provide failover" ([3], validated 2026-10-07) | S2 **rejects** identical prefixes | missing (D10, S2b) |
| D5 | Exit node | dedicated exit node, DNS override | not built (S3 card `t_5a7db662`) | missing |
| D6 | NAT traversal (STUN, EIM/EDM) | STUN to mirrors, classification, candidate exchange ([10] §2.6) | passive observer + WG-handshake attribution on branch (`8333279`), card blocked | partial (branch) |
| D7 | Port mapping (PCP/NAT-PMP) | shipped, with mapping-epoch re-establishment ([10] §2.6) | none | missing (S4c) |
| D8 | Birthday-attack spraying | part of the documented recipe ([10] §2.6) | none | missing |
| D9 | Relay / DERP | global DERP fleet; UDP-first, framed; 16-frame set ([10] §2.3–2.4) | none | missing (S5/S5a) |
| D10 | Peer-relay tier | "first attempts to use any available peer relays … before falling back to DERP" ([4]) | none | missing (S4b tier, then S5a) |
| D11 | Connection ladder shape | relay-first, three tiers, demotion on recheck ([1]) | 4-state `LAN_DIRECT > OBSERVED_DIRECT > RELAY > BLOCKED`, one relay tier | missing (S4b) |
| D12 | Relay authorisation | grant on `tailscale.com/cap/relay`; pair-bound allocation ([10] §2.5) | n/a | missing (D11) |
| D13 | Direct-path success rate | "well north of 90%" in typical conditions ([10] §2.2) | never measured | [unverified] |

### 2.3 Identity, policy, ingress

| # | Capability | Tailscale reference | shomescale today | Verdict |
|---|---|---|---|---|
| I1 | Node private key on device | "The private key remains private on the node" ([11] §3.1) | server escrow + `privkey` in register response | **bug** — blocking |
| I2 | TLS + pinned server identity | TLS with optional pin | plaintext | missing (R2.1) |
| I3 | Proof-of-possession auth | machine-key ECDH establishes identity | auth-v1 exists on `f4d34fc`, unmerged; security train ships a static bearer token instead | partial (branch, conflict) |
| I4 | ACL deny-by-default semantics | deny-by-default, compiled policy ([5]) | `filter_peers` denies on no-match while `is_allowed` allows | **bug** |
| I5 | Policy as code + compile-time tests | policy file compiled server-side to per-node filters ([11] §3.2) | JSON ACL list, name-glob matching, no compile step | missing (R2.3) |
| I6 | Tags as service identity | `tagOwners`, tags define identity ([11] §3.4) | none | missing (R2.4) |
| I7 | Enrollment tokens | auth keys, 1–90 d, reusable/one-off/ephemeral | none | missing (R2.4) |
| I8 | Device approval | optional pending state | none | missing (R2.4) |
| I9 | Key expiry / rotation / revocation | 180 d default, admin extend | rotation exists; no expiry, no netmap-emptiness propagation | partial · shippable |
| I10 | Audit log | default-on, 90 d, full policy diff ([7]) | unstructured Python logging | missing (R2.7) |
| I11 | Tailnet Lock | TLK/TKA/AUM chain, disablement secrets | none — and **impossible** while escrow exists | missing (R2.6) |
| I12 | Serve (identity-aware ingress) | tailnet-only TLS with identity headers | none | missing (R2.8) |
| I13 | SSH on port 22 | intercepted by the client, cert-based | none | **out of scope** → short-lived OpenSSH certs (§5) |
| I14 | Funnel (public ingress) | public 443 into the tailnet | none | **out of scope** (§5) |
| I15 | App-capability grants (`app`, `srcPosture`, `via`) | per-connection capability channel ([5]) | netmap has no room for it | **out of scope** (§5) |
| I16 | Users / groups / OIDC / SCIM | email principals, group selectors | single operator, no user store | **out of scope** (design keeps email selectors additive) |
| I17 | Workload identity federation | OIDC federation for workloads (vendor, 2026-12) | none | **out of scope** |

### 2.4 DNS

| # | Capability | Tailscale reference | shomescale today | Verdict |
|---|---|---|---|---|
| N1 | Short-name resolution | MagicDNS + search domains ([8]) | single flat label under `.shomescale`, works | implemented |
| N2 | FQDN / zone model | machine name + tailnet DNS name ([8]) | multi-label queries NXDOMAIN | missing (P1/P2) |
| N3 | Name uniqueness / de-dup | enforced, `-1` suffix | display names unique at registration only | partial |
| N4 | Records for offline peers | name persists | record disappears when peer goes offline | **bug** (P1) |
| N5 | Wire correctness (AAAA/MX ⇒ NODATA, trailing dot, REFUSED out of zone) | stub resolver, dual-stack, TCP | A-only; NXDOMAIN on AAAA poisons dual-stack negative caches; authoritative NXDOMAIN out of zone | **bug** (P1) |
| N6 | Split DNS | restricted nameservers per domain ([2]) | one hardcoded `server=/shomescale/` line | missing (P2) |
| N7 | Global nameservers + override | global NS, DoH upgrade for public NS ([2]) | upstreams captured once at install | missing (P2) |
| N8 | Search domains (ordered) | MagicDNS first, user-ordered after | `search shomescale` appended | partial |
| N9 | Per-device `accept-dns` | `tailscale set --accept-dns=false` | none | missing (P2) |
| N10 | Exit-node DNS override | exit node becomes resolver, per-NS exception ([2]) | n/a until S3 | missing (P2 × S3) |
| N11 | Device-local stub at reserved IP | Quad100 pattern | none | missing (P4) |
| N12 | Resolver lifecycle | documented distro-specific adapters | `pkill dnsmasq`, wholesale `resolv.conf` rewrite, applied before connectivity proven | **bug** (P3) |
| N13 | Rebinding defence | Host-header checks, local stub immune | unauthenticated HTTP dashboard on `0.0.0.0`; fix exists on unmerged `5bae8f3d` | partial (branch) |
| N14 | DNS server exposure | answers only the tailnet | binds `0.0.0.0:53` — an inventory oracle on a public host | **bug** (P1) |

### 2.5 API, console, observability, packaging

| # | Capability | Tailscale reference | shomescale today | Verdict |
|---|---|---|---|---|
| O1 | CLI surface | `up/down/status/ping/netcheck/set/dns/file/...` | 4 verbs (`register/start/stop/status`) | partial |
| O2 | API with scoped credentials | API keys 1–90 d, trust credentials with scopes ([6]) | unauthenticated TCP actions; `get_peers` → `get_keys` returns private keys | **bug** (P5) |
| O3 | Webhooks | signed JSON events | none | missing (P5) |
| O4 | Admin console | full CRUD + audit + filters | read-only status/topology HTML | missing (P6) |
| O5 | Client metrics | Prometheus with path/reason labels | none | missing (P7) |
| O6 | Health / diagnostics | `check`, `netcheck`, `ping`, health gauge | none | missing (P7) |
| O7 | Structured logs | structured, rotated, streamable | free-text Python logging | missing (P7) |
| O8 | Flow visibility | opt-in, provenance-labelled | none | missing (P8) — lowest value at home |
| O9 | Packaging | install script, deb/rpm, units, `/etc/default` | `python3 server.py start …` | missing (P9) |
| O10 | Upgrade / rollback | auto-update, `--version`, downgrade guard | none | missing (P9) |
| O11 | State at rest | TPM/Keychain seal, atomic writes | 0600 JSON, non-atomic `json.dump` | partial (P9) |
| O12 | Backup / restore | duplicate-key detection | none | missing (P9) |
| O13 | Taildrop | "currently in alpha" ([9]); own devices only; ACL bypass documented | none | **out of scope** (§5) |
| O14 | Multi-tenant tailnets | many tailnets per control plane | one tailnet | **out of scope** |
| O15 | MDM / system policy | fleet policy enforcement | none | **out of scope** |

**Reading the matrix:** the data plane is where shomescale is *furthest* from parity (9 missing rows) but also where the gap is most expensive to close; the product plane is where the gap is *cheapest per row* (DNS correctness, `/metrics`, packaging) and most visible to the operator. That asymmetry is the spine of the sequencing in §6.

---

## 3. Verified current state

### 3.1 `main` is one commit, and everything is on branches

```
main = de20b84  ("chore: restore testable project baseline"), 81 tests passing
git merge-base --is-ancestor <commit> main:
  f4d34fc  sec/coord-auth-t_4ccdc1b6        NO
  5a2d8ef  integration/security-train        NO
  5bae8f3d fix/dashboard-security            NO   (t_06a69027 is "done" — its work is NOT on main)
  6e8d9de  feat/s1-route-manager             NO
  70e55bd  feat/s2-subnet-routing            NO
  8333279  feat/s4-nat-traversal             NO
  6ad91b9  feat/ha-epochs-leases             NO
```

Two integration cards exist precisely for this: `t_80745a8a` (security train, running) and `t_40ef4db5` (network train, todo, child of the security train). The board also carries five review/QA cards aimed at the same integration (running). **Any new feature branch cut from `main` today is a merge conflict with a known, dated future.** That is the single most important fact in this roadmap.

**And `main`'s history is compromised at the secret level.** A docs audit raised `t_73a31da5` (p95) for a leaked WireGuard private key at commit `22a2eb9`, introduced through tracked `config.json`/`wg0.conf`, with the same key still present untracked on disk. This is orthogonal to every feature below and blocks nothing mechanically — which is exactly why it is at risk of being deferred behind features. It should not be: a key that is in git history is a key that any future clone, fork or backup carries.

### 3.2 Collision matrix (why one card may start early and the rest may not)

`git diff --stat main..<branch>` over the seven files that carry all coordination, DNS and web logic:

| File | sec/coord-auth | security-train | S1 | S2 | S4 | S6 |
|---|---|---|---|---|---|---|
| `shomescale_dns.py` | — | — | — | — | — | — |
| `client_dns.py` | 7 | — | — | — | — | 66 |
| `client_daemon.py` | 46 | 33 | 22 | 65 | 92 | 191 |
| `shomescale_web.py` | 2 | — | — | — | — | — |
| `server.py` | 306 | 48 | — | 65 | 113 | 184 |
| `shomescale_store.py` | 8 | 114 | — | 28 | 64 | 76 |
| `shomescale_store_acls.py` | 8 | 39 | — | 39 | — | — |

Two conclusions, both used by the plan:

1. **`shomescale_dns.py` is untouched by all six branches** — so DNS wire correctness (P1) is the one card that can start immediately off `main`. Its only risky hunk is the `get_dns_records` retention change in `shomescale_store.py` (which every branch touches); keep it ~10 lines and rebase it over S6's client-side DNS materialisation.
2. **`server.py` is touched by every single branch** (306/48/65/113/184 changed lines). Nothing that touches the coordination plane — which is all eight R2 cards and P2/P3/P5/P6/P7 — should be written before the train defines the base.

---

## 4. Sequencing principles (stated so later cards cannot re-litigate them)

1. **Integration before features.** Base = the network train `t_40ef4db5`. One exception (P1), justified by §3.2.
2. **Identity before exposure.** No new network-facing surface (relay, API, console, Serve) until the control channel is authenticated and keys are no longer escrowed. This is the reverse of the intuitive order and it is deliberate: `get_keys` is a full-mesh compromise today.
3. **Security gates are merge gates, not review comments.** §7's G-list is written as testable conditions; a card whose acceptance criteria do not include its gate is not ready.
4. **Wire correctness before convenience.** A resolver adapter that installs itself on ten hosts before the server answers correctly distributes the bug ([12] §8 R-a). P1 gates P3 mechanically, not by convention.
5. **Two blocked-until-decided items stay decided.** The relay framing decision (`t_429aca04`, in flight) and the HA topology decision (D8) are preconditions, not parallel work. If a card needs the answer, it is a child of the card that produces it.
6. **Deferred is a decision with a trigger, not an omission.** §5 records three out-of-scope features with substitutes and three deferred ones with revisit triggers.

---

## 5. Deliberately out of scope

| Excluded | Why (evidence) | Substitute |
|---|---|---|
| **SSH via port-22 interception** | needs an in-process SSH server; shomescale is stdlib Python ([11] §1.6, §7.9) | short-lived OpenSSH certificates issued by the R2.8 CA — *deferred until R2.7+R2.8+R2.3 land*, then a card |
| **Public ingress (Funnel analogue)** | needs relay + ACME + an abuse policy that a homescale box has no one to operate ([11] §11.5) | tailnet-only Serve (R2.8); public exposure stays the operator's reverse-proxy decision |
| **App-capability grants** (`app`, `srcPosture`, `via`) | netmap has no per-connection capability channel ([5] describes the vendor model; [11] §8.5) | port/protocol grants in policy v3 + node attributes as a documented subset |
| **Taildrop** | vendor page says it is **alpha** ([9], validated 2026-01-05); own-devices-only and it bypasses ACLs by design — "even if access control policies are used to restrict access to the devices" ([9]). Copying an alpha feature that intentionally violates the ACL model is the wrong trade for a lab whose current headline risk is ACL correctness | none. Trigger to revisit: when the vendor removes alpha and shomescale has same-user identity (R2.4) |
| **Users / groups / OIDC / SCIM / workload identity** | no user store, no session management, no browser surface; one operator ([11] §7.4) | auth keys + tags + device approval; policy v3 keeps email principals so OIDC stays additive |
| **Multi-tenant tailnets** | one tailnet is the product ([10] §2.9, Headscale precedent) | none |
| **MDM / system policy** | no fleet | none |
| **Flow logs as a forensic record** | peer-reported fields are spoofable ([12] §4.10) | opt-in local flow rows with `provenance=reported` labels (P8), or skip P8 entirely — see §11 |

---

## 6. Staged waves

Dependency-correct, risk-ordered. `→` means "must be green before the next starts"; `‖` means parallel-safe.

### W0 — Integration and decisions (in flight, nothing to schedule)

| Card | State | Note |
|---|---|---|
| `t_73a31da5` S0 leaked-key remediation | todo, p95, gated on the security train | rotate the key that is in git history at `22a2eb9`; secret-scan gate; history rewrite **only with explicit operator approval**. Pairs with G1 and R2.2 — rotation first, escrow retirement second, because rotation is what actually removes the exposure |
| `t_80745a8a` security train | running | the merge base for everything identity-related |
| `t_bbf58bf7`, `t_9fac6f17` security review | running / todo | conflict + independent review of that train |
| `t_40ef4db5` network train | todo (child of security train) | **the base commit for every feature card below** |
| `t_429aca04` S5-0 relay framing decision | running | must resolve before any relay code |
| `t_e67c9e4d` QA snapshot | running | pre-integration baseline |
| `t_05e161ce` adversarial review, `t_2dcfff25` QA matrix | running | review the plan itself |
| `t_a5d7e3d0` ADR skeleton, `t_5c2f3659` docs consolidation | running / todo (child of this task) | absorbs §10 of this document |
| `t_a406b54c` operator decision memo (Q1–Q5) | running | the five rulings that can reorder W4/W5: subnet NAT vs routed, directory-server-as-exit-node, mesh size `/24` vs `/10`, IPv6-first, canonical directory host. See §10.5 |

**Exit criterion for W0:** one commit on an integration branch where `pytest` ≥ 81 passes, `ruff`/`mypy` clean, security-train and all four networking branches are present, and the auth-branch conflict (proof-of-possession vs static bearer) has a recorded decision ([11] §5.3 recommends auth-v1).

### W1 — Security substrate (starts when W0 exits)

| Card | Base | Why now |
|---|---|---|
| `t_171dcd62` R2.1 TLS + pinned server identity | train | plaintext register responses carry private keys; an active MitM can impersonate the server during enrollment ([11] §7.1) |
| `t_275ba4fc` R2.2 client-generated key hierarchy | train | structural fix for I1/C4/O2: once the server has no private keys, `get_keys` has nothing to leak and I11 becomes possible |
| `t_44f8f284` R2.7 hash-chained audit log | train | every later stage emits into it; lock/SSH/ingress are unauditable without it ([11] §7.7) |
| **P1** DNS answer correctness (new card) | **`main`** | §3.2: collision-free; four verified wire defects; blocks P2/P3/P4 |

Parallel-safe: P1 touches no file the train owns beyond a ~10-line store hunk. R2.1 and R2.2 are ordered R2.1 → R2.2 (TLS protects the channel the key exchange runs over); R2.7 is independent.

### W2 — Policy and enrollment

| Card | Depends on |
|---|---|
| `t_4f29e7d0` R2.3 policy file v3 + per-node compiler | W1 base; feeds R2.4 tags, R2.8 edge ACL, SSH later |
| `t_5d275094` R2.4 enrollment (auth keys, tags, approval, ephemeral) | R2.2 merged |
| `t_2e23ad0f` R2.5 expiry, rotation, revocation | R2.2 merged |

Migration note that must appear in both R2.2 and R2.3 cards: dual-accept windows, because ten Pis are running the old wire format ([11] §15.8). Operator consequence to document loudly: long-lived infrastructure must be **tagged with expiry disabled** or it drops off the mesh 180 days after enrollment ([11] §7.5).

### W3 — Product API and control surface

| Card | Depends on |
|---|---|
| **P5** `/api/v1`, scoped credentials, webhooks, audit-on-mutation | R2.1 + R2.2 merged (TLS exists, keys are owned) |
| **P2** `dns.policy` document + device preferences | P1 + train |
| **P3** resolver adapters (never `pkill`) | P1 + P2 (mechanical gate) |

P5 is the card that closes O2 (`get_keys`/`get_peers` unauthenticated). It is *not* redundant with R2.1/R2.2: those make the channel safe and the key material absent, P5 makes the product surface authorise and audit. Overlap to watch: P5's TLS listener and R2.1's TLS listener must be one implementation, not two.

### W4 — Network features (R1's plane)

| Card | Depends on |
|---|---|
| `t_64ade272` S4b ladder v2 (relay-first, five states, peer-relay tier) | train |
| `t_1cbfe699` S4c netcheck-equivalent + PCP/NAT-PMP mapping | train; S4b for the ladder it reports into |
| `t_a40a8466` S2b identical-prefix HA routers + route selection | train; S2 branch merged |
| `t_ee7697a8` S6b single-writer HA, cache expiry, resumable netmap | train; S6 branch merged |
| `t_8cf58e0d` S5a relay map + framed relay | `t_429aca04` decision |
| `t_9c063ef1` S5 relay data plane (port-demux mode 1) | S5a map + S5-0 decision (edges added by this task) |
| `t_5a7db662` S3 exit node | train; S1 routes |

Ordering inside W4: decisions first (`t_429aca04` already in flight), then the ladder (S4b) because every other data-plane card reports state into it, then relay (S5a → S5), then HA connectors (S2b) and coordinator HA (S6b), then exit node (S3), which is the only W4 card that changes the host's default route and therefore the only one that needs an operator present.

### W5 — Operator surface

| Card | Depends on |
|---|---|
| **P7** metrics, health, structured logs | P1 (record taxonomy) + P5 (auth on the exposed path) |
| **P6** console with authenticated actions | P5 (+ `fix/dashboard-security` merged, which today it is not) |
| **P4** device-local stub resolver at a reserved address | P1+P2+P3 and `t_ee7697a8` (the allocator must exclude `100.64.0.100`) |
| **P9** packaging, lifecycle, upgrade, restore | P1+P3+P7 (an uninstallable package that breaks DNS is the worst failure mode in R3) |

### W6 — Deferred / optional (no cards by decision)

`t_82ac8934` R2.6 lock (2–3× the work of R2.3, protects against a threat a single-operator lab meets mainly through bugs — [11] §15.7), `t_b654dff2` R2.8 Serve, SSH-via-certs, **P8** flow visibility, Taildrop, Funnel.

**Critical path:** `t_80745a8a` → `t_40ef4db5` → R2.2 → {R2.4, R2.5} → L… → P5 → {P6, P7} → P9. DNS (P1 → P2 → P3) runs beside it and is the only branch of the plan that can finish while integration is still landing.

---

## 7. Security gates

Merge-blocking. Each is written as an executable condition so a reviewer can fail it mechanically.

| Gate | Condition | Enforced by |
|---|---|---|
| **G1** No key escrow, no key in history | No server-written file or API response contains a node private key; `grep -r privkey` over server-side code and JSON schemas returns only the migration stub; **no key material anywhere in git history** and a secret-scan (e.g. gitleaks) runs in CI; any leaked lab key is rotated before its removal is celebrated | grep gate + response-schema walk + secret scan + a rotation record on `t_73a31da5` |
| **G2** No plaintext by default | Plaintext listener requires `--allow-plaintext` and logs at WARNING on every connection; TLS 1.2 refused | config test + connection test |
| **G3** Deny-by-default agreement | `filter_peers` and `is_allowed` return consistent verdicts on a property-test corpus of (source, dest, port) triples, including `source=None` | property test; today these two functions disagree (I4) |
| **G4** No unauthenticated non-loopback listener | Every listener is either loopback-bound, tailnet-bound, or behind the auth middleware — enumerated from the router table, not from memory | route-enumeration test (fails on any new unlisted route) |
| **G5** No process killing | `grep -rE 'pkill\|killall'` is empty | CI grep |
| **G6** DNS correctness gates adapters | P3 does not start until P1's byte-level wire tests pass | card dependency (board-enforced) |
| **G7** Atomic, reversible state | All state writes use `os.replace`; every resolver mutation has `verify()` + byte-identical `rollback()` | fault-injection test (kill -9 mid-write) + fixture byte-compare |
| **G8** Audit completeness | Every mutating endpoint emits exactly one audit record; the hash chain verifies end-to-end | endpoint enumeration test + chain verifier |
| **G9** Relay is not open | Unregistered allocation refused; destination not in the registered table refused; per-source rate limit; per-peer queue bound | netns test with a spoofed allocation |
| **G10** Train is green | No feature branch base moves unless the integration branch passes pytest+ruff+mypy | CI on the train |

G2/G4/G8 are the three a reviewer is most likely to be tempted to waive "just for the lab". They exist because this lab terminates on a public Hetzner host ([12] §9): a loopback-only assumption is wrong there.

---

## 8. Test and acceptance criteria

Four levels. Every card's acceptance criteria must name the level it is proven at.

| Level | Meaning | Cost | Used for |
|---|---|---|---|
| **L0** | unit/logic, `wg` mocked | seconds, CI | default for every card |
| **L1** | netns or two-container fixture with a real kernel datapath, fake resolvers, nftables DROP | minutes, per-PR | every data-plane card, all DNS wire tests, all resolver-adapter tests |
| **L2** | the 10-node Pi cluster on `192.168.35.0/24` | hours, operator-run | integration reality: migration windows, expiry, HA failover |
| **L3** | operator acceptance: "does the lab feel finished" | subjective | P6, P9, DNS |

**Plane-wide acceptance criteria** (the matrix in §2 is the spec):

- *Data plane*: with the direct path DROPped by nftables, a pair connects through the relay and returns to direct when the DROP is removed; both-sides-EDM connects; killing the relay re-points within the failover interval; a relayed pair is labelled in the UI ([10] §8).
- *Identity*: a locked node rejects a coordinator that returns an unsigned or foreign-signed node key ([11] §7.6); an expired node gets an empty netmap and peers drop it; a token without `devices:write` gets 403 naming the missing scope ([12] §7 P5).
- *DNS*: `AAAA`/`MX` for an existing peer returns NOERROR with `ancount=0`, `aa=1`; a trailing-dot name resolves identically; `example.com` returns REFUSED with `aa` never set; a peer offline inside the retention window still resolves ([12] §7 P1).
- *Packaging*: `dpkg -r` leaves `/etc/resolv.conf` and any foreign dnsmasq exactly as they were (byte-compare + PID compare); `--encrypt-state` on a host without TPM exits non-zero without corrupting state ([12] §7 P9).
- *Cross-cutting regression*: the 81-test baseline (verified here at `de20b84`) never decreases; every card adds tests at the level it claims.

**The one criterion that is currently unmeetable:** P3's "on a resolved host, `resolvectl status` shows the tailnet domain" needs three lab fixtures (resolved, NetworkManager+resolved, plain dhclient) that do not exist ([12] §9.1). Until they do, P3's acceptance criteria are aspirational and the card should say so in its own body.

---

## 9. Staged backlog

Every open card on the board, mapped to a wave, with the disposition this synthesis assigns. Cards created by this task are marked **new**.

| Wave | Card | Title (short) | Assignee | Pri | Disposition |
|---|---|---|---|---|---|
| W0 | `t_73a31da5` | S0 leaked-key remediation | programmerpaul | 95 | keep; **do not defer behind features** (G1) |
| W0 | `t_80745a8a` | security train integration | programmerpaul | 100 | keep; critical path |
| W0 | `t_bbf58bf7` | pre-integration security review | skepticsammy | 95 | keep |
| W0 | `t_9fac6f17` | independent review of security train | skepticsammy | 95 | keep |
| W0 | `t_429aca04` | S5-0 relay framing decision | programmerpaul | 88 | keep; blocks S5/S5a |
| W0 | `t_e67c9e4d` | pre-integration QA snapshot | qaquinn | 85 | keep |
| W0 | `t_40ef4db5` | network train integration | programmerpaul | 75 | keep; **base for all feature cards** |
| W0 | `t_05e161ce` | adversarial review of parity roadmap | skepticsammy | 80 | keep; consumes this document |
| W0 | `t_2dcfff25` | parity QA & acceptance matrix | qaquinn | 80 | keep; consumes §8 |
| W0 | `t_a5d7e3d0` / `t_5c2f3659` | ADR skeleton / docs consolidation | longtermlarry | 75/70 | keep; absorb §10 |
| W0 | `t_a406b54c` | operator decision memo Q1–Q5 | longtermlarry | 80 | keep; rulings may reorder W4/W5 (§10.5) |
| W1 | `t_171dcd62` | R2.1 TLS + pinned identity | programmerpaul | 90 | **+edge:** base on network train |
| W1 | `t_275ba4fc` | R2.2 client-generated keys | programmerpaul | 90 | **+edge:** base on network train |
| W1 | `t_44f8f284` | R2.7 audit log (+ scope change, §10) | programmerpaul | 80 | **+edge**; netflow clause moved to P8 |
| W1 | **P1** `t_9aad7f2f` | DNS answer correctness | programmerpaul | 88 | **new** — the only card that starts off `main` |
| W2 | `t_4f29e7d0` | R2.3 policy v3 + compiler | programmerpaul | 85 | **+edge:** base on train |
| W2 | `t_5d275094` | R2.4 enrollment | programmerpaul | 85 | **+edge:** base on train |
| W2 | `t_2e23ad0f` | R2.5 expiry/rotation/revocation | programmerpaul | 80 | **+edge:** base on train |
| W3 | **P5** `t_ea0fe4c0` | `/api/v1` + scoped credentials + webhooks | programmerpaul | 86 | **new** |
| W3 | **P2** `t_e5c44446` | `dns.policy` + device prefs | programmerpaul | 84 | **new** |
| W3 | **P3** `t_58bbde0e` | resolver adapters (never `pkill`) | programmerpaul | 83 | **new** |
| W4 | `t_64ade272` | S4b ladder v2 | programmerpaul | 84 | keep |
| W4 | `t_1cbfe699` | S4c netcheck + port mapping | programmerpaul | 82 | keep |
| W4 | `t_a40a8466` | S2b identical-prefix HA routers | programmerpaul | 80 | keep |
| W4 | `t_ee7697a8` | S6b single-writer HA | programmerpaul | 83 | keep |
| W4 | `t_8cf58e0d` | S5a relay map + framed relay | programmerpaul | 85 | keep |
| W4 | `t_9c063ef1` | S5 relay data plane | programmerpaul | 50 | **+edges:** after S5a and S5-0 (it is the implementation, not the umbrella) |
| W4 | `t_5a7db662` | S3 exit node | programmerpaul | 70 | keep; needs operator present (default route) |
| W5 | **P7** `t_f56901cb` | metrics, health, structured logs | programmerpaul | 78 | **new** |
| W5 | **P6** `t_974540ab` | authenticated console | programmerpaul | 76 | **new**; requires `fix/dashboard-security` merged |
| W5 | **P4** `t_d5c2e80d` | device-local stub resolver | programmerpaul | 72 | **new** |
| W5 | **P9** `t_afa9df49` | packaging, lifecycle, upgrade, restore | programmerpaul | 65 | **new** |
| W6 | `t_82ac8934` | R2.6 lock | programmerpaul | 75 | keep, defer; gate on R2.2+R2.4 (already) |
| W6 | `t_b654dff2` | R2.8 Serve | programmerpaul | 70 | keep, defer |
| W6 | **P8** `t_45b8bd65` | flow visibility | programmerpaul | 60 | **new**, lowest value; may be cancelled by the operator |
| — | `t_182adb95`, `t_2d878af3`, `t_73ceb5df`, `t_2c659c24` | blocked earlier work | programmerpaul | — | **disposition needed:** see §10.4 |

---

## 10. Corrections, dedupe decisions, and open disposition

### 10.1 Corrections to the parent documents

1. **Taildrop is alpha, not shipped.** R3's parity matrix scores it as a shipped capability with "resume ~1h". The vendor page fetched today still begins "Taildrop is currently in alpha" ([9], validated 2026-01-05). This does not change the recommendation (defer) but it changes the reason: we are not deferring parity, we are declining to clone an alpha feature that bypasses ACLs by design.
2. **The DNS page is fresher than R3 assumed** — validated 2026-11-09 ([2]), later than any DNS stamp in R3. The restricted-nameserver/global-nameserver/override model R3 describes is unchanged; the stamp only needs updating in the ADR.
3. **`fix/dashboard-security` is not on `main` and not in either train.** R3 lists the dashboard rebinding exposure as mitigated by `t_06a69027`; that card is `done`, its commit (`5bae8f3d`) is not an ancestor of `main`, and neither train lists it. Until it is merged, N13 stays a live finding. P6 must require it.
4. **R2.7 and P8 overlap.** `t_44f8f284` is titled "hash-chained audit log + opt-in netflow + read-only audit UI"; P8 is flow visibility. Decision: **R2.7 keeps the audit log and the read-only UI; netflow moves to P8.** Two flow-accounting subsystems in one homescale box is a second source of truth and a second set of provenance problems.
5. **S5's umbrella and S5a overlap.** `t_9c063ef1` was written before the relay framing question existed and specifies both a port-demux mode and a framed TCP/443 mode. Decision: `t_8cf58e0d` (S5a) owns the relay map and the framed protocol; `t_9c063ef1` owns the data-plane implementation and is now gated on the framing decision (`t_429aca04`) and the map (S5a) via board edges rather than prose.
6. **P5 is not a duplicate of R2.1/R2.2.** R2 makes the channel safe and the key material absent; P5 makes the product surface authorise, scope, and audit. The one thing that must not be duplicated is a second TLS listener.

### 10.2 Sequencing decisions this task made (previously unspecified)

- **Base rule.** All new feature work bases on `t_40ef4db5`; the R2 cards get that edge added. Rationale: §3.1 + §3.2.
- **P1 exception.** Verified collision-free file; if the network train slips, P1 continues alone rather than waiting.
- **`100.64.0.100` reservation** must be added to the IP allocator work *inside* `t_ee7697a8` (S6b), not after P4 — a reserved address that the allocator can hand out is a self-inflicted outage ([12] §9.2). P4 is a child of S6b accordingly.
- **Exit-node DNS semantics** (N10) are tested in P2 only once S3 exists; P2 ships the policy fields, and the exit-node interaction carries a documented "unverified until S3" marker.

### 10.3 Deferred items with explicit triggers

| Item | Trigger to create a card |
|---|---|
| SSH via short-lived certs | R2.7 + R2.8 + R2.3 all merged (the CA, the audit sink, and the policy evaluator must exist) |
| Funnel analogue | relay (S5a) + Serve (R2.8) merged **and** an abuse/rate-limit policy written — not before |
| Taildrop analogue | vendor drops alpha status **and** same-user identity exists (R2.4) |
| P8 flow visibility | only if `netcheck`/`ping` diagnostics (P7) fail to answer the operator's real question |

### 10.4 Disposition needed on the four blocked cards

`t_182adb95` (peer identity propagation), `t_2d878af3` (S2), `t_73ceb5df` (S4), `t_2c659c24` (S6) are `blocked` for execution reasons — "iteration budget exhausted (60/60)" and "managed worker lost" — not for design reasons, and their branches report green suites. Their code is exactly what `t_40ef4db5` is supposed to merge. Two honest options, and the operator should pick one rather than let them rot:

- **Close as integrated** once the network train contains their commits (recommended: less duplicated review), or
- **Resume** them with `max_runtime_seconds`/iteration budget raised, accepting that they will conflict with the train they were supposed to feed.

This is recorded as a comment on `t_40ef4db5` rather than as a new card.

### 10.5 Five operator rulings this plan depends on but cannot make

`t_a406b54c` is collecting them (from the ADR audit). Each one changes card order or card content, so the roadmap is provisional until they are answered:

| Ruling | Options | What it changes here |
|---|---|---|
| Q1 subnet routing: NAT vs routed | SNAT at the router, or advertise routes and rely on the remote LAN's gateway | S2b acceptance criteria and the ACL enforcement point (router nftables FORWARD vs netmap filter) |
| Q2 may the directory server be an exit node | yes / no (recommended no: the control plane must not also be the traffic path) | S3 card scope; if yes, S3 grows a control-plane-availability dependency nobody has modelled |
| Q3 mesh size `/24` vs `/10` | 100.64.0.0/24 today | **P4's reserved address `100.64.0.100`** and the allocator exclusion in S6b; a /16 or /10 move must keep the address reserved |
| Q4 IPv6-first before NAT traversal | IPv6-first, or IPv4 CGNAT with NAT traversal | If IPv6-first wins, **AAAA moves from P1's "NODATA" case to P1's "must answer" case** — a materially different P1, not a rewrite |
| Q5 canonical directory-server host | which box is authoritative | DNS materialisation, HA standby, and every acceptance test that names a host |

Nothing in §6 breaks if these land late, but two of them (Q3, Q4) change what P1 and P4 *are*, and P1 is the card I recommended starting immediately. If Q4 is still open when P1 starts, P1 should implement the dual-stack-correct behaviour (NODATA for an AAAA query on an A-only name, real AAAA once the allocator emits v6) so it is right either way.

---

## 11. Risks that would change the plan

| Risk | Signal | Response |
|---|---|---|
| Integration train never converges | `t_40ef4db5` repeatedly conflicted; `server.py` is the collision point in all six branches | freeze new branches, integrate two branches at a time, and let P1 (dns-only) carry the schedule |
| Identity rewrite stalls (R2.2) | key-escrow removal keeps being deferred | P5 still closes `get_keys` at the API layer; do not let P5 wait on the rewrite if it becomes the blocker |
| The 10-Pi fleet breaks on the wire change | any node fails to re-enrol after R2.2 | dual-accept window is mandatory in R2.2/R2.3, tested at L2 before merge |
| DNS adapter harms a host | any `pkill`-class behaviour reaches a Pi | G5 + G7 + P1-gates-P3 |
| Scope creep toward parity for its own sake | P8, R2.6, Funnel being pulled forward | the operator's stated preference is compounding lab value over peak features; lock, flows and Funnel are all deferred for that reason |
| Over-engineering P8 | nobody reads the flow table after a week | cancel P8; keep path-labelled metrics |
| The leaked key is treated as "already handled" | `t_73a31da5` sits behind features because it rewrites history | rotate first (no history rewrite needed to rotate); treat the history rewrite as a separate, operator-approved step |

---

## 12. Limitations and what is not verified

1. **No Tailscale client was run** in R1, R2, R3 or here. Every parity statement is vendor documentation, date-stamped per page; where the vendor itself hedges (resolver ordering, flow-log field trust) the hedge is quoted, not resolved.
2. **No data-plane behaviour was measured.** Relay, port mapping, NAT traversal and HA failover have never executed on shomescale hardware; their acceptance criteria are executable designs, not results.
3. **`[unverified]` numbers** carried forward from the parents: >90 % direct-connection success, P7–P9 latency/size targets, P8 overhead thresholds. They must be replaced with lab measurements before the cards that contain them are marked done.
4. **Board state is a snapshot, and it moved while this was written.** Two cards landed mid-task and are incorporated above: `t_73a31da5` (leaked-key remediation) and `t_a406b54c` (operator decision memo). The wave assignments are correct as of 2026-12-21 and are re-derivable from the card graph (§9's edges are enforced by the board, not by this text).
5. **The 81-test baseline is unit/logic only** with `wg` mocked — it proves the refactor surface, not the datapath.
6. **Ordering claims about Tailscale's control-plane transport are deliberately absent.** The 2021 blog describes long-poll; the 2026 post describes a message bus; the current wire format is not public ([10] §2.1, §7).

---

## Sources

Sources marked `file://` are the parent research deliverables of this same board, each with its own date stamp and its own (larger) evidence ledger. Vendor pages were fetched in this task on 2026-12-21 and carry the page's own `Last validated` stamp.

[1] https://tailscale.com/docs/reference/connection-types — Connection types (Last validated 2026-06-01)
[2] https://tailscale.com/docs/reference/dns-in-tailscale — DNS in Tailscale (Last validated 2026-11-09)
[3] https://tailscale.com/docs/features/route-selection — Route selection (Last validated 2026-10-07)
[4] https://tailscale.com/docs/features/peer-relay — Tailscale Peer Relays (Last validated 2026-02-04)
[5] https://tailscale.com/docs/features/access-control/grants — Grants (Last validated 2026-07-24)
[6] https://tailscale.com/docs/reference/tailscale-api — Tailscale API (Last validated 2026-06-24)
[7] https://tailscale.com/docs/features/logging/audit-logging — Configuration audit logging (Last validated 2026-01-05)
[8] https://tailscale.com/docs/features/magicdns — MagicDNS (Last validated 2026-01-05)
[9] https://tailscale.com/docs/features/taildrop — Taildrop (Last validated 2026-01-05)
[10] file:///root/.hermes/kanban/attachments/t_95a4c2c0/shomescale-r1-research-delta.md — R1 control plane / NAT / relay / HA research delta, t_95a4c2c0 (2026-12-21, 28 sources)
[11] file:///root/.hermes/kanban/attachments/t_31943e6b/shomescale-r2-identity-acl-design.md — R2 identity / ACL / lock / SSH / ingress design, t_31943e6b (2026-12-20, 23 sources)
[12] file:///root/.hermes/profiles/researchkat/artifacts/shomescale-r3-product-plane.md — R3 client UX / MagicDNS / API / observability / packaging, t_1a6d9a93 (2026-12-20, 26 sources)
