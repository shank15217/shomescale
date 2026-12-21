# Operator decision memo — Q1–Q5 parity rulings

- **Status:** Proposed — awaiting operator signature (§6)
- **Date:** 2026-12-20 · **Author:** longtermlarry (docs/ADR owner)
- **Base:** `main@de20b84` · **Branch:** `docs/audit-parity-adr` · **Evidence:** `docs/audit/2026-12-20-baseline-audit.md`
- **Inputs read:** the audit branch ADR skeleton (0001–0010), `docs/roadmap.md`, the two design attachments
  (`networking-design.md`, `deployment-operations-design.md`), and the unmerged S1/S2/S4/S6 branches.
- **Scope:** decisions only. Nothing here was applied: no source edited, no service started, no state
  changed on any host. Read-only environment probes on this host are labelled in §1.

ADR-0001 puts the operator in the `Deciders` field of five rulings. Until they are answered, five ADRs stay
`Proposed`, `docs/topology.md` cannot exist, and the S2/S3/S6 stages cannot leave their branches. This memo
exists to make each answer a ten-minute yes/no instead of a design review.

---

## 0. The five answers being asked for

| # | Question | Recommended answer | Unblocks | Cost of the recommendation |
|---|---|---|---|---|
| **Q1** | Subnet routing default: NAT or routed | **`nat` default, `route` per-prefix opt-in** (matches shipped code) | S2 → Accepted, ADR-0004 | ADR-0004's text must change (it says `route` default); README must state the NAT default *and* what it costs |
| **Q2** | May the directory server be an exit node | **No — not in v1, and not on the same host instance ever** | S3 card creation, ADR-0005 | One extra always-on node for exit duty; a server-side refusal rule |
| **Q3** | Mesh size `/24` or `/10` | **`/24` for v1; fix the HTML. Do not go `/10`.** | S6 schema, ADR-0008 | None now; keeps a migration door open (§2 Q3) |
| **Q4** | IPv6-first before NAT traversal | **No — keep S4 as designed**; v6 leak policy is still a gate | S4 ordering, ADR-0001/0006 | None; one honest v6 stance written down |
| **Q5** | Canonical directory-server host | **orange-pi01 (192.168.35.209), LAN-only v1.** VPS becomes the *public observer/relay tier*, not a second server identity | `docs/topology.md`, S0 firewall assumptions | Roaming nodes are out of scope for v1 "supported" |

If the operator signs §6 as-is, the changes in §5 are the whole blast radius. Nothing else in the roadmap
depends on a ruling.

---

## 1. Evidence base

Retrieved, not recalled. Line references are at the commits named.

| Fact | Source | How it was established |
|---|---|---|
| Mesh plan is `/24`, allocation is `${"100.64.0"}.<counter>` | `shared.py:9–10`, `shomescale_store.py:28,132–133,149` | read at `abae717` |
| `wg0` address mask comes from `INTERNAL_NETMASK` | `client_wireguard.py:144` | read at `abae717` |
| `/24` is restated a second time in the S2 prefix validator | `feat/s2-subnet-routing-t_2d878af3:shomescale_prefix.py:20` | read on branch |
| First peer gets `100.64.0.1` (`ip_counter = 1`) ⇒ 254th gets `.254` | `shomescale_store.py:28,133` | read |
| `.254` is reserved for the observer beacon, "never allocated to a node" | design §4.4.2 | read (card `t_05848605`) |
| S2 **ships `nat` as the default**, in three places | `server.py:44` (`req.get("mode","nat")`), `shomescale_routes.py:125` (`approve_route(..., mode="nat")`), `client_router.py:209` (`rules.get("mode") or "nat"`) | read on branch |
| S2 L2 tests prove **both** modes (`test_subnet_route_installs...`, `test_nat_mode_masquerades`) | `tests/test_netns_s2.py:279,413` | read on branch |
| Default-route advertisement is already refused on `wg0` | `shomescale_prefix.py` `REFUSE_CODES` + `default_route` branch | read on branch |
| Router-side enforcement drops disallowed sources (T4/T5) at the forward chain | `tests/test_netns_s2.py:300,328`; `shomescale_nft.py` | read on branch |
| S4's beacon endpoint **defaults to the server host** on UDP `:3478` | `client_nat.py:45,53` (`beacon_endpoint_for(server_host)`) | read on branch |
| Server host claims: Hetzner VPS (README:147), Rocky 9 VM `.141` (README:148, HTML:198), orange-pi01 (deployment design §2) | README, HTML, design | read; **no packaging unit, script or address for either non-Pi host exists in the tree** |
| This host is `orange-pi01`, `192.168.35.209/24`, static default via `192.168.35.1` | live read-only probe | `hostname`, `hostname -I`, `ip -4 addr` |
| **No global IPv6 here**: only ULA `fd28:b28e:e02a:d076::/64` on the LAN NIC (+ Tailscale ULA on `tailscale0`); no v6 default route; `net.ipv6.conf.all.forwarding=0` | live read-only probe | `ip -6 addr`, `ip -6 route`, `sysctl` |
| **Tailscale is active on this host and already occupies the CGNAT pool**: `tailscale0` up with `100.79.133.96/32`; table 52 holds `100.74.109.48`, `100.76.194.35`, `100.100.100.100`, `100.111.42.93`, `100.124.115.30` | live read-only probe | `ip route show table 52`, `systemctl is-active tailscaled` |
| No `wg` interface exists on this host yet (`/usr/bin/wg` present) | live read-only probe | `ip link show type wireguard` |

Two things I could **not** verify and therefore do not assume: whether `192.168.35.141` exists, and whether any
Hetzner VPS is provisioned. Both are [unverified]; a ruling on Q5 does not require knowing them.

---

## 2. Rulings

### Q1 — Subnet routing: NAT or routed?

**What is being decided:** the return path for a prefix advertised by a router node — `masquerade` onto the
router's LAN address (`mode=nat`) or no NAT with a route installed on each LAN host (`mode=route`). It is
**per-prefix**, already implemented both ways, and both are proven in netns. So this is a *default* decision,
not a capability decision.

| Option | Tradeoffs | Security | Complexity |
|---|---|---|---|
| **A. `route` default** (design §4.2.4 recommendation) | True source IPs at LAN hosts; per-host ACLs possible later; cleanest logs. Requires a route (static or DHCP `option:121`) on **every** LAN host that must be reached | Best: the LAN host can see and filter real peers independently | Highest ops dependency: needs DHCP control *and* cooperation from appliance firmware |
| **B. `nat` default** (what the branch ships) | Zero LAN changes; works toward printers, NAS, IoT, cameras — the devices you cannot route. LAN host sees the router as source | Equivalent *access* control: the ACL is enforced on the router's forward chain either way (T4/T5). Weaker *attribution*: LAN-side logs cannot distinguish peers, and a compromised router can present any mesh source to the LAN | Lowest: one ruleset on the router node |

**Recommendation: B — `nat` by default, `route` as an opt-in per prefix, documented as preferred where the
operator controls DHCP *and* every reach target is routable.**

The design prefers `route` "whenever the operator controls the LAN, which in a homelab they do". I think that
reasoning is half right and lands on the wrong default here: the operator controls the *hosts that are already
mesh nodes* (the 10 Pis), and those never need a route — they reach the LAN peers directly. The hosts that
need subnet routing are precisely the ones that cannot take a route: the NAS, the printer, the doorbell, the
heat-pump controller. Meanwhile the ACL that actually protects the LAN is on the router's forward chain in
both modes, so `route` buys attribution, not access control.

**What this changes (shipped code already agrees — the ADR does not):**
- `docs/adr/0004-subnet-routing.md` §Decision: "Mode is `route` by default pending Q1" → **`nat` by default,
  `route` opt-in**, and move Q1 out of Open questions into Decision.
- `docs/roadmap.md` §4 row Q1; S2 status line.
- Card `t_2d878af3`: approval runbook must state the default, and README's subnet-routing wording must say
  "masqueraded by default; source IPs are not preserved". No code change.
- **No code change is required** — but this is a coincidence to be aware of, not a design: three call sites
  independently default to `"nat"` (`server.py:44`, `shomescale_routes.py:125`, `client_router.py:209`).

**Falsifier:** if `192.168.35.1` supports RFC 3442 `option:121` [unverified] *and* every host the operator wants
to reach through the mesh is a Debian box with root, `route` becomes the better default and ADR-0004 should be
written that way. Flip is per-prefix either way — this is the cheapest of the five rulings to revisit.

---

### Q2 — May the directory server be an exit node?

| Option | Tradeoffs | Security | Complexity |
|---|---|---|---|
| **A. Yes, same host instance** | One always-on node does both jobs; no extra hardware | The host that holds identity, approvals and ACLs also sees all client traffic — the escrow problem returns by another door. A wedged kill switch or rp_filter on this host removes the control plane for **every** node at once (the T7 failure, at fleet scale) | Two roles sharing one routing table, one `nft` ruleset, one reboot policy |
| **B. No (dedicated exit node)** | Exit duty moves to a node that can be sacrificed — a $100 board, rebooted freely | Identity and interception stay separated; breaking the exit cannot break coordination | One more host; exit-node runbook is per-host anyway (ADR-0005) |
| **C. Yes, but only via `wg-exit0` + separate approval + threat-model sign-off** | Middle path; keeps the option without the default | Best of A if the threat model is honestly rewritten: "the operator has accepted a universal MitM" | Highest: two roles, two guardrails, one host |

**Recommendation: B — no. Not in v1, and not on the same host instance even later.**

Three reasons, in order of weight:
1. **Availability, not just privacy.** The exit node is the feature most likely to break a host's routing
   (control-path bypass, rp_filter, kill switch, `ip_forward` ordering — design §4.3.2–4.3.5). On the server,
   that failure mode is *fleet-wide and unrecoverable remotely*. ADR-0009's armed revert protects one node;
   nothing protects a fleet whose server is the node that reverted wrong.
2. **Blast radius on the actual host.** orange-pi01 is this deployment's gateway, runs `tailscaled`, and hosts
   other services (observed, §1). A stuck kill switch there drops the household's internet *and* the Tailscale
   management path simultaneously.
3. **It is cheap to say no.** The exit node is the only feature whose duty can be offloaded to a node that
   does nothing else. There is no single-host deployment in this lab that forces the trade.

Already enforceable at near-zero cost: the S2 validator refuses default-route advertisements on `wg0`
(`shomescale_prefix.py`, `default_route`). S3 only has to add one server-side rule — *refuse to approve a
default-route advertisement whose advertiser is the server's own node UUID* — which turns the ruling into
code rather than a doc promise.

**What this changes:** ADR-0005 §Decision and §Drivers ("may not be an exit node by default" → "may not be an
exit node"); `docs/design/threat-model.md` (trust boundary unchanged); create the **S3 card** with the
self-approval refusal as an acceptance criterion; `docs/roadmap.md` §4 Q2 row and S3 status.

**Falsifier:** a deployment with exactly one always-on reachable host and no spare node. Then C, with the
threat model rewritten in the same PR — never A silently.

---

### Q3 — Mesh size: `/24` or `/10`?

| Option | Tradeoffs | Security | Complexity |
|---|---|---|---|
| **A. Keep `/24`** (implemented) | 254 addresses, ~253 usable (see below), 8× headroom over a 30-node lab | Smallest blast radius for the `mesh_overlap` guard and for coexistence with anything else in CGNAT space | Zero |
| **B. `/10`** (HTML claim) | 4.2M addresses; needs a real allocator before it means anything | A `/10` on-link route inside `100.64.0.0/10` — **the same pool Tailscale allocates from** — on a host that already runs `tailscaled` | Edits in 5 code sites + ADR-0008 lease SQL + DNS + many tests; effectively forces S6 first |
| **C. `/24` now, configurable prefix later** | The truthful version of A | Same as A today | Small: turn two constants into config at a natural point |

**Recommendation: A now — and explicitly record *why not* `/10`, so it stops being re-proposed.**

`100.64.0.0/10` is not free space in this deployment. Tailscale — the thing shomescale is being built
alongside — allocates node addresses from exactly that block, and on this host it already holds `100.74.109.48`,
`100.76.194.35`, `100.111.42.93`, `100.124.115.30` plus the `100.100.100.100` magic-DNS route. A `/10` mesh
means `wg0` carries an on-link `/10` in the main table over a range a second overlay is actively using. Even
at `/24` the two can collide when Tailscale happens to lease `100.64.0.x`; at `/10` they collide by
construction.

If the mesh ever needs more than 253 addresses, the right move is **out of `100.64.0.0/10` entirely** (e.g. a
`10.x` block or a ULA), not deeper into Tailscale's pool. That is a migration, so it should be a deliberate
decision with an ADR, not the HTML's accidental `/10`.

**Two concrete findings the ruling also closes:**
- The `/24` is restated in a **second** place that the first audit did not flag:
  `shomescale_prefix.py:20` (`MESH_PREFIX = ip_network("100.64.0.0/24")`, deliberately re-declared to avoid an
  import cycle). Any future prefix change must edit both, or the mesh-overlap guard and the allocator disagree.
- **At `/24` the pool is 253, not 254.** `ip_counter` starts at 1 (`shomescale_store.py:28`) so the 254th
  registration is allocated `100.64.0.254` — the address design §4.4.2 reserves for the observer beacon and
  states is "never allocated to a node". ADR-0008's proposed lease SQL (`generate_series(1, 254)`) would hand
  it out. Whichever way Q3 goes, the reserved `/32` must be excluded from allocation and asserted by a test.

**What this changes:** ADR-0008 §Open questions → Decision; lease SQL excludes the reserved `/32` and states
the usable count; `shomescale-architecture.html:295` (`100.64.0.0/10`) corrected to `/24` with a drift banner;
`docs/topology.md` states the plan and the reserved address; `docs/roadmap.md` §4 Q3 row; card `t_2c659c24`
(HA branch) inherits the corrected lease table.

**Falsifier:** a decision to run a fleet larger than ~250 nodes, or to retire Tailscale on mesh hosts. Either
one is a re-open, not a quiet edit.

---

### Q4 — Should IPv6-first come before NAT traversal?

| Option | Tradeoffs | Security | Complexity |
|---|---|---|---|
| **A. Keep S4 as designed** (v4 observed endpoints) | Works with the network the lab actually has | Unchanged | Already in branch (189 collected tests) |
| **B. Sequence IPv6-first before S4** | Deletes most of S4 *if* nodes have globally routable v6 | v6 needs its own leak policy before it can carry a default route | A new stage ahead of S4, plus dual-stack plumbing in a v4-only codebase (`validate_prefix` refuses non-v4 outright) |
| **C. Defer v6, write down the stance** | Honest, cheap | v6 leak policy still required for S3 | Least |

**Recommendation: A/C — keep S4 where it is and write the v6 stance down.**

The premise of IPv6-first is that nodes have routable v6. On the actual deployment they do not: this host has
only a ULA (`fd28:b28e:e02a:d076::/64`) on the LAN and a Tailscale ULA on `tailscale0`, no v6 default route,
and v6 forwarding disabled. A ULA prefix does not traverse a NAT or reach a remote node, so v6 cannot replace
NAT traversal for the home fleet. Meanwhile `shomescale_prefix.py` refuses non-IPv4 prefixes by design
(`not_ipv4`), so v6 is not a flag flip in any stage.

The stronger observation is about **S4's value, not its ordering**: 10 of the 11 nodes sit on the same
`192.168.35.0/24` as the server and already connect directly via the local-mesh shortcut
(`client_daemon.py:115`, `client_wireguard.py:134–171`; README claim R4 = PARTIAL, audit §3.1). Observed-endpoint
discovery only earns its keep for a node that is *outside* that LAN. So the real question behind Q4 is not
"v4 or v6" but "how many roaming nodes will there be" — and if the answer is "few, occasionally", S0 and S6
deserve the effort before S4 does.

**What this changes:** ADR-0001 option D from "deferred, needs an operator answer" → "answered: no v6 in the
deployment today; revisit if a global prefix appears"; ADR-0006 §Open questions (Q4) closed with the evidence
above, and its README-honesty obligation kept; ADR-0005 keeps the v6 leak policy as a **gate**, not an
open question (design §4.3.6: half-tunnelled v6 is a leak); `docs/roadmap.md` §4 Q4 row and the non-goals list
(§6, "IPv6-first traversal until Q4 is answered" → "answered 2026-12-20: not now, for the reason above").

**Falsifier:** the ISP starts delegating a stable prefix, or the canonical server moves to a VPS with global v6
and most nodes begin to roam. Then v6-first is the cheaper path and S4 should be re-scoped rather than
finished — re-answer at the S5 gate (relay selection is where a v6 path would change the design).

**One coupling worth naming while ruling:** S4's beacon endpoint defaults to the **server host** on UDP
`:3478` (`client_nat.py:53`, `beacon_endpoint_for(server_host)`). With Q5 answered as "server is LAN-only",
the observed tuple for any node that can reach that listener is a LAN tuple — useful for nothing, because
those nodes already have a LAN path. S4's roaming value therefore presupposes a **publicly reachable observer**.
That is the VPS's real job (Q5), and it is a reason to keep the observer tier separate from the identity tier.

---

### Q5 — Which host is the canonical directory server?

Today the tree makes four different claims: README diagram "Directory Server (Rocky 9)"; README §Deployment
"Hetzner VPS `debian-2gb-ash-1`" *and* "Local Test Server Rocky 9 VM `192.168.35.141`"
(`README.md:147–148`); architecture HTML "Rocky Linux 9 | 192.168.35.141 | Proxmox VM"
(`shomescale-architecture.html:198`); deployment design "orange-pi01" (§2). There is no packaging unit,
script, or address for either non-Pi host anywhere in the tree.

| Option | Tradeoffs | Security | Complexity |
|---|---|---|---|
| **A. orange-pi01 (192.168.35.209)** — design §2 | Already always-on, on the same `/24` as all 10 clients, static-addressed. No public exposure ⇒ roaming nodes cannot join | Deployment design §6 firewall allowlist (`192.168.35.0/24` + overlay) is only valid if the server stays on the LAN. Today's server is unauthenticated and hands out **private keys** (audit §4) — never expose it | One host, one backup target, one ops path |
| **B. Hetzner VPS** | Reachable from anywhere; survives the house losing power; the only way roaming nodes join pre-S5 | Puts a key-escrowing control plane on the public internet *now* — unacceptable before S0 | Adds a second environment, TLS, and a public attack surface |
| **C. Rocky 9 VM `.141`** | A convenient disposable test target | None — it is not a production host | None; but as "the server" it is a fiction |

**Recommendation: A now, with the host written as a *name*, not an address; and B promoted — after S0 — to the
"public observer/relay tier", which is what S4/S5 actually need.**

`orange-pi01` is the only host that is already always-on, reachable from every client, on the trusted `192.168.35.0/24`,
and has no public exposure to defend. The Hetzner claim has no artifact behind it in the repo [unverified as to
provisioning], and putting today's control plane there would be exactly backwards: it would publish a private-key
escrow service before S0 removes the escrow. `192.168.35.141` is a test VM and should be labelled one.

The VPS still has a job, and it is worth naming so it stops being smuggled back in as "the server": once S0 lands
(keys node-held, callers authenticated, TLS), a small public host is the right home for the **observer beacon
(`:3478`) and later the relay** — the two roles that genuinely must be reachable from outside the LAN. Keeping
that tier separate from the identity tier is the same separation Q2 asks for.

**What this changes:** create `docs/topology.md` (cannot exist before this ruling) with orange-pi01 as the server,
the VPS as observer/relay tier (post-S0), `.141` as a test VM; fix `README.md:10,147–148` and
`shomescale-architecture.html:198` to one statement + link; ADR-0001 §Follow-ups (Q5) closed — and its S0
network-isolation assumption restated as "server never listens on a WAN interface"; ADR-0002's TLS/pinning scope
confirmed as LAN-only for v1; deployment design §2/§6/§13 align; card `t_4ccdc1b6` (S0) firewall allowlist is now
grounded in a named host.

**Falsifier:** the operator wants roaming laptops/phones to join **before** S0 completes — then the honest answer
is "not supported yet", not a VPS. If roaming matters after S0, the ruling becomes "VPS is the server, orange-pi01
the LAN-side observer", and that is a deliberate second ruling, not an extension of this one.

---

## 3. What the five rulings do *not* settle

Stated so they are not mistaken for resolved:

- **Per-host ACLs inside an advertised subnet** (ADR-0004 open question) — independent of Q1; the ACL stays
  per-prefix in v1 either way.
- **Exit-node DNS/IPv6 leak default** (ADR-0005) — hard-fail vs warn; needed before the S3 gate, not before the card.
- **Lease retention** (30 days proposed, ADR-0008) and relay counter retention.
- **Postgres vs SQLite+replication for a 10-Pi fleet** (ADR-0008 option E) — a size judgement, not a Q1–Q5 ruling.
- **S4 fallback timer N** — a number to measure, not to decide.

---

## 4. Residual risk of these recommendations

| Risk | Why it is acceptable | Early warning |
|---|---|---|
| NAT default hides peer identity on the LAN | ACL enforcement is router-side in both modes; attribution loss is a debugging cost | A LAN-side investigation that needs to attribute a connection to a peer |
| No exit node on the server = one more host to keep patched | Exit duty can live on a lab Pi that is expected to break | Someone hacking `wg-exit0` onto the server "just for testing" |
| `/24` is inside Tailscale's pool | 253 usable, 8× headroom, and the collision is visible immediately (handshake fails, route exists) | A Tailscale peer appearing at `100.64.0.x` |
| No global v6 means the lab cannot exercise v6 paths | S3's v6 leak policy is a gate, so v6 cannot leak silently | ISP prefix delegation appearing in `ip -6 addr` |
| LAN-only server defers roaming | Honest scope beats a public unauthenticated control plane | A request to join from outside the LAN |

---

## 5. Change matrix (what to edit once §6 is signed)

| Ruling | ADRs | Roadmap / docs | Cards |
|---|---|---|---|
| Q1 | 0004: Decision + Open questions | `roadmap.md` §4, §5 (S2 row); README subnet-routing wording | `t_2d878af3` (approval runbook + README sentence) |
| Q2 | 0005: Decision, Drivers, Follow-ups | `roadmap.md` §4, §2 (S3 status); `design/threat-model.md` | **create S3 card** (self-approval refusal as acceptance criterion) |
| Q3 | 0008: Decision (lease SQL excludes reserved `/32`) | `roadmap.md` §4; `topology.md`; HTML `:295` + drift banner | `t_2c659c24` (lease table) |
| Q4 | 0001 (option D answered), 0006 (Q4 closed), 0005 (v6 leak = gate) | `roadmap.md` §4, §6 non-goals | `t_73ceb5df` (README "observed endpoints, not STUN punching") |
| Q5 | 0001 (Follow-ups), 0002 (LAN-only TLS scope) | **create `topology.md`**; README `:10,147–148`; HTML `:198`; deployment design §2/§6/§13 | `t_4ccdc1b6` (S0 firewall allowlist) |

Sequencing note: Q5 is the only one that blocks *other* work (S0's firewall assumptions and `topology.md`).
Q1/Q2/Q3/Q4 can be ruled in any order; **Q5 first** if the operator only signs one today.

---

## 6. Signature block

Approve by ticking; each line is one ADR moving to `Accepted` with the memo as its Decision record. Strike and
annotate any line to overrule the recommendation.

- [ ] **Q1** — subnet routing default is **`nat`**, `route` opt-in per prefix (ADR-0004)
- [ ] **Q2** — the directory server **may not** be an exit node (ADR-0005); S3 card created
- [ ] **Q3** — mesh stays `100.64.0.0/24`; HTML corrected; reserved `.254` excluded from allocation (ADR-0008)
- [ ] **Q4** — **no** IPv6-first sequencing; S4 stands; v6 leak policy remains an S3 gate (ADR-0001/0006)
- [ ] **Q5** — canonical server is **orange-pi01 (`192.168.35.209`)**, LAN-only for v1; VPS = public
      observer/relay tier post-S0; `.141` = test VM (`docs/topology.md`)

Signed: ______________________  Date: __________  Notes: ____________________________________

---

## References

- `docs/audit/2026-12-20-baseline-audit.md` — claim inventory, probes, branch landscape (this memo's evidence base).
- `docs/adr/0001`–`0010` — the decisions these rulings unblock.
- `docs/roadmap.md` §2 (stages), §4 (blocking rulings).
- Design attachments: `networking-design.md` §4.2.4, §4.3, §4.4.2, §4.6.2, §9, §10; `deployment-operations-design.md` §2, §6, §13.
- Branches inspected read-only: `feat/s2-subnet-routing-t_2d878af3`, `feat/s4-nat-traversal-t_73ceb5df`,
  `feat/ha-epochs-leases-t_2c659c24`; baseline `docs/audit-parity-adr@abae717`, `main@de20b84`.
