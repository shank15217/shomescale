# ADR-0014: Reserved mesh addresses belong to the allocator, and the allocator is not safe today

- **Status:** Proposed — the *exclusion* half is unconditional; the *pool size* half is blocked on Q3 (`/24` vs `/10`)
- **Date:** 2026-12-21 (UTC) / 2026-12-20 (EST)
- **Deciders:** design `t_05848605` §4.2.4/§4.4.2 (reserves), R3 §6 decision 1 (stub address), R4 §10.2
  (delegation), longtermlarry (this record), operator (Q3)
- **Cards:** allocator owner `t_ee7697a8` (S6b); dependent `t_d5c2e80d` (P4, child of S6b); pool size
  `t_2c659c24` (S6) and `t_2d878af3` (S2's second copy of the prefix)

## Context

The mesh is `100.64.0.0/24` (`shared.py:9-10`: `INTERNAL_NETWORK = "100.64.0.0"`, `INTERNAL_NETMASK = 24`)
and the allocator is an in-process counter (`shomescale_store.py:28`, `:132-133`, `:149`):

```python
prefix = shared.INTERNAL_NETWORK.rsplit(".", 1)[0]     # "100.64.0"
internal_ip = f"{prefix}.{self.ip_counter}"            # first registration -> 100.64.0.1
self.ip_counter += 1
```

Two addresses in that range are **already reserved by design**, and neither is excluded from allocation:

1. **`100.64.0.254`** — the observer beacon. `shomescale-networking-design.md` §4.4.2 line 305:
   `AllowedIPs = 100.64.0.254/32  # a reserved /32, never allocated to a node`, repeated in the client
   config at line 534. The design's own lease SQL (line 412) is
   `FROM generate_series(1, 254) g` — inclusive of 254 — so the design contradicts itself.
2. **`100.64.0.100`** — the device-local stub resolver (R3 §6 decision 1, "Quad100" pattern), fixed as
   inherited scope in P4 `t_d5c2e80d`.

Arithmetic on the current counter (computed, not estimated): the **100th** distinct registration is
allocated `100.64.0.100`; the **254th** gets `100.64.0.254`; the **255th** gets `100.64.0.255` (subnet
broadcast); the **256th** gets the string `100.64.0.256`, which is not a valid IPv4 address. There is no
exhaustion check anywhere between `shomescale_store.py:126` and `:150`. So on `main` today, a 100-node
mesh silently hands a real node the address P4 wants for the stub resolver, and a 256-node mesh emits an
impossible one.

**And the delegation is currently a hole.** P4's body says "The allocator exclusion belongs to S6b
(`t_ee7697a8`), not to this card" — and S6b's body (verified 2026-12-21) contains no reserved-address
requirement at all: it says only "keep the Postgres `ip_leases` allocator … do not re-introduce an
in-process counter". The requirement was delegated to a card that does not carry it, while P4 is blocked
on S6b being `done`.

## Decision drivers

1. **A reserved address the allocator can hand out is a self-inflicted outage** (R4 §10.2, P4's own
   wording). The reservation is worthless unless the allocator refuses it.
2. **The requirement must live where the code is written.** Delegating a scope item to a card whose body
   does not contain it is how requirements disappear between `todo` and `done`.
3. **Reserved addresses are a register, not a fact scattered across three documents.** The design, R3 and
   P4 each invented one; a fourth will invent another.
4. **The pool arithmetic must be stated, not implied.** "254 peers" was repeated in the audit and the
   memo; the true allocatable count today is smaller and will change when the register is enforced.

## Considered options

| Option | Assessment |
|---|---|
| **A. Reserve nothing; document the addresses and trust operators** | Rejected. Already failed: the design's own SQL allocates the beacon address. |
| **B. A single reserved-address register owned by the allocator (S6b), asserted by a test, with dependent cards naming only the register** | **Chosen.** One owner, one test, one list. |
| **C. Give P4 its own exclusion logic** | Rejected. Two allocators (counter + leases) would each need the rule, and the rule would drift between them. |
| **D. Move the whole mesh out of `100.64.0.0/10` now** | Rejected for v1: Tailscale leases from the same block on these hosts (memo §2 Q3 evidence), so the collision is real, but a `/24` with a reserved register has ~250 slots — 8× the 30-node lab. Held as the correct migration if the fleet ever exceeds it. |

## Decision

**The allocator owns a reserved-address register, and every address in it is refused at allocation time
by a test.**

Register for `100.64.0.0/24` (the size half of this ADR waits on Q3):

| Address | Reserved for | Source |
|---|---|---|
| `100.64.0.0/32` | network address | IPv4 |
| `100.64.0.100/32` | device-local stub resolver + settings surface (P4) | R3 §6 decision 1; `t_d5c2e80d` |
| `100.64.0.254/32` | observer beacon, deliberately unhandshakable | design §4.4.2 (lines 305, 534) |
| `100.64.0.255/32` | broadcast | IPv4 |

Allocatable: `.1`–`.253` minus `.100` = **252 addresses** (computed: 254 addresses in `.1`–`.254`, minus
the two reserved ones no node may hold).

Consequences of the decision for the cards:

- **S6b (`t_ee7697a8`) carries the register, the exclusion, AND an exhaustion guard** (refuse rather than
  emit `.255` or `.256`). Its body must say so before it is dispatched.
- **P4 (`t_d5c2e80d`) names the register, not the number**, and stays a child of S6b.
- **Any future reserved address is added here first**, then to the allocator, in the same PR.
- **The pre-S6 counter allocator is not patched in this ADR's name.** On `main` it is a 4-line guard; it
  will be superseded by the lease table, and a guard added to code that is about to be deleted invites a
  merge conflict for no durable gain. Recorded as a finding, not a fix (this branch changes no source).

## Consequences

**Positive**
- The beacon and the stub resolver cannot be handed to a node by construction, and the refusal is a test.
- One list to change when Q3 (`/24` vs `/10`) is answered.

**Negative / costs**
- Two addresses leave the pool. At `/24` that is 1% of capacity — irrelevant at 30 nodes, worth knowing at 200.
- The `series(1, 254)` SQL in the frozen design will look correct to a reader who does not read this ADR;
  `docs/design/README.md` carries the correction pointer.

**Follow-ups**
- The `/24` prefix is restated in a second place, `shomescale_prefix.py:20` on the S2 branch
  (`MESH_PREFIX = ip_network("100.64.0.0/24")`, deliberately re-declared to avoid an import cycle). Any
  prefix change must edit both or the mesh-overlap guard and the allocator disagree (memo §2 Q3).

## Verification / exit criteria

| Check | Gate |
|---|---|
| Refusal | a test registers peers until the allocator is asked for every reserved address; each is refused, never assigned |
| Exhaustion | registration past the last allocatable address returns a typed error, and no peer holds `.0`, `.100`, `.254` or `.255` |
| Agreement | `shomescale_prefix.py`'s prefix equals `shared.INTERNAL_NETWORK`/`INTERNAL_NETMASK` (asserted, not reviewed) |

## Open questions

- **Q3** — `/24` (implemented) or `/10` (the architecture HTML's claim)? The register is written for
  `/24`; a `/10` decision re-opens it in full (the memo's recommendation is to stay `/24` and fix the HTML,
  which this branch does).
- Is the beacon address better reserved as a *dedicated peer* with a real key (no reservation needed) than
  as a reserved `/32` nobody holds? The design chose the deliberately-unhandshakable variant; ADR-0006
  should confirm it when the ladder lands (`t_64ade272`).

## References

- `shomescale-networking-design.md` §4.2.4, §4.4.2 (lines 300–314, 405–415, 528–536), design card `t_05848605`.
- `shared.py:9-10`, `shomescale_store.py:28,126-150` at `main@de20b84`.
- `docs/decisions/2026-12-20-operator-rulings.md` §2 Q3 (253-vs-254 finding, `.100` reservation, Tailscale
  coexistence evidence).
- `docs/design/r4-parity-roadmap.md` §10.2 (delegation to S6b).
