# shomescale documentation

This directory is the single home for the project's documentation. `README.md` at the repo root
stays the front door (what it is, how to run it in 60 seconds); everything that needs maintenance
lives here, next to the evidence.

**Status of this tree:** baseline audit + decision log (14 ADRs) + parity design index + the frozen
Tailscale-parity plan + a live roadmap and a generated test-count home. Documentation only — no source file,
service or host is touched by this branch, and `main` is still `de20b84`.

## Start here

| If you want | Read |
|---|---|
| The map of the whole parity effort | [`design/parity-index.md`](design/parity-index.md) |
| What is done, in branch, blocked | [`roadmap.md`](roadmap.md) |
| Why a decision was made | [`adr/`](adr/README.md) |
| What the docs claimed versus what the code does | [`audit/2026-12-20-baseline-audit.md`](audit/2026-12-20-baseline-audit.md) |
| How many tests there are, and why that number | [`testing.md`](testing.md) |
| The operator decisions still open | [`decisions/2026-12-20-operator-rulings.md`](decisions/2026-12-20-operator-rulings.md) |
| The frozen plan the board is built on | [`design/r4-parity-roadmap.md`](design/r4-parity-roadmap.md) |

---

## 1. Where the truth lives (and what this tree fixed)

| Fact kind | Before | Now |
|---|---|---|
| Test count | five hand-typed copies (README ×2, ROADMAP ×2, HTML footer); the HTML said 64 while the suite was 81 | [`testing.md`](testing.md) — one home, every number carries its command; the four other copies now link to it |
| Deployment target | four contradictory statements (Rocky 9 VM, Hetzner, orange-pi01) | still open — it is ruling **Q5**, and it blocks `topology.md`. Nothing in this tree pretends otherwise |
| Security model | README claimed two protections the code does not provide | audit §4 records both as FALSE; ADR-0002 plus gates G1–G4 are the fix, and a doc may not claim a protection without a test or an ADR (rule 4 below) |
| Roadmap | `ROADMAP.md` described `main` only; thirteen branches were invisible | [`roadmap.md`](roadmap.md) — stages, waves, branch inventory, and "collected ≠ passing" stated once |
| Protocol | hand-copied into README and the HTML | still hand-copied; `reference/protocol.md` is an S0 obligation (§5 P2) |
| Parity scope | scattered across four research artifacts and card prose | [`design/parity-index.md`](design/parity-index.md) §3–§5: 68-row matrix, decision register, gate register |

## 2. What is in here

```
docs/
  README.md                     # this file — doc map, conventions, ownership, migration plan
  roadmap.md                    # STATUS: stages S0–S6, waves W0–W6, branches, rulings, obligations
  testing.md                    # COUNTS: tiers L0–L3, the command for every number, collected≠passing
  adr/                          # DECISIONS: 0001–0014, immutable after acceptance, index in README.md
  design/                       # INTENT, FROZEN: point-in-time designs + the parity index that maps them
    README.md                   #   provenance rules and the corrections to carry into each copy
    parity-index.md             #   the living map (index, not design — see its own header)
    r4-parity-roadmap.md        #   R4 plan, copied byte-identical behind a provenance header
  audit/                        # HISTORY, FROZEN: 2026-12-20 baseline audit
  decisions/                    # OPERATOR RULINGS: Q1–Q5 memo, unsigned
```

**Still to be created** (each blocked on something real, not on effort):

- `topology.md` — blocked on **Q5** (which host is the directory server).
- `operations/` runbooks (`install`, `upgrade-rollback`, `backup-restore`, `rotate-keys`, `revoke-node`,
  `join-node`, `incident-leaked-key`) — they belong with the cards that change the procedures (S0, S6, P9),
  not before it.
- `reference/protocol.md`, `reference/cli.md`, `reference/feature-flags.md` — generated from code or schema
  once S0/S1 land; writing them now would be a fourth hand-copied description of the protocol.
- `design/networking-design.md`, `design/deployment-operations.md`, `design/threat-model.md` — the sources are
  kanban attachments and one staged-uncommitted file, not repo content. Copying them is phase P1 and it has
  **not** run; `design/README.md` lists them as planned with a provenance header to prepend.

## 3. Conventions

1. **Header block.** Every living doc starts with `Status / Owner / Last verified at <commit> /
   Update trigger`. If you cannot name the trigger, the doc is history — move it to `audit/` or `design/`.
2. **Counts carry their command.** "81 tests" is not a fact until it says `pytest tests/ -q` and a commit.
   Prefer generating the number over typing it. `testing.md` is the only place that may state one.
3. **One fact, one home.** README links, it does not restate. If a number must appear twice, the second copy
   is a link.
4. **Security claims need a gate.** No doc may claim a protection unless (a) a test asserts it on the real
   path, or (b) it is linked to an ADR that records the compensating control. The two FALSE claims in the
   audit existed because nothing enforced this.
5. **Design docs are point-in-time.** They keep their baseline commit in the header and are never silently
   updated; a new design supersedes with a new file plus an ADR.
6. **ADRs are immutable.** A changed decision is a new ADR with `Supersedes:`. See `adr/README.md`. A
   correction to an ADR's *factual* claims that does not change the decision is recorded in the parity index
   drift register, not by editing the ADR.
7. **Never commit secrets or state.** `config.json`, `peers.json`, `keystore.json`, `wg0.conf` are runtime;
   only `*.example.json` belongs in the tree. A key written into a doc is a bug: cite `sha256[:8]`, never the
   key.

## 4. Migration plan

| Phase | When | Work | State |
|---|---|---|---|
| **P0** | done | `docs/` skeleton, baseline audit, ADR log | shipped on this branch (`abae717`) |
| **P1 docs-only** | done, except the copies | ADRs 0011–0014, rewritten ADR index, parity index, R4 copy, `roadmap.md`, `testing.md`, HTML corrections, README/ROADMAP count links | shipped on this branch; **the three design-doc copies and `topology.md` remain undone** (Q5 and the attachment move) |
| **P2 with S0 merge** | after the auth/identity train lands | rewrite README Features and Protocol against post-auth reality; flip the ACL/revocation claims; fill `reference/protocol.md`; commit `design/threat-model.md`; move ADR-0002/-0003 to Accepted | not started |
| **P3** | after S2/S3 | generate `reference/*` from code/schema; generate the roadmap's wave table from the board; decide whether the architecture HTML becomes a generated artifact or is retired | not started |

## 5. Open decisions this tree cannot make (operator rulings)

Carried in the ADRs, listed here so they are not lost. **The memo is unsigned**, so every "recommended"
answer is a recommendation:

1. **Which host is the directory server** for the supported deployment. README says three different things;
   the design proposes orange-pi01. Blocks `topology.md`. See audit DOC-2.
2. **Mesh size target** — `100.64.0.0/24` (254 peers) as implemented, or the `/10` the HTML claimed. This
   branch corrects the HTML rather than widening the mesh; the schema question stays open in ADR-0008/0014.
3. **Subnet routing mode default** — NAT-masquerade or routed with `option:121`. ADR-0004, design §10 Q1.
4. **May the directory server also be an exit node?** Design recommends no. ADR-0005, design §10 Q2.
5. **IPv6-first before NAT traversal?** Design §10 Q4 — cheaper than S4 if the real deployment has v6.
6. **Is any public inbound exposure acceptable?** Q‑R5.1 — recommends no (Serve-only). Gates `t_88c5feb9`.

Options, tradeoffs, recommended answers and the resulting change list for Q1–Q5:
`decisions/2026-12-20-operator-rulings.md`.

## 6. Related

- The living map of the parity work: [`design/parity-index.md`](design/parity-index.md).
- Networking design (880 lines, card `t_05848605`) and deployment/ops design (276 lines, card `t_a18d5608`) —
  kanban attachments, not yet in the tree.
- Live card tracker: the kanban `shomescale` board. Card ids in these docs are the durable reference; titles
  may change, ids do not.
