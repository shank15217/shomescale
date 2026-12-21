# shomescale documentation

This directory is the single home for the project's documentation. `README.md` at the repo root
stays the front door (what it is, how to run it in 60 seconds); everything that needs maintenance
lives here, next to the evidence.

**Status of this tree:** proposal + baseline audit + ADR skeletons for the Tailscale-parity work.
No source file is touched by this branch.

- **Baseline audit (read this first):** [`audit/2026-12-20-baseline-audit.md`](audit/2026-12-20-baseline-audit.md)
  — every falsifiable claim in README/ROADMAP/architecture HTML and both design attachments,
  checked against `main@de20b84`: 18 README claims, 13 HTML/ROADMAP claims, 11 networking-design
  claims, 6 deployment-design claims, plus four in-process probes.
- **Decision log:** [`adr/`](adr/README.md) — ten proposed ADRs covering parity scope, the S0
  security gate, the dataplane substrate, and each feature family in the staged plan.

---

## 1. Where the truth lives today (and why that is a problem)

| Fact kind | Today | Problem |
|---|---|---|
| Test count | README:35, README:132, ROADMAP:15, ROADMAP:53, HTML footer | five copies, two of them stale in the past; HTML still says 64 |
| Deployment target | README diagram (Rocky 9), README §Deployment (Hetzner + Rocky VM), HTML (Rocky `.141`), deployment design (orange-pi01) | four statements, no canonical owner |
| Security model | README Features, ROADMAP ✅, HTML "Security Model", two design docs | README claims two protections that the code does not provide (§4 of the audit) |
| Roadmap | ROADMAP.md | describes `main` only; nine branches of work are invisible |
| Protocol | README §Protocol, HTML panel | hand-copied; no link to the code that defines it |

## 2. Proposed structure

```
docs/
  README.md                     # this file — doc map, conventions, ownership
  architecture.md               # system architecture, module map, data flow, generation story for the HTML
  topology.md                   # canonical deployment targets, hostnames, overlays, ports (needs the DOC-2 ruling)
  testing.md                    # test tiers L0–L4, how to run each, authoritative counts (generated, not typed)
  roadmap.md                    # replaces ROADMAP.md gate-by-gate; includes "in flight" (branch, card, tests)
  adr/                          # decisions, one per file, immutable after acceptance
  design/                       # point-in-time design docs with provenance headers
    networking-design.md        #   <- t_05848605 attachment, baseline e5a0e17
    deployment-operations.md    #   <- t_a18d5608 attachment, baseline e5a0e17
    threat-model.md             #   <- t_4ccdc1b6 / integration branch docs/THREAT_MODEL.md
  operations/                   # runbooks that an operator follows at 2 a.m.
    install.md  upgrade-rollback.md  backup-restore.md
    rotate-keys.md  revoke-node.md  join-node.md  incident-leaked-key.md
  reference/                    # generated or code-linked reference
    protocol.md                 #   actions, auth, error codes (post-S0)
    cli.md                      #   server.py / client.py / shomescale-net
    feature-flags.md            #   features.json keys and defaults
  audit/                        # point-in-time audits, never edited after publication
```

**Why this shape:** audit and design are *append-only history*; architecture, topology, testing and
reference are *living documents with an owner*; operations is *procedure*; ADR is *decisions*. Each
class has a different update trigger, which is exactly what the current single README + one HTML
file cannot express.

## 3. Conventions

1. **Header block.** Every living doc starts with `Status / Owner / Last verified at <commit> /
   Update trigger`. If you cannot name the trigger, the doc is history — move it to `audit/` or
   `design/`.
2. **Counts carry their command.** "81 tests" is not a fact until it says
   `pytest tests/ --collect-only -q` and a commit. Prefer generating the number over typing it.
3. **One fact, one home.** README links, it does not restate. If a number must appear twice, the
   second copy is a link.
4. **Security claims need a gate.** No doc may claim a protection unless (a) a test asserts it on
   the real path, or (b) it is linked to an ADR that records the compensating control. The two
   FALSE claims in the audit existed because nothing enforced this.
5. **Design docs are point-in-time.** They keep their baseline commit in the header and are never
   silently updated; a new design supersedes with a new file plus an ADR.
6. **ADRs are immutable.** A changed decision is a new ADR with `Supersedes:`. See `adr/README.md`.
7. **Never commit secrets or state.** `config.json`, `peers.json`, `keystore.json`, `wg0.conf` are
   runtime; only `*.example.json` belongs in the tree. A key written into a doc is a bug: cite
   `sha256[:8]`, never the key.

## 4. Migration plan from today's layout

| Phase | When | Work | Gate |
|---|---|---|---|
| **P0 (this branch)** | now | create `docs/` skeleton, baseline audit, ADR log with ten proposed ADRs | review + merge |
| **P1 docs-only** | next, no code dependency | move both design attachments into `design/` with provenance headers; move `THREAT_MODEL.md` from the integration branch once committed; add the drift banner to `shomescale-architecture.html`; create `topology.md`, `testing.md`, `roadmap.md` as the new homes; README keeps only the quick start + links | no doc states a count it did not generate; HTML banner present |
| **P2 with S0 merge** | after the auth/identity train lands | rewrite README Features and Protocol against post-auth reality; flip the ACL/revocation claims; fill `reference/protocol.md`; move ADR-0002/-0003 to Accepted | each flipped claim links a merged card + a test |
| **P3** | after S2/S3 | generate `reference/*` from code/schema; generate the roadmap's "in flight" table from the board; decide whether the architecture HTML becomes a generated artifact or is retired | no hand-maintained duplicate counts remain |

## 5. Open decisions this tree cannot make (operator rulings)

Carried in the ADRs, listed here so they are not lost:

1. **Which host is the directory server** for the supported deployment (README says three different
   things; the design proposes orange-pi01). Blocks `topology.md`. See audit DOC-2.
2. **Mesh size target** — `100.64.0.0/24` (254 peers) as implemented, or the `/10` the HTML claims.
   Blocks ADR-0008 (HA / IP leases). See audit M10.
3. **Subnet routing mode default** — NAT-masquerade or routed with `option:121`. ADR-0004, design §10 Q1.
4. **May the directory server also be an exit node?** Design recommends no. ADR-0005, design §10 Q2.
5. **IPv6-first before NAT traversal?** Design §10 Q4 — cheaper than S4 if the real deployment has v6.

Options, tradeoffs, recommended answers and the resulting change list for all five: `decisions/2026-12-20-operator-rulings.md`.

## 6. Related

- Parity design and staged plan: `design/networking-design.md` (card `t_05848605`).
- Deployment/ops design: `design/deployment-operations.md` (card `t_a18d5608`).
- Live card tracker: kanban `shomescale` board (S0–S6 cards, plus the docs cards).
