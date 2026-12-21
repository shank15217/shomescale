# Design documents (point-in-time)

Design docs here are **frozen at a baseline commit**. They describe intent at that commit, not the
current code. When the code moves, the design does not get edited — a new design supersedes it and
an ADR records the decision.

Status: **migration pending (P1 of `docs/README.md` §4).** The two source documents currently live
as kanban attachments, not in the repo, so repo readers cannot see them. Their canonical text is
copied here in P1 with the provenance header shown below; until then the ADRs cite them by card.

| File (planned) | Source | Card | Baseline commit | Lines | Written by |
|---|---|---|---|---|---|
| `networking-design.md` | `shomescale-networking-design.md` (kanban attachment) | `t_05848605` | `e5a0e17` | 880 | researchkat |
| `deployment-operations.md` | `deployment-operations-design.md` (kanban attachment) | `t_a18d5608` | `e5a0e17` | 276 | programmerpaul |
| `threat-model.md` | `docs/THREAT_MODEL.md` (staged, uncommitted, on `integration/security-train`) | `t_4ccdc1b6` | — | — | programmerpaul |

## Provenance header to prepend on copy

```markdown
> **Frozen design — baseline `<commit>`, <date>.**
> Source: <card id> attachment `<filename>`.
> This document is history: it describes intent at the baseline commit and is not maintained.
> Current decisions live in `docs/adr/`; current behaviour lives in the code.
```

## Known corrections to carry into the copy (from the baseline audit)

- `networking-design.md` §1 states "ROADMAP says 64 — ROADMAP is stale". That was true at `e5a0e17`
  and is fixed at `de20b84` (both README and ROADMAP say 81). Add a correction note on copy.
- `deployment-operations.md` §1 says the live private key is committed **at `e5a0e17`**. It is in
  git history (`22a2eb9`), not in the `e5a0e17` tree, and the same key is still untracked on disk.
  Add a correction note on copy; the remediation (rotate + purge) is unchanged.
- `deployment-operations.md` §13 Stage 0 prescribes `python -m unittest discover tests`; the suite
  is pytest-collected. Use `uv run pytest tests/ -q`.

See `docs/audit/2026-12-20-baseline-audit.md` §3.3–3.4 for evidence.
