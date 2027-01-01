# Releasing shomescale

## Versioning convention (starting v1.0.0)

**v1.0.0** is the first versioned release (2026-12-31). From now on:

- Every release is an immutable annotated tag **`vX.Y.Z`** on `main` (`v1.0.0`, then `v1.1.0`, `v1.0.1`, …).
- Each release also keeps a branch **`release/vX.Y.Z`** pointing at the tagged commit for traceability and hotfix work.
- `shared.VERSION` in `shared.py` is the release source of truth. `pyproject.toml`,
  `packaging/debian/control`, and `packaging/rpm/shomescale.spec` must carry the same version;
  `packaging/build_packages.sh` stamps package metadata from `shared.VERSION` at build time.
- Ordinary development lands on `main` and targets the **next** version. Do not move an existing release tag.
  When the next version is cut, bump `shared.VERSION`, update `packaging/debian/control` and the rpm spec,
  tag `vX.Y.Z`, and create the matching `release/vX.Y.Z` branch.
- Deployments should install the packages from a tagged release; a deployment being prepared for the next
  release is a pre-release until that version is determined and tagged.

## Building the package

```bash
bash packaging/build_packages.sh /path/to/dist
```

This produces the combined client + coordinator package for the current version:

- `shomescale_<version>_all.deb` — installs the client CLI/daemon (`shomescale`, `shomescaled`),
  the coordinator CLI (`shomescale-server`), all runtime modules under `/usr/lib/shomescale`,
  and systemd units `shomescaled.service` and `shomescale-server.service`.
- `shomescale-<version>.tar.gz` — static tarball of the same install tree.
- `rpm/` — staged rpm sources/spec (rpmbuild only when available on the build host).

The reference deployment is a Debian coordinator (directory service) plus Debian clients.
See [PACKAGING.md](PACKAGING.md) for service lifecycle, state durability, upgrade, and restore.

## Merge-blocking quality gates (R11-Q5/Q6/Q7)

A release candidate must have CI green on **all** of the following; each is
mechanical and requires no judgement at release time:

| Gate | Command | Blocks merge when |
| --- | --- | --- |
| Ruff (style + security subset) | `ruff check .` | any violation of `E,F,W,B` or the enabled `S` subset — includes **S202** (tarfile.extractall), S108 (/tmp literals), S110/S112 (silent handlers), S324, S608. Triaged sites carry `# noqa: Snnn reason="…"`; a *new* violation of an allowlisted line is still reported. |
| mypy baseline | `mypy .` | any error under the shipped `[tool.mypy]` config |
| mypy ratchet | `pytest tests/test_type_gate.py` | `mypy --check-untyped-defs` exceeds `ci/type_ratchet.json` (per file + error code, shrink-only). Regenerate only to record reductions. |
| grep gates | `bash ci/grep_gates.sh` | G1b/G5/G7 regressions (G1 is a schema-walk tripwire by design) |

S202 policy: extraction of operator-supplied archives must go through
`shomescale_lifecycle._safe_extract` (traversal + non-regular-member
refusal + `filter="data"`); a raw `tarfile.extractall` outside it is a
release blocker.
