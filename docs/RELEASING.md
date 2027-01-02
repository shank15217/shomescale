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

## Post-deployment end-to-end acceptance gate (mandatory)

A deployment is **not complete** until a post-deploy end-to-end test of all
deployed features has been run on the live fleet and recorded in the
deployment record (`DEPLOYMENT.md` for the deployed version, plus
`E2E-TEST.md` for the detailed evidence trail). Package install success,
active units and green metrics alone are *not* completion — the deployment
may only be declared done when every feature row below carries an explicit
**PASS** or **N/A with reason**. "Untested" is never an acceptable state for
a row; a FAIL or a gap blocks the deployment declaration and gets a follow-up
task.

Minimum feature matrix (rows that a given deployment does not enable are
N/A-with-reason, not silently skipped):

| # | Feature | Acceptance evidence |
| --- | --- | --- |
| 1 | Overlay traffic, all pairs | directed ping every ordered node pair, 0% loss |
| 2 | Control plane / TLS / auth | TLSv1.3 + ALPN negotiated; authenticated peer visibility; unauthenticated requests refused fail-closed |
| 3 | LAN_DIRECT | LAN pairs settle `LAN_DIRECT`; traffic + `shomescale diag` both ends |
| 4 | PUBLIC_DIRECT | direct traffic over the public endpoint; authoritative diag both ends |
| 5 | UDP relay (`RELAY_UDP`) | forced demotion (direct path blocked) carries pings with relay sockets bound, diag both ends; unblock recovers to the best rung without oscillation |
| 6 | TLS relay (`RELAY_TLS`) when configured | advertised with SPKI pin via the authenticated netmap; selected and carries end-to-end pings under an all-UDP-blocked network; restored to defaults afterwards (opt-in stays off) |
| 7 | DNS / exit nodes / Serve | exercised as deployed; N/A with reason when not deployed |
| 8 | Monitoring + lifecycle | Prometheus `up` for every unit; units active; zero error-level journal entries since deploy |
| 9 | Operator defaults preserved | `/etc/default/shomescale*` backed up before and restored byte-identical (`cmp`) after any test mutation; no firewall or test residue (`nft list ruleset` diff clean) |

Temporary test mutations (nft rules, opt-in relay flags, test certs) must be
reverted in the same session as the deployment, with the revert verified
(`cmp` / `nft` diff / listener absence) and recorded in the same document.
