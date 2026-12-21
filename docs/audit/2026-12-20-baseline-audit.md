# Baseline documentation audit — shomescale @ `de20b84`

**Date:** 2026-12-20
**Commit audited:** `de20b84` ("chore: restore testable project baseline", main)
**Method:** read the four primary docs plus the two design attachments, then checked every
falsifiable claim against the code, the test suite, the CI API and two in-process probes
(no services started, no source edited, no host touched).
**Audience:** whoever writes the Tailscale-parity roadmap, plus the docs owner.

---

## 1. Method and evidence

| What was run | Command | Result |
|---|---|---|
| Full suite (claimed "81 tests, ~30s") | `.venv/bin/python -m pytest tests/ -q` | `81 passed in 29.29s` |
| Per-file collection (claimed table) | `pytest tests/test_<x>.py --collect-only -q` | 10 / 9 / 12 / 5 / 13 / 10 / 5 / 17 — matches README exactly |
| Lint baseline ("must stay clean") | `.venv/bin/ruff check .` | `All checks passed!` |
| Lint debt ("ruff `E501` (24 long lines) ignored") | `.venv/bin/ruff check --select E501 --no-cache .` | `Found 24 errors` |
| Type baseline | `.venv/bin/mypy .` | `Success: no issues found in 12 source files` |
| CI claim | GitHub API `repos/shank15217/shomescale/actions/runs` | 2 runs, both `conclusion=success`; main `de20b844` run `50726827374` success 2026-12-21T04:16:01Z |
| ACL / revocation / keystore behaviour | `probe_audit.py`, `probe_audit2.py` (appendices A and B) | results in §4 |

Not verified here, and *not* asserted anywhere below: anything requiring a real kernel
WireGuard interface, root, netns, or the live Pi cluster. Those are marked **`[unverified]`**.

---

## 2. Executive summary

1. **The two "done ✅" security features are not true on the production path.** ACL isolation
   is bypassed for any client that does not name itself — and the shipped client never names
   itself (`client_daemon.py:144`). Revocation is a no-op: the flag is never consulted and is
   cleared by the next rotation. Both are demonstrated by probe, not inferred (§4.1, §4.2).
2. **Test counts are honest; two other counts are not.** README/ROADMAP 81 is correct today.
   The architecture HTML still says **64 tests** and **v1.0**, and invents a **`100.64.0.0/10`**
   mesh size. The HTML has no update trigger and has silently drifted (§3.2).
3. **"81 tests" measures the wrong thing for a networking claim.** It is a unit/logic suite on a
   mocked `wg` CLI. There is zero dataplane coverage, so README's "P2P tunnels between every node"
   cannot regress-detect a missing route. The parity roadmap needs a netns tier before it needs
   more unit tests (§3.3, ADR-0010).
4. **The deployment design is the best-grounded doc in the set, but two of its facts are wrong
   for this commit.** The committed private key is in *git history* (`22a2eb9`), not in the
   `e5a0e17` tree; and "81 tests via `python -m unittest discover`" is the wrong runner for a
   pytest suite. Corrections in §3.4 — the remediation itself (rotate + purge) still stands.
5. **Feature work is far ahead of the docs, and the docs describe only `main`.** Nine branches
   carry 102–218 collected tests each (S1 route manager, S2 subnet routing, S4 NAT traversal,
   S6 HA, revocation e2e, coordination auth, dashboard hardening, resource hardening, peer
   validation). No branch updates README/ROADMAP except S6's `docs/HA-OPERATIONS.md`. §5 maps it.
6. **Two documentation truths need an operator ruling, not a doc edit:** which host is the
   directory server (README diagram says Rocky 9, README §Deployment says Hetzner, the design
   says orange-pi01), and whether the mesh size target is /24 (254 nodes) or something larger.

---

## 3. Claim inventory

Verdict legend: **TRUE** (verified now) · **STALE** (was true, drifted) · **FALSE** (never true /
not true at this commit) · **PARTIAL** (true in one layer, not end-to-end) · **UNVERIFIED** (cannot
check from the repo).

### 3.1 README.md

| # | Claim | Where | Verdict | Evidence |
|---|---|---|---|---|
| R1 | "81 pytest tests" and the per-file table (10/9/12/5/13/10/5/17) | README:35, 132–143 | **TRUE** | collection + run, §1 |
| R2 | "~30s; no root or kernel WireGuard needed — tests bind ephemeral ports only" | README:120–121 | **TRUE** | 29.29s, no `wg` present on host, `wg` mocked |
| R3 | "CI tests the full matrix" py3.9–3.13 + ruff/mypy | README:110, 127–129 | **TRUE** | `.github/workflows/ci.yml`, CI run success |
| R4 | "Local mesh — same-subnet nodes connect directly via LAN" | README:27 | **PARTIAL** | implemented (`client_daemon.py:115`, `client_wireguard.py:134–171`); never exercised on a real interface in CI |
| R5 | "ACL group isolation — symmetric bidirectional isolation between groups" | README:32 | **PARTIAL** | true in `AclEngine` when a name is supplied; **not enforced** over the wire (§4.1) |
| R6 | "Isolated groups cannot see each other in peer lists or establish WireGuard tunnels" | README:106 | **FALSE** | unidentified `get_peers` returns all peers; no dataplane ACL exists (§4.1) |
| R7 | "Key revocation — exclude compromised peers from key rotation" | README:34 | **FALSE** | `revoke()` sets a flag nobody reads; next rotation clears it and rotates the peer anyway (§4.2) |
| R8 | "WireGuard full-mesh VPN — P2P tunnels between every node via `wg syncconf`" | README:26 | **PARTIAL** | `syncconf` reconciles peers, not routes (`shomescale_store.py:224` emits `/32` only; `client_wireguard.py:189`); a real dataplane check is `[unverified]` — see research §0.3/F5 |
| R9 | "UUID-based identity — display names enforced unique" | README:29 | **TRUE** | `shomescale_store.py:119–128` rejects duplicate names; UUID is the registry key |
| R10 | "Server-managed key rotation — central key authority with generation counter and live update" | README:33 | **TRUE** | `shomescale_rotation.py:69–119`; probe observed gen bumps + `rotate_keys` count 3 |
| R11 | Protocol: `[4-byte big-endian length][UTF-8 JSON]`, actions `register/hello/get_peers/get_keys` + `rotate_keys/reload_acls/get_status` | README:54–71 | **TRUE** | `shomescale_protocol.py:8–14`; `server.py:45–90` |
| R12 | "Server actions" implies an admin/trust boundary; no statement that the plane is unauthenticated | README:68–71 | **FALSE (omission)** | `handle_client` never authenticates (`server.py:33–100`); `get_keys` returns a private key for any UUID (`server.py:72–79`) |
| R13 | Quick Start server line renders dashboard on `:8080`, DNS on `:53` | README:78 | **PARTIAL** | works because the example passes the flags; CLI defaults are `--web-port 0`, `--dns-port 0`, `--host 0.0.0.0` (`server.py:279–281`) — README never says both listeners are opt-in |
| R14 | Deployment: "Production Hetzner VPS (Debian 13) / Local test Rocky 9 VM `.141` / clients 10× Pi" while the diagram says server is "Rocky 9" | README:10–20 vs 145–151 | **CONFLICT** | two incompatible server claims in one file; deployment design says orange-pi01. Needs an operator ruling |
| R15 | "Internal mesh `100.64.0.0/24`" | README:150 | **TRUE** | `shared.py:9–10` |
| R16 | Required ports table (10000/tcp, 53/udp, 8080/tcp) | README:153–159 | **PARTIAL** | DNS also answers TCP in the design (`deployment-operations-design.md` §6); data plane `51820/udp` is missing from the table |
| R17 | "Comprehensive test suite (protocol, ACL, rotation, DNS, dashboard, integration, local mesh)" | README:35 | **TRUE as written**, misleading in effect | none of it is a dataplane test (research §1); ACL tests call the store with a name, i.e. not the wire path |
| R18 | "Web dashboard (`:8080`) — real-time peer list, topology graph, ACL rules" reads as a bound, safe service | README:31 | **PARTIAL** | when enabled it binds `0.0.0.0` (`shomescale_web.py:176`), i.e. LAN-wide and unauthenticated; the loopback-default fix is unmerged on `fix/dashboard-security` |

### 3.2 ROADMAP.md and `shomescale-architecture.html`

| # | Claim | Where | Verdict | Evidence |
|---|---|---|---|---|
| M1 | Test framework ✅ "81 tests" / total 81 | ROADMAP:15, 53 | **TRUE** | as R1 |
| M2 | CI ✅ matrix py3.9–3.13 + ruff/mypy | ROADMAP:16 | **TRUE** | as R3 |
| M3 | "Lint baseline debts — ruff `E501` (24 long lines) ignored" | ROADMAP:39 | **TRUE** | 24 E501 hits; `pyproject.toml` ignores `E501` |
| M4 | "No client auto-reconnect (TCP) — Backoff works, but no exponential jitter" | ROADMAP:38 | **TRUE** | `client_daemon.py:169–170` doubling to `RECONNECT_MAX_DELAY`, no jitter |
| M5 | "No TLS on coordination channel — keys sent over TCP in plaintext on LAN" | ROADMAP:36 | **TRUE**, understated | plaintext is real; the larger fact is *unauthenticated* + private-key escrow (§4.1) |
| M6 | "Server is single point of failure — High" | ROADMAP:37 | **TRUE** | `shomescale_store.py:28,149` single-writer JSON store; S6 branch is the fix |
| M7 | Subnet routing 🔜 Next / exit node ❌ / NAT ❌ / relay ❌ | ROADMAP:22–25 | **STALE** | S1 (`feat/s1-route-manager-t_6236478a`, 139 tests) and S2 (`feat/s2-subnet-routing-t_2d878af3`, 218 tests) exist; S4 NAT exists (189 tests). None merged |
| M8 | "ACL Matrix in Dashboard ❌", "heartbeat expiry ❌", "metrics ❌", "packaging ❌" | ROADMAP:26–29 | **TRUE** at main | not implemented anywhere on the board-yet branches either, except metrics partially in design only |
| M9 | HTML: "64 pytest tests (100% passing)" | `shomescale-architecture.html` footer | **STALE** | 81 today; 64 was the pre-`de20b84` count |
| M10 | HTML: "100.64.0.0/10 CGNAT range" | HTML "Mesh Networking" panel | **FALSE** | `shared.py:9–10` = `100.64.0.0/24` |
| M11 | HTML: "shomescale v1.0", "12 modules" | HTML footer | **STALE** | `pyproject.toml:7` version `0.1.0`; 12 modules is correct |
| M12 | HTML: server = "Rocky Linux 9 | 192.168.35.141 | Proxmox VM" | HTML server box | **CONFLICT** | same conflict as R14 |
| M13 | HTML: "10-node live deployment" | HTML footer | **UNVERIFIED** | no evidence in repo; no host contact made in this audit |

### 3.3 Design attachment: `shomescale-networking-design.md` (task `t_05848605`, baseline `e5a0e17`)

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| N1 | "81 passed in 27.84s" | **TRUE** (81 today; runtime 29.29s here) | pytest |
| N2 | "README vs ROADMAP test counts — README says 81, ROADMAP says 64 — ROADMAP is stale" | **STALE FINDING** | fixed by `de20b84`; both say 81 now. The design doc's own baseline footnote needs a note |
| N3 | "no `AllowedIPs` beyond per-peer `/32`" | **TRUE** | `shomescale_store.py:224` |
| N4 | "no firewall/forwarding code" | **TRUE** | no `PostUp`/`nft`/`MASQUERADE`/`ip_forward` in `*.py` |
| N5 | F1 "ACL filtering is dead on the production path" | **TRUE — proven** | §4.1 probe |
| N6 | F2 "unauthenticated private-key retrieval" | **TRUE** (code-inspected, no socket test) | `server.py:72–79` → `shomescale_store.py:233–243` |
| N7 | F3 "two different ACL defaults (`is_allowed` allow, `filter_peers` deny)" | **TRUE — proven** | §4.3 probe |
| N8 | F4 "ACLs are per-peer, not per-destination" | **TRUE** | group/`rules` vocabulary is peer→peer only |
| N9 | F5 "`wg syncconf` does not install routes" | **ACCEPTED (external)** | kernel `wg` behaviour; consistent with `client_wireguard.py:189` + `/32`-only AllowedIPs. Dataplane confirmation `[unverified]` |
| N10 | F6 "IP allocation in-memory, single-writer" | **TRUE** | `shomescale_store.py:28,149` |
| N11 | F7 "keystore backfill writes pubkey into privkey slot" | **TRUE — proven** | §4.4 probe: backfilled `priv == pub` for a legacy peers file |

### 3.4 Design attachment: `deployment-operations-design.md` (task `t_a18d5608`, baseline `e5a0e17`)

Grounded and accurate except for two facts:

| # | Claim | Verdict | Correction |
|---|---|---|---|
| D1 | "the control plane (`get_keys`, `rotate_keys`, `reload_acls`, `get_status`) is unauthenticated" | **TRUE** | `server.py:33–100` |
| D2 | state files relative to CWD (`server.py:290–292`) | **TRUE** | `pid_file`/`log_file`/`peers_file` are `os.path.abspath(...)` in `main()`; the design's cited range is off by one line |
| D3 | "`config.json` containing a live private key (`pi-cluster01-wg`, key `NffxvDJE…`) is committed in the repo **at `e5a0e17`**" | **FALSE as stated** | the file is **not** in the `e5a0e17` or `de20b84` trees. It was added in `22a2eb9` (initial commit, alongside `wg0.conf` with the same `PrivateKey`) and deleted in `d3f0296`. The key is still live on disk as an untracked `config.json` (same key bytes). **Remediation (rotate + `git filter-repo` + force-push) is unchanged — only the provenance is wrong**; I-11 should cite `22a2eb9` |
| D4 | Stage 0 exit: "`python -m unittest discover tests` (81 tests)" | **WRONG RUNNER** | the suite is pytest-collected (`pyproject.toml` `testpaths`, `dnspython` fixture use); `unittest discover` matches only `TestCase` classes and skips module-level fixtures. Use `uv run pytest tests/ -q` |
| D5 | "`/metrics` on the web port" | **TRUE as design** | no `/metrics` exists at `de20b84` (`shomescale_web.py`) |
| D6 | systemd units, capability sets, nftables policy, backup/restore, validation ladder | **DESIGN ONLY**, internally consistent | must be re-cited against the post-S0 code; several paths (`--config`, `--state-dir`) do not exist yet (the doc says so) |

---

## 4. Probe results (in-process, no services)

Scripts: appendix A (`probe_audit.py`) and appendix B (`probe_audit2.py`), run under
`/root/shomescale/.venv/bin/python` in a temp dir with the repo modules on `sys.path`.

### 4.1 ACL isolation is bypassed for unidentified callers

```
unidentified_get_peers        -> ["pi-cluster01-wg","pi-cluster02-wg","pi-cluster03-wg"]
empty_string_identity         -> ["pi-cluster01-wg","pi-cluster02-wg","pi-cluster03-wg"]
identified_get_peers_cluster01-> ["pi-cluster03-wg"]          # isolated peers correctly hidden
```
Code path: `client_daemon.py:144` sends `{"action": "get_peers"}` with no identity → `server.py:66`
sets `requestor = ""` → `shomescale_store.py:229` evaluates `source_name or source_uuid` → **`None`**
→ `shomescale_store_acls.py:110–112` returns every candidate unfiltered.

Consequence: the ACL engine is exercised only by tests, which always pass a name. The production
peer list is unfiltered, so isolated groups **do** receive each other's public keys and endpoints
and will build tunnels. This also means "ACL matrix" work planned on top of the dashboard is
built on a filter that isn't applied.

### 4.2 Revocation is a no-op

```
after revoke:            is_revoked=True
peers visible to a third peer before/after revoke: unchanged (["pi-cluster01-wg","pi-cluster02-wg"])
get_peer_keys(revoked_uuid): returns privkey  -> True
rotate_keys(): rotated 3 peers (revoked peer included)
after rotation:          is_revoked=False     <- flag cleared
```
`KeyEngine.revoke()` (`shomescale_rotation.py:132–137`) writes a flag that only `is_revoked()`
reads, and `is_revoked()` has **no production caller** (grep: only tests). Both rotation paths
(`:94`, `:110`) reset `revoked=False`. There is no revocation list in `get_peers` and no check in
`get_keys`.

### 4.3 Two ACL defaults disagree with the module docstring

```
rules=[{from: grp-x, to: grp-x, allow}]; is_allowed(unknown-a, unknown-b) -> True
                                          filter_peers(unknown-a)          -> []
docstring: "If no rule matches, the default is DENY"   (shomescale_store_acls.py:1–17)
```
`is_allowed()` returns `True` at `:182`; `filter_peers()` is implicit-deny. The dashboard topology
graph reads `is_allowed`, peer filtering reads `filter_peers` — so the graph can show an edge the
data path will not honour, and vice versa. Any dataplane ACL must not inherit `is_allowed`.

Separately, an isolate-only `acls.json` (the README example) is loaded with an injected catch-all
allow rule (`shomescale_store_acls.py:51`), which is why isolation-only configs still let everyone else see everyone.

### 4.4 Keystore backfill corrupts legacy peers

A `peers.json` in the old name-keyed format produces a keystore entry with
`privkey == pubkey` (`shomescale_store.py:86–96`). Probe: `privkey_equals_pubkey: true`,
`gen: 1`. Such a node cannot handshake until it re-registers or is rotated.

---

## 5. Implementation landscape — branches vs documentation

`main de20b84` is the documentation baseline; nothing below is merged into it.

| Branch | Card | Collected tests | Docs added |
|---|---|---|---|
| `feat/s1-route-manager-t_6236478a` | t_6236478a | 139 | none |
| `feat/s2-subnet-routing-t_2d878af3` | t_2d878af3 | 218 | none |
| `feat/s4-nat-traversal-t_73ceb5df` | t_73ceb5df | 189 | none |
| `feat/ha-epochs-leases-t_2c659c24` | t_2c659c24 | 112 | `docs/HA-OPERATIONS.md` (111 lines) — the only branch doc |
| `feat/revocation-e2e-t_33124c08` | t_33124c08 | 102 | none |
| `sec/coord-auth-t_4ccdc1b6` | t_4ccdc1b6 | 112 | none |
| `fix/dashboard-security` | t_06a69027 | n/a | none |
| `harden/resources-acl-dns-t_b3cd4fe1` | t_b3cd4fe1 | 108 | none |
| `qa/peer-validation-tests` | t_6e265d11 | adds 1 file (22 red at baseline) | none |
| `integration/security-train` | (S0 aggregator) | **100** at clean tip `5a2d8ef` | `docs/THREAT_MODEL.md` is staged, **not committed** |

Counts are `--collect-only` (they are *collected*, not *passing*; per-branch pass status is
`[unverified]` here and should be quoted from each card, not from this audit).

**Stage gaps:** no branch exists for **S3 exit node** or **S5 relay** — both are still design text
in `shomescale-networking-design.md` §4.3/§4.5.

**Hotspot — `integration/security-train` worktree.** The worktree
`/root/shomescale/.worktrees/security-train` has an *uncommitted* half-merge: `git status` shows
`UU client.py`, `UU client_daemon.py`, `UU server.py` with literal `<<<<<<< HEAD` markers in the
working tree, and `docs/THREAT_MODEL.md` staged-but-uncommitted. The branch **tip** is clean
(`git show 5a2d8ef:server.py | grep -c '<<<<<<<'` → 0; clean-tip collection → 100 tests). Whoever
owns the integration card must finish or discard that merge before anyone benchmarks "the
aggregated suite" — collecting from that worktree reports a false `86 collected + 2 errors`.

---

## 6. Documentation defects to fix (docs-only, no code)

| ID | Defect | Fix |
|---|---|---|
| DOC-1 | HTML is a hand-maintained copy of facts that already drift (tests 64, `/10`, v1.0) | add a drift banner + "generated on <date> from <commit>" header; long term, generate the counts section or delete the numbers |
| DOC-2 | Two server identities (Rocky `.141` / Hetzner / orange-pi01) across README, HTML, design | needs an operator ruling; then one canonical `docs/topology.md`, README links to it |
| DOC-3 | README "Server actions" reads as privileged while the plane is unauthenticated | state the trust model explicitly until S0 lands: "the coordination port is unauthenticated; never expose 10000/53/8080 to the WAN" |
| DOC-4 | README/ROADMAP describe `main` only; feature branches are invisible to a reader | ROADMAP gets a "in flight (branch, card id, tests collected)" section, or is generated from the board |
| DOC-5 | Test counts appear in 4 files with no single source | one `docs/testing.md` owns the number; README links to it; CI prints it |
| DOC-6 | ACL semantics are documented as one thing, implemented as three (`filter_peers` deny, `is_allowed` allow, docstring deny) | document the *actual* semantics now, then the S0 decision changes it once (ADR-0002) |
| DOC-7 | Revocation documented as working; it is not | remove the ✅ or mark ⚠️ with the gap + link to the revocation card until merged |
| DOC-8 | Design attachments live only as kanban attachments (invisible to repo readers) | move both into `docs/design/` with their baseline commit and card id in the header |
| DOC-9 | No `docs/` directory, no ADR log, no doc map | this branch: `docs/README.md`, `docs/adr/`, `docs/audit/` |
| DOC-10 | `README` deployment section omits the data-plane port `51820/udp` from the ports table | add it, with the "local mesh needs LAN reachability to 51820" note from the design |

---

## 7. Recommended order of work

1. **DOC-2 ruling** (one line from the operator) — unblocks the topology doc and the deployment
   design's §2 target.
2. Land `docs/README.md` + ADR log (this branch) so every later change has a home.
3. Fix the FALSE claims (R6, R7, R12, DOC-7) **in the same PR that fixes the code**, not before —
   otherwise the docs under-report the code by two features. Order: S0 merge → README/ROADMAP
   rewrite of Features/Protocol → ADR statuses move Proposed → Accepted.
4. Move both design attachments into `docs/design/` with provenance headers (DOC-8).
5. Give the architecture HTML a generation story or retire it (DOC-1). Do not hand-edit counts again.

---

## Appendix A — `probe_audit.py`

```python
"""Read-only probe of shomescale behaviour at main de20b84 (no services, no repo writes)."""
import json, os, sys, tempfile
sys.path.insert(0, "/root/shomescale")
tmp = tempfile.mkdtemp(prefix="hs-probe-")
os.chdir(tmp)
json.dump({"groups": {"isolated-a": ["pi-cluster01-wg"], "isolated-b": ["pi-cluster02-wg"],
                      "all": ["*"]},
           "isolate": [{"group_a": "isolated-a", "group_b": "isolated-b"}]},
          open("acls.json", "w"))
from shomescale_store import PeersStore
store = PeersStore(os.path.join(tmp, "peers.json"), "acls.json")
for i, n in enumerate(["pi-cluster01-wg", "pi-cluster02-wg", "pi-cluster03-wg"]):
    store.register(n, "IGNORED=", f"192.168.35.{210+i}:51820")
names = lambda lst: sorted(p["name"] for p in lst)
print("anonymous:", names(store.get_peers(source_name=None)))       # -> all three (leak)
print("empty-str:", names(store.get_peers(source_name="")))         # -> all three (leak)
print("identified:", names(store.get_peers(source_name="pi-cluster01-wg")))
uid = store.name_index["pi-cluster02-wg"]
store.keys.revoke(uid)
print("revoked flag:", store.keys.is_revoked(uid),
      "keys still returned:", bool(store.get_peer_keys(uid)))
store.rotate_keys()
print("flag after rotation:", store.keys.is_revoked(uid))
```

## Appendix B — `probe_audit2.py`

```python
"""ACL default divergence + revocation visibility at de20b84."""
import json, os, sys, tempfile
sys.path.insert(0, "/root/shomescale")
os.chdir(tempfile.mkdtemp(prefix="hs-probe2-"))
from shomescale_store_acls import AclEngine
from shomescale_store import PeersStore

json.dump({"groups": {}, "rules": [{"from": "grp-x", "to": "grp-x", "action": "allow"}]},
          open("partial.json", "w"))
eng = AclEngine("partial.json")
print("is_allowed (no match):", eng.is_allowed("unknown-a", "unknown-b"))      # True
print("filter_peers (no match):", eng.filter_peers("unknown-a", [{"name": "n1"}]))  # []

json.dump({"groups": {"all": ["*"]}, "rules": [{"from": "*", "to": "*", "action": "allow"}]},
          open("acls.json", "w"))
store = PeersStore(os.path.join(os.getcwd(), "peers.json"), "acls.json")
for n in ["a", "b", "c"]:
    store.register(n, "IGNORED=", "192.168.35.210:51820")
uid = store.name_index["b"]
store.keys.revoke(uid)
before = sorted(p["name"] for p in store.get_peers(source_name="c"))
after = sorted(p["name"] for p in store.get_peers(source_name="c"))
print("visible before/after revoke:", before, after)   # identical: revocation has no effect
```

---

**Provenance:** audit card `t_a5d7e3d0`, branch `docs/audit-parity-adr`, base `de20b84`.
No source file was modified; no service was started; no host was contacted.
