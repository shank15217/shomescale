# ADR-0002: Authenticated coordination plane, client-held keys, and enforceable identity

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** operator, programmerpaul (implementation), skepticsammy (threat review)
- **Cards:** `t_4ccdc1b6` (auth protocol), `t_182adb95` (identity + ACL on the wire),
  `t_f96d5651` (key hardening), `t_33124c08` (revocation e2e), `t_6e265d11` (peer validation QA)
- **Supersedes:** —

## Context

At `de20b84` the coordination plane has no authentication of any kind:

- `handle_client` dispatches on the `action` string with no credential, token, signature or TLS
  (`server.py:33–100`). `get_keys` returns `{"privkey": ...}` for any UUID
  (`server.py:72–79` → `shomescale_store.py:232–243`).
- The server generates and stores every peer's private key (`shomescale_rotation.py:69–119`), so the
  directory server is a universal man-in-the-middle by construction (design §0.2, §3 T2).
- Identity is a client-supplied string. `get_peers` passes `req.get("name", "")`
  (`server.py:66`), and the store reduces a blank identity to `None`
  (`shomescale_store.py:229`), which the ACL engine treats as "return everything"
  (`shomescale_store_acls.py:110–112`). The daemon never sends a name (`client_daemon.py:144`).
  **Proven by probe: an anonymous caller receives the full peer list** (audit §4.1).
- Revocation writes a flag that no production code reads, and the next rotation clears it and
  rotates the peer anyway (`shomescale_rotation.py:94,110,132–148`). **Proven by probe** (audit §4.2).
- Two ACL defaults disagree: `is_allowed()` returns `True` when no rule matches (`:182`), while
  `filter_peers()` is implicit-deny, and the module docstring promises DENY (`:1–17`).

Meanwhile nine branches carry implementations (coord-auth 112 collected tests, revocation 102,
peer-validation adds a 22-red QA suite, `integration/security-train` 100). The decision below is
about which of them becomes the contract.

## Decision drivers

1. A peer must prove possession of **its own** key; the server must never hold private keys.
2. Identity must come from the credential, never from a `name` field a caller can choose.
3. Fail closed: absence of identity is 401, never "return all".
4. Revocation must be observable and durable (no rotation can silently un-revoke).
5. Backwards compatibility for one release (design §5.4) because the 10-Pi fleet upgrades in waves.

## Considered options

| Option | Assessment |
|---|---|
| **A. Keep key escrow; add an admin token and a firewall** | Rejected as a target state: leaves the server able to decrypt/impersonate every node, which contradicts the exit-node and subnet-routing value proposition. May exist only as a *transition* state during rollout. |
| **B. X25519 proof-of-possession per request + node/admin tokens + replay-bound envelope** (design §5.1–5.2) | **Chosen.** Keys stay on the node; `get_peers` identity derives from the token; `get_keys` is deleted in favour of `get_pubkeys`; rotation becomes `announce_key(uuid, new_pubkey, sig_by_old_key)`; admin actions need a separate `admin_token`. This is what `t_4ccdc1b6` implements (`shomescale-auth-v1`). |
| **C. mTLS on the coordination channel** | Not rejected on merit, rejected on sequencing: it solves transport trust but not per-action authorization, still needs the key-model change, and adds a CA/PKI lifecycle to a stdlib-only daemon. Reconsider for the WAN-exposed server (deployment design §6 forbids exposure until auth+TLS). |
| **D. Leave identity as a name string and add a shared secret** | Rejected: names are display labels and are re-registrable; a shared secret has no per-node revocation story. |

## Decision

Adopt the authenticated v2 envelope (`v`, `id`, `ts`, `nonce`, `auth`, `action`, `params`, `caps`)
with per-node tokens, delete private-key retrieval, move rotation client-side, require an
`admin_token` for `rotate_keys`/`reload_acls`/route and exit approval, and make revocation a
durable list that `get_peers` and key fetch both consult. ACL evaluation moves to a single
fail-closed function used by both the peer list and the (future) dataplane.

## Consequences

**Positive**
- The threat model stops being aspirational: "server compromise ≠ fleet compromise".
- Per-node revocation becomes possible without rotating the whole mesh.
- ACL behaviour becomes testable on the wire, which is the precondition for S2's router-side ACL.

**Negative / costs**
- Breaking protocol change; the compatibility plan is mandatory, and legacy clients must be
  capability-gated (`caps: []`) so they can never be handed features they cannot apply.
- Loses the "server can recover a node's key" convenience — a wiped node must re-enrol (needs
  ADR-adjacent work: enrolment tokens, `t_f96d5651`/I-10).
- `is_allowed`/`filter_peers` unification will change dashboard topology output; the dashboard
  must be verified against the new default or it will display the opposite policy.

**Follow-ups**
- Delete the `keystore.json` escrow path and its backups (deployment design §9 changes: keystore no
  longer equals "all private keys").
- Decide whether the admin token lives on the server host only (`/etc/shomescale/admin.token`) —
  recommended.
- Write `docs/operations/incident-leaked-key.md` around the new model (rewrite of deployment §12).

## Verification / exit criteria

| Check | Gate |
|---|---|
| Anonymous `get_peers` / `get_keys` / `rotate_keys` / `reload_acls` / `get_status` | each returns `401 unauthenticated`, no data in the body |
| Identity | a peer presenting node A's credential cannot read peer B's keys or a peer list filtered for B |
| ACL on the wire | an isolated group's peer list is filtered **without** the client sending a name |
| Revocation | revoked peer disappears from others' peer lists, cannot fetch keys, and is **not** silently rotated back in |
| Replay | a captured request replayed with the same nonce is rejected |
| Regression | `t_6e265d11`'s 22-red validation suite goes green, or each red is explicitly triaged as out-of-scope |

## Open questions

- Token storage/rotation cadence for nodes (file mode, systemd `LoadCredential`?).
- Do we keep `name` as a *display* attribute only? (Recommended yes; names remain user-facing.)
- Is TLS needed for the LAN-only case, or is the firewall allowlist an accepted compensating control
  for v2? (Deployment design says allowlist until I-6; the ADR should state this explicitly.)

## References

- `docs/design/networking-design.md` §2 (F1–F3), §3 (threat model), §5 (protocol v2).
- `docs/audit/2026-12-20-baseline-audit.md` §3.1 (R5–R7, R12), §4.1–4.3 (probes).
- `docs/design/deployment-operations.md` §1 (release-gate note), §6.
