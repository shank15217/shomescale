# shomescale Coordination-Plane Threat Model (shomescale-auth-v1)

Scope: the TCP coordination protocol (`server.py` ↔ `client_daemon.py`) and the
admin surface for `rotate_keys` / `reload_acls` / `get_status`.
Web dashboard auth/XSS was FIXED in this security train; see *Closed in
this train* and `docs/dashboard-security.md`.

## Assets

1. **Peer WireGuard private keys** — generated and stored server-side
   (`keystore.json`); possession grants mesh membership.
2. **Mesh topology metadata** — peer names, UUIDs, endpoints, internal IPs
   (`get_peers`, `get_status`, `get_topology`).
3. **Availability/integrity of the control plane** — key rotation, ACL reload.
4. **ACL policy integrity** — isolation groups that segment the mesh.

## Actors / adversaries

| Actor | Trust |
|---|---|
| Registered peer (honest) | Holds its private key in `config.json` (0600) |
| Registered peer (compromised) | Key + UUID known to attacker |
| Network-position attacker | Can connect to TCP/10000; may sniff/modify |
| Untrusted operator | Wants admin actions (rotate, ACL reload, status) |
| Server host compromise | **Out of scope** — server holds all private keys by design |

## Protocol (shomescale-auth-v1)

Two challenge→response identity methods; the secret NEVER crosses the wire.

**Peer — `wg-keyproof`** (proof-of-possession of the peer's WireGuard private
key via X25519):

```
C→S {"action":…,"auth":{"method":"wg-keyproof","uuid":U,"client_nonce":Nc}}
S→C {"status":"challenge","server_nonce":Ns,"server_pubkey":P_s}   (fresh ephemeral)
C→S same request + auth{server_nonce:Ns, proof:HMAC(DH(priv_C,P_s), transcript)}
S verifies with DH(eph_priv, registered_pub_C); constant-time compare.
transcript = "shomescale-auth-v1|peer|" || Nc || Ns || U
```

**Admin — `admin-hmac`**: per-admin scoped credential created by
`python3 server.py admin create`; the server stores **only SHA-256(secret)**
in `admins.json` (0600); proof is `HMAC(sha256(secret), transcript)`.
Scopes: `status:read`, `keys:rotate`, `acls:reload`. `admin revoke <id>`
kills a credential; secrets are shown once, unrecoverable, rotatable.

**Bootstrap (`register`)**: remains the trust anchor (it is what issues the
first keypair). If the server sets env `SHOMESCALE_ENROLL_TOKEN`, registration
must present it (constant-time compare; the token lives only in environment,
never in source). Without it, registration is open — logged loudly at startup.

## Authorization matrix (enforced in `server.py`)

| Action | Anonymous | Peer (own proof) | Peer (other's uuid) | Admin (no scope) | Admin (scope) |
|---|---|---|---|---|---|
| `register` | ✅ (opt. enroll token) | — | — | — | — |
| `hello` | ❌ `auth_required` | ✅ | ❌ (identity = proof, claims inert) | ❌ | ❌ |
| `get_peers` | ❌ | ✅ ACL-filtered by **authenticated name** | ❌ | ❌ | ❌ |
| `get_keys(uuid)` | ❌ | ✅ only `uuid == own` | ❌ `forbidden` | ❌ | ❌ |
| `rotate_keys` | ❌ | ❌ | ❌ | ❌ `forbidden_scope` | ✅ (result carries no privkeys) |
| `reload_acls` | ❌ | ❌ | ❌ | ❌ | ✅ |
| `get_status` | ❌ | ❌ | ❌ | ❌ | ✅ `status:read` |

Additional enforced properties:

* **Replay resistance** — server nonce fresh per connection; the response
  MUST echo the exact nonce the server issued on that connection
  (constant-time compare via single-use `PendingChallenge.consume`) and
  proofs are verified ONLY against the server's own stored issued nonce,
  never the client-echoed value. This echo-equality is the admin path's
  *sole* replay defence — its HMAC key is static (`sha256(secret)`) with no
  ephemeral — and is enforced for both methods; captured exchanges,
  including a full captured admin msg2 replayed on a fresh connection, fail
  on reuse (tested). Proofs supplied *without* a challenge are
  hard-rejected.
* **Replay-window note** — challenge state is single-use: `consume()`
  burns the challenge on the first response (success or mismatch), so a
  re-sent proof is not accepted even on a still-open connection;
  connections are additionally single-request and close immediately.
* **Revocation** — `KeyEngine.revoke()` blocks authentication outright,
  including the rotation grace.
* **Rotation grace** — after rotation a peer's *previous* key authenticates
  ONLY `get_keys` (fetch the new keypair) for `AUTH_GRACE_SECONDS` (600 s),
  nothing else. Revoked peers get no grace. A node offline past the window
  must re-register.
* **Rate limiting** — `AuthRateLimiter`: >10 failed authentications per
  source address in 60 s ⇒ `rate_limited` (in-memory, per server).
  Counting semantics are deliberately serialized (F-3 fix):
  - `handle_client`'s AuthError handler is the SINGLE `fail()` site; auth
    helpers only raise. Every rejection counts exactly once.
  - A `rate_limited` rejection is not a new failure, so hammering during a
    lockout cannot self-extend it — the source recovers `window` seconds
    after its last *real* failure.
  - A *successful* authentication calls `decay()` (prune entries older than
    the window), never clear-all: recent failures survive a success, so a
    legit co-located peer cannot launder an attacker's failure history.
* **ACL identity binding** — ACL filtering uses the *authenticated* identity
  resolved uuid→**name** (AclEngine matches names; passing a uuid silently
  bypassed name-based isolation groups — that pre-existing bug is fixed and
  tested). Anonymous/self-claimed identity is no longer accepted anywhere.

## Threat walk-through (formerly open, now closed)

1. **Anonymous `get_keys` harvest of any peer's private key** → `auth_required`;
   even an authenticated peer gets only its own (`forbidden` otherwise).
2. **Anonymous `rotate_keys` / `reload_acls` / `get_status`** → `auth_required`;
   admin actions additionally require scoped credentials.
3. **Anonymous `get_peers` with a claimed `name` bypassing ACLs** → identity
   claims are inert; ACL filter binds to the proven identity.
4. **Stolen peer key** → mesh membership until rotation/revocation
   (mitigations above); key never transmitted, so passive sniffing of the
   auth handshake does not yield it.
5. **Stolen admin secret** → full scope until `admin revoke`; hashes on disk
   don't leak the secret; secret is never on the wire (HMAC transcript).
6. **Auth-bombing** → per-source rate limit.

## Closed in this train — web dashboard

Previously listed as an open out-of-scope finding; both dashboard issues are
fixed and tested (see `docs/dashboard-security.md`, `tests/test_web_security.py`,
25 tests):

* **Unauthenticated `/api/status` + `/api/topology`** → every dashboard route
  (`/`, assets, `/api/*`) now requires a bearer token or an HMAC-signed
  `HttpOnly`/`SameSite=Strict` session cookie; non-loopback binds without a
  token are refused at startup (`make_server()` raises).
* **`innerHTML` stored-XSS on peer data** → all dynamic nodes are built with
  `createElement` and written only via `textContent`; no HTML sinks remain in
  the shipped JS (asserted by tests); strict CSP forbids inline script.

## Residual / accepted risks (explicit)

* **Transport encryption: TLS 1.3 with pinned server identity (R2.1).**
  The coordination port (TCP/10000) is TLS-only by default: TLS 1.3 minimum,
  ALPN `shomescale/2`, self-signed certificate (SAN = server node name +
  tailnet DNS name, or operator-supplied via `--tls-cert/--tls-key`) whose
  sha256 fingerprint the client **pins** — TOFU-on-first-register, hard
  reject (`pinned_cert_mismatch`) on mismatch, exactly like Tailscale's
  client-verified/pinnable coordination certificate. The auth-v1
  challenge/response runs INSIDE TLS (defence in depth). Residuals accepted
  for one release:
    * `--allow-plaintext` (server) + `--insecure-plaintext` (client) keep a
      **deprecated, per-connection-logged** plaintext hatch so the existing
      Pis can migrate; it is removed next release. Do not run with it on.
    * **Register responses still carry the server-minted WireGuard private
      key** (key escrow, next bullet). TLS now protects it from passive
      sniffing and passive-MITM; the escrow itself is retired by R2.2
      (client-generated keys). Every delivery emits an `AUDIT register
      privkey-delivered` event, flagged when it went over deprecated
      plaintext.
    * Pinning is TOFU on first register: an attacker who already holds a
      MITM position at the *first* registration can still substitute a
      certificate. Out-of-band pinning (`--server-fingerprint`, printed by
      `server cert show` at startup) closes this.
* **Server is a key escrow by design**: it can sign as any peer. Compromise of
  the server host = full mesh compromise. Hardening `keystore.json` (0600)
  and host security are the compensating controls. Client-generated keypairs
  would remove escrow but change the protocol; not in this card.
* **Migrated peers** (keystore backfill from old `peers.json`) have no stored
  private key — they cannot pass possession proofs until an admin rotates
  their keypair (documented operator step).
* **Registration without enrollment token** is open to anyone reaching the
  port — IP-restrict the coordination port or set `SHOMESCALE_ENROLL_TOKEN`.
* **Unrevoke is server-side only (manual-only recovery).** A revoked daemon
  wipes its local private key and `wg0.conf` and exits; it never
  re-registers, so lifting a revocation does NOT bring the node back on its
  own — `unrevoke_peer` only restores server-side access for the existing
  keypair. Recovery is a documented operator step (README "Recovering a
  revoked node"): copy the escrowed keypair back into the peer's
  `config.json`, or re-enroll via `register` behind the enrollment gate.
  Accepted because automatic credential re-creation would either bypass the
  enrollment gate or require embedding the shared bootstrap token in every
  client.
* Rate limiter is in-memory and per-process (fine for a home/lab coordinator).
* **Per-source-IP granularity (NAT co-location).** The limiter buckets by
  source address, so everything behind one NAT/shared egress IP is ONE
  bucket: an attacker co-located with legit peers reaches the threshold and
  locks them out too (accept 10-fails-in-60-s threshold; decay, not
  clear-all, only removes the *laundering* amplification — it does not fix
  the shared-bucket collateral). Conversely, an attacker cannot be pinned
  below the bucket either. Accepted for a home/lab coordinator with no
  per-identity limiter; a per-uuid/per-admin-id second bucket would be the
  upgrade if co-tenant lockout ever matters.
* DoS on TCP/10000 (connection churn) unmitigated beyond message-size limit.

## Tailnet lock (R2.6) — threat delta

New surface: three peer actions (`lock_aum_publish`, `lock_aum_since`,
`nodekey_sig_publish`), the `hello`/`get_peers` lock advertisement
fields, the relay sidecar (`lock.json`, 0600, written via the
O_EXCL path), node-local `state/locked_out.json` (0600), and the
`client lock` CLI. The coordinator holds NO TLK private key; it is an
opaque carrier (size cap + parsability only).

* **Malicious/compromised coordinator cannot forge**: an AUM signed by
  an untrusted TLK is stored opaquely but never applied by any node
  (sig-first validation, white-paper order); a node-key signature under
  a foreign TLK fails `verify_peer` at the current head; a rollback or
  AUM-drop fails because nodes keep their own TKA and replay
  monotonically. Node keys may rotate freely without TLK compromise
  (rotation is device-signed enrollment, not a chain event).
* **Oracle bounding**: `nodekey_sig_publish` refuses subjects that are
  not a registered peer's CURRENT node key — the carrier cannot be
  used to pre-vouch attacker keys. The sig VALUE remains node-verified
  regardless; the gate only bounds storage.
* **Coordinator CAN withhold** the chain/AUMs: DoS only (new nodes
  cannot adopt; existing nodes keep enforcing their own head). Accepted
  and documented (also in `docs/LOCK-DEMO.md`).
* **TOFU at enablement** (accepted): a coordinator compromised BEFORE
  a node's first-ever sync can bootstrap a fake chain that the node
  adopts as first-sight. Mitigation: adoption is one-time, logged
  loudly with the head hash, and `lock verify` exists precisely for
  out-of-band comparison; after adoption, divergence is loud and never
  silent.
* **Lock vs device approval**: mutually exclusive in BOTH directions
  (`set_require_approval(ON)` refused with `lock_active` while a live
  chain exists; `lock init` refused while the gate is ON, enforced via
  the `approval_gate` advertisement).
* **Disablement**: secrets are Argon2id-checked locally; only digests
  travel. The disable AUM still needs a trusted-TLK signature — the
  secret alone is necessary, not sufficient. Local `local-disable` is
  per-node, audited, and does not weaken other nodes.
* **HA / Postgres backend carries no relay**: lock actions return an
  explicit `not_supported` error (never a silent no-op) and the daemon
  warns once that the chain cannot replicate on that backend.

## Out of scope (separate tracked findings)

* WireGuard data plane itself.

## Test evidence

`tests/test_auth.py` (34 tests): anonymous rejection for every protected
action, tampered/wrong/replayed proofs (peer AND admin full-exchange
replay), server-nonce echo equality (mismatched echoed nonce rejected on
both methods), cross-peer key requests, ACL identity
binding, scope enforcement, revoke-of-admin, revoked-peer, rotation grace +
expiry, enrollment token, rate limiting, RFC 7748 X25519 vectors on both the
`cryptography` backend and the pure-Python fallback. Full suite: 232 passed.
