# shomescale security model and threat notes

Scope: the shomescale coordination plane (`server.py` ↔ `client_daemon.py`),
its admin/API surfaces, and the security-relevant guarantees of the shipped
identity, exit-node, relay, Serve, SSH-certificate, and telemetry features.
Detailed subsystem designs live in:

- [KEY-LIFECYCLE.md](KEY-LIFECYCLE.md) — keys, expiry, rotation, revocation
- [POLICY.md](POLICY.md) — policy v3 and exit-node authorization
- [EXIT-NODES.md](EXIT-NODES.md) — exit-node safety and routing
- [LOCK-DEMO.md](LOCK-DEMO.md), [LOCK-R26-DECISIONS.md](LOCK-R26-DECISIONS.md) — Tailnet Lock
- [adr-relay-dataplane.md](adr-relay-dataplane.md) — relay framing and data-plane constraints
- [SERVE-DEMO.md](SERVE-DEMO.md), [adr/ADR-0014-ssh-certificates.md](adr/ADR-0014-ssh-certificates.md)
- [FLOWS.md](FLOWS.md), [audit-logging.md](audit-logging.md), [dashboard-security.md](dashboard-security.md)

## Assets

1. **Device and node private keys** — generated and held by each node
   (`device.key`, `node.key`, 0600). Possession grants mesh membership and
   identity. The coordinator holds public halves only for v2 peers.
2. **Mesh topology metadata** — peer names, UUIDs, endpoints, internal IPs,
   policy/netmap, and telemetry diagnostics.
3. **Control-plane integrity and availability** — policy, route/exit
   approvals, device enrollment/approval, key lifecycle, audit records.
4. **Coordinator CA private keys** — node TLS CA and SSH user CA keys live on
   the coordinator; compromise allows issuing node certs/SSH certs until
   revoked/rotated.
5. **Tailnet Lock chain (TKA)** — nodes enforce their own TLK-signed chain;
   the coordinator is an opaque relay.

## Actors and trust assumptions

| Actor | Trust / capability |
|---|---|
| Registered peer (honest) | Holds its own device/node private keys (0600) |
| Registered peer (compromised) | Its keys and device UUID are known to an attacker |
| Network-position attacker | Can connect to coordination/relay ports; may sniff/modify or drop traffic |
| Untrusted operator with an admin credential | Has only the scopes on that credential; secrets are shown once and stored hashed |
| Coordinator host compromise | Controls netmap/policy/approvals and can issue SSH certs; cannot forge node private keys or Tailnet Lock chains. Availability and metadata confidentiality are not protected against this host |
| Legacy escrow quarantine | `escrow.json` may hold private keys for pre-v2 peers until they migrate/rotate or are revoked |

## Coordination authentication (shomescale-auth-v1)

Two challenge→response identity methods; secrets never cross the wire.

**Peer — `wg-keyproof`** (proof-of-possession of the node's WireGuard
private key via X25519):

```text
C→S {"action":…,"auth":{"method":"wg-keyproof","uuid":U,"client_nonce":Nc}}
S→C {"status":"challenge","server_nonce":Ns,"server_pubkey":P_s}   (fresh ephemeral)
C→S same request + auth{server_nonce:Ns, proof:HMAC(DH(priv_C,P_s), transcript)}
S verifies with DH(eph_priv, registered_pub_C); constant-time compare.
transcript = "shomescale-auth-v1|peer|" || Nc || Ns || U
```

**Admin — `admin-hmac`**: per-admin scoped credential created by
`python3 server.py admin create`; the server stores only SHA-256(secret) in
`admins.json` (0600); proof is `HMAC(sha256(secret), transcript)`. Scopes
include `status:read`, `keys:rotate`, `acls:reload`, `enroll:manage`,
`devices:write` and API scopes shown in `server.py admin list`.
`admin revoke <id>` kills a credential; secrets are shown once, unrecoverable,
rotatable.

**Registration (`register`)**: key-hierarchy v2 clients prove possession of
`device_pub` and send their own `node_pub`; the server never mints private
keys for v2 peers. Enrollment can require `SHOMESCALE_ENROLL_TOKEN`, per-use
auth keys (`skey-…`), and/or device approval. Without those, registration is
open to anyone reaching the coordination port — log/flag and IP-restrict or
gate it in any shared environment.

**Transport:** TCP/10000 is **TLS 1.3 with pinned server identity** (R2.1):
ALPN `shomescale/2`, self-signed or operator-supplied cert, client pins its
sha256 fingerprint (TOFU on first register or `--server-fingerprint`).
A mismatch is a hard failure (`pinned_cert_mismatch`). The auth-v1
challenge/response runs inside TLS as defence in depth. The deprecated
`--allow-plaintext`/`--insecure-plaintext` migration hatch remains explicit
and logs every plaintext connection; do not run with it in steady state.

## Authorization snapshot

| Action | Anonymous | Peer (own proof) | Peer (other identity) | Admin | Admin with scope |
|---|---|---|---|---|---|
| `register` | ✅ only via configured enrollment gate | — | — | — | — |
| `hello` / heartbeat | ❌ `auth_required` | ✅ identity-bound | ❌ claims inert | ❌ | ❌ |
| `get_peers` | ❌ | ✅ ACL-filtered by authenticated identity | ❌ | ❌ | ❌ |
| `get_keys(uuid)` | ❌ | ✅ own / legacy path only | ❌ | ❌ | ❌ |
| `rotate` | ❌ | ✅ proves old node key + device key | ❌ | ❌ | ❌ |
| `report_path`, telemetry, lock actions | ❌ | ✅ scoped to own identity | ❌ | ❌ | ❌ |
| `rotate_keys`, `reload_acls`, `get_status` | ❌ | ❌ | ❌ | ❌ | ✅ scoped credential |
| exit approvals, device approval, revocation, auth-key management | ❌ | ❌ | ❌ | ❌ | ✅ scoped credential (`devices:write`, `enroll:manage`, etc.) |

Enforced properties:

- **Replay resistance:** server nonce is fresh per connection and
  single-use (`PendingChallenge.consume`); proofs are verified only against
  the server's issued nonce, never a client-echoed value. Connections are
  single-request and close after the response.
- **Revocation** blocks authentication outright; no grace for revoked peers.
- **Rotation grace:** only the previous node key may authenticate
  `get_keys` for `AUTH_GRACE_SECONDS` (600 s) after rotation; no peer data.
- **Rate limiting:** `AuthRateLimiter` counts >10 failed authentications per
  source address in 60 s; `AuthError` handling is the single `fail()` site,
  lockout responses do not extend the lockout, and a successful auth decays
  old entries rather than clearing an attacker's history.
- **ACL identity binding:** policy/ACL filtering uses the authenticated
  identity (uuid → name/tags); client-claimed names/tags are inert.

## Web dashboard and API

Every dashboard route (`/`, assets, `/api/*`) requires a bearer token or an
HMAC-signed `HttpOnly`/`SameSite=Strict` session cookie. Non-loopback binds
without a token are refused at startup. Dynamic peer data is built with DOM
APIs/`textContent`, no HTML sinks remain, and strict CSP forbids inline
script. See [dashboard-security.md](dashboard-security.md) and
`tests/test_web_security.py`.

REST API v1 uses separately scoped API credentials (`token` / `oauth` /
`webhook` admin commands); webhook bodies are redacted; console actions are
audited. See [CLI.md](CLI.md) and `docs/audit-logging.md`.

## Feature threat notes

### Exit nodes

- Four independent gates are required to offer an exit: live node request
  (telemetry, never self-approving), node online, admin approval bound to
  node UUID/epoch, and policy offering set (`autoApprovers.exitNode` or
  `nodeAttrs`). The directory server is refused as an exit by default.
- Usage is policy-gated by `dst: ["autogroup:internet"]`; a grant for mesh
  peers never implies exit access. See [POLICY.md](POLICY.md).
- Client data plane is fail-closed: preflight refuses before touching the
  dataplane, the kill switch drops unexempted egress, `wg-quick up` fails if
  the fwmark/kill-switch is missing, post-up verification rolls back on any
  failure, and an armed `systemd-run` revert timer is disarmed only after
  verification. DNS stays direct unless `exit.dns_through_exit` is explicitly
  enabled (which exposes queries to the exit).
- IPv6 is refuse-or-route; an IPv4-only enable installs an IPv6 OUTPUT
  guard. **Residual:** server-side IPv6 address/`AllowedIPs` issuance is not
  implemented yet, so IPv6 transit across an exit is not end-to-end.
- Serving-side apply uses a dedicated table `exit` (100) and never modifies
  the main table; teardown removes all owned interfaces/routes/rules/nft/key
  files and restores enable-time sysctls (fail-closed on revoke/withdraw).
  Re-apply is idempotent; listen-port changes refuse rather than half-apply.
  Exit enable/disable is an explicit CLI action; daemon restart does not
  auto-reapply an enabled exit.

### Relay and NAT traversal

- Relay payloads remain WireGuard-encrypted end to end; the UDP relay
  (`RELAY_UDP`) and the TLS relay (`RELAY_TLS`) carry opaque WG packets and
  cannot read them.
  The control plane authorizes per-connection grants through the
  authenticated `relayb_challenge` RPC; allocation headers are not
  authorization. The TLS relay authenticates the relay host by the SHA256
  digest of its DER certificate published in the authenticated netmap;
  verification is strict pin-or-CA (no TOFU). The helper is historically
  named `_spki_b64pin`; the digest is over the whole DER, consistently on
  both ends. The TLS relay shares the same grant/revocation path.
- Spoofed-source traffic is counted/dropped; per-source token buckets are
  bounded (idle expiry, hard cap, global fallback) and persistence is atomic
  under a lock (F-1/F-3 fixes); writer/lock work is stress-tested.
- Relay sees connection metadata (source/dest identifiers, timing, volume);
  it does not see packet contents. See [adr-relay-dataplane.md](adr-relay-dataplane.md).

### Tailnet Lock (R2.6)

- Three peer actions (`lock_aum_publish`, `lock_aum_since`,
  `nodekey_sig_publish`) plus `hello`/`get_peers` advertisements; the
  coordinator holds no TLK private key and is an opaque carrier (size cap +
  parsability only).
- A malicious coordinator cannot forge an AUM signed by an untrusted TLK
  (nodes validate sig-first) and cannot roll back/drop the chain silently
  because nodes keep their own TKA and replay monotonically.
- `nodekey_sig_publish` refuses subjects that are not a registered peer's
  current node key, bounding the storage oracle.
- Coordinator withholding is a DoS only; TOFU at first enablement is
  accepted and logged, with `lock verify` for out-of-band comparison.
- Tailnet Lock and device approval are mutually exclusive in both
  directions. Disablement secrets are Argon2id-checked locally; only digests
  travel, and the disable AUM also needs a trusted-TLK signature.
- HA/Postgres backends do not carry a lock relay: lock actions return
  `not_supported` loudly rather than silently no-op.

### SSH certificates (R5.1)

- The coordinator signs short-lived OpenSSH user certificates; network
  policy and the `ssh` policy rule must both allow a request; TTL is capped
  by policy (default max 15 min). Hosts trust only the coordinator's SSH CA
  via the managed drop-in; KRL revocation updates hosts on the next
  `install-host`.
- **Residual:** certificate expiry does not terminate an already-established
  SSH session (OpenSSH semantics); revoking a live session means killing it
  or rotating. Enrolling hosts is operator-run (L2) with an existing session
  kept open across the reload. See [adr/ADR-0014-ssh-certificates.md](adr/ADR-0014-ssh-certificates.md).

### Serve

- Serve publishes only a local service to the tailnet over HTTPS with
  proven identity headers and edge ACL checks; it is not a public inbound
  exposure or Funnel-style anonymous endpoint (public exposure is
  intentionally out of scope/frozen).

### Telemetry, flows, and audit

- Telemetry is bounded structured snapshots only: no payloads, no DNS
  queries, no keys/tokens/passwords. Numeric gates reject non-finite values;
  telemetry failure never gates mesh/hello/path selection.
- Flow visibility is opt-in, local-only by default, and excludes payload,
  DNS QNAMEs, and credentials structurally.
- Configuration audit is always-on, hash-chained, and exports/archives/
  checkpoints; it records events, not payloads. Hash chaining does not
  protect against a host admin rewriting the whole file — off-box shipping
  is the compensating control.

## Residual and accepted risks

- **TLS pinning is TOFU on first register:** an attacker already holding a
  MITM position at *first* registration can substitute a cert. Out-of-band
  pinning (`--server-fingerprint` / `server cert show`) closes this.
- **Coordinator compromise:** the server can control netmap/policy,
  approve devices/exits, and issue SSH certificates. Node private keys stay
  on devices (v2), and Tailnet Lock limits node-key approval, but
  availability/integrity of coordination still depends on the server. Keep
  it hardened and backed up; use HA/DR runbooks.
- **Legacy key escrow:** `escrow.json` holds private keys only for peers not
  yet migrated to v2. Delete on rotate/revoke; a fully migrated fleet's
  server has no private-package escrow. Do not leave legacy peers unrotated.
- **Enrollment is open unless gated:** set `SHOMESCALE_ENROLL_TOKEN`, mint
  per-use auth keys, enable device approval, and IP-restrict the
  coordination port in shared environments.
- **Unrevoke is server-side only:** a revoked daemon wipes local keys and
  never re-registers; recovery is a manual fresh enrollment (no escrow
  restore). See [ENROLLMENT.md](ENROLLMENT.md#recovering-a-revoked-node).
- **Rate limiter granularity:** buckets are per source IP, so peers behind
  one NAT share a bucket; an attacker can lock out co-located peers at the
  threshold. Accepted for home/lab; per-identity second bucket is the
  upgrade if co-tenant lockout matters.
- **DoS:** connection churn on TCP/10000 and relay floods are bounded by
  message/queue limits and rate buckets but not by an external anti-DoS
  service; the rate limiter is in-memory/per-process.
- **Netmap/policy freshness:** stale clients keep the last applied policy
  until they reconnect; the epoch guard prevents rollback. Design assumes a
  trusted coordinator clock.
- **Funnel/public inbound exposure:** intentionally not implemented. Serve
  stays tailnet-only; revisit only for a named third-party public endpoint
  with explicit abuse acceptance.

## Out of scope

- The WireGuard cryptography/data plane itself (kernel WireGuard).
- A malicious kernel/root on a node — root on a device can read its own keys
  and traffic.
- Multi-tenant SaaS isolation; shomescale assumes one trusted operator/admin
  boundary per deployment.

## Test evidence

- `tests/test_auth.py` (39 tests): anonymous rejection for protected
  actions, tampered/wrong/replayed proofs (peer and admin full-exchange
  replay), server-nonce echo equality, cross-peer key requests, ACL
  identity binding, scope enforcement, admin revoke, revoked peer, rotation
  grace/expiry, enrollment token, rate limiting, RFC 7748 X25519 vectors on
  both crypto backends.
- `tests/test_peer_identity.py`, `tests/test_identity_v2.py`,
  `tests/test_input_validation.py`, `tests/test_hardening.py`,
  `tests/test_key_lifecycle.py`, `tests/test_revocation.py` cover identity,
  validation, and lifecycle.
- Exit-node, relay, HA, DNS, Serve, SSH, telemetry, and dashboard suites live
  alongside their modules (`tests/test_exit_*.py`, `tests/test_relay*.py`,
  `tests/test_netns_*.py`, `tests/test_telemetry_r7_*.py`,
  `tests/test_web_security.py`).
- Current tree collects about **2,058 tests**; privileged netns rows are
  opt-in (`SHOMESCALE_NETNS_TESTS=1`). CI runs the py3.9–3.13 matrix plus
  ruff/mypy and `ci/grep_gates.sh`.
