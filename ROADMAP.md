# shomescale roadmap and status

**Updated:** 2027-01-01 · reflects `main` at the v1.1.0 release (`docs/RELEASING.md`).

**v1.1.0 is released.** The adaptive-connectivity train (LAN-first ladder,
`local_endpoints[]`, Option-B relay wiring, path diagnostics) plus the RELAY_UDP
upward-recovery fix are on `main`; `shared.VERSION` is `1.1.0`. Forward-looking
work — including everything in the next-steps table below and the v1.2 slots — is
tracked in [docs/V1.2-PLAN.md](docs/V1.2-PLAN.md).

shomescale has moved from the early "WireGuard mesh + dashboard" prototype
to a feature-complete home/lab tailnet implementation. The core feature set
is merged on `main`; the active phase is **WAN validation and hardening**,
not new surface area.

## Shipped and merged

### Core mesh and control plane

| Area | Status | Notes |
|---|---|---|
| WireGuard full mesh | ✅ | `wg0`, peer sync via `wg syncconf`, display-name uniqueness + UUID identity |
| Local-LAN mesh | ✅ | Same-subnet peers connect directly via LAN endpoints |
| Coordinator | ✅ | TLS 1.3 + pinned identity, length-prefixed JSON control protocol, authenticated peer/admin surfaces |
| HA coordination | ✅ | Single-writer-per-tailnet writer lease + warm standby cache; PostgreSQL backend (S6/S6b) |
| Key hierarchy v2 | ✅ | Client-generated device/node keys; coordinator holds public halves only; legacy escrow quarantine migrates away |
| Rotation, expiry, revocation | ✅ | Client-driven rotation proving both keys, 180-day default expiry, admin extend, revoked-node recovery |
| Enrollment | ✅ | Enrollment token, per-use auth keys, tag identity, optional device approval, ephemeral nodes |
| Tailnet Lock (TKA) | ✅ | TLK-signed append-only key chain; opaque coordinator relay; TOFU adoption + `lock verify`; Argon2id disablement |
| Dashboard + REST API v1 | ✅ | Authenticated console/dashboard, API credentials, webhooks, scoped actions; loopback default |
| Audit / logs / metrics / flows | ✅ | Hash-chained audit, structured JSONL logs (+ bounded shipping), Prometheus metrics + health, opt-in local flow visibility |
| Telemetry | ✅ | Bounded v1 heartbeat snapshots (paths/netcheck/client health/diagnostics counters), NaN/inf gates, never gates mesh |
| Packaging + lifecycle | ✅ | deb/tarball/systemd units, TPM-sealed state option, atomic state updates, update/recovery, `wait`/state export-import |

### Networking

| Area | Status | Notes |
|---|---|---|
| Subnet routers | ✅ | Advertised routes with auto-approvers, HA route election, withdraw-on-down failover |
| NAT traversal | ✅ | STUN/netcheck classification, observed endpoints, PCP/NAT-PMP port mapping, birthday-spray direct-path ladder, variance-NAT acceptance |
| Relay fallback | ⚠️→✅ | v1.0.0 shipped the option-B UDP relay CODE but the adaptive ladder was off/unwired by default, so a default v1.0.0 deployment had no working relay fallback. Wired as the default ladder's bottom rung in **v1.1.0** (user-facing name: **UDP relay**). UDP-blocked networks ride the **TLS relay** (`RELAY_TLS`, TLS over TCP 443), which shipped in v1.1.x |
| Exit nodes | ✅ | Policy `autogroup:internet` grant, admin approval (UUID/epoch bound), server contract, client `wg-exit0` with kill switch/DNS/IPv6 policy/armed revert, serving-side apply with table `exit`/100 and zero-orphan teardown; IPv4 service live end to end |
| DNS | ✅ | Server DNS, versioned `dns.policy` in netmap, MagicDNS-style names, resolver adapters, Quad100 stub surface, DNS policy/exit interaction |
| Serve | ✅ | Tailnet-only HTTPS publishing with identity headers and edge ACL checks |
| SSH certificates | ✅ | Short-lived coordinator-signed OpenSSH certs, host CA/KRL install, `sshd -t` reload-only |

### Security hardening and fixes

| Area | Status | Notes |
|---|---|---|
| Control-plane auth | ✅ | Challenge/response proof-of-possession, scoped admin HMAC, replay resistance, rate limiting, TLS pinning |
| Input validation / hardening | ✅ | Register/hello validation (blocking newline-injection class), secret permissions, privileged sweep, peer identity tokens, deny-by-default ACL |
| Exit-node safety | ✅ | Forward chain scoped to `wg-exit0`, `/0` exempt refusal, conf-path/private-key hygiene, sysctl backup poisoning fix, `.sync` key-copy `0600` + unlink, armed-revert timer |
| Review fixes landed | ✅ | F-1/F-2/F-3/F-4 relay fixes, D-1/D-2/D-3 exit fixes, NaN containment, re-arm ordering, netns regression fixes |

## Next: WAN validation and known follow-ups

The standalone v1.2 feature tracker is [docs/V1.2-PLAN.md](docs/V1.2-PLAN.md): it carries the ID
(`V12-xx`), status, source card, dependencies, risk notes and proposed release slot for every
forward item, including the follow-ups below. The rows here stay as the short status view; the
tracker is the board-linked record and is what gets updated as cards land.

| Item | Status | Why it matters |
|---|---|---|
| **WAN phase: cross-network testing** | 🔜 Active | Validate NAT traversal, relay fallback, exit nodes, and DNS under real WAN conditions (Hetzner VPS + pi-cluster10 dual-WAN testbed); operator has a second-network decision pending |
| **v1.1.0 release** | ✅ Released | Adaptive-connectivity train + RELAY_UDP upward-recovery fix merged to `main`; v1.1.0 version bump, packages, tag, release branch and final lab deploy per `docs/RELEASING.md`. Forward items below start from `main` and must not fork `release/v1.1.0` |
| **Exit-node IPv6 end-to-end** — `V12-05` | ⚠️ Partial | Client refuses half-tunnels and can route v6, but coordinator still issues IPv4-only service addresses and peer `AllowedIPs`; needs server-side v6 allocation/issuance + end-to-end v6 netns row |
| **Exit apply on boot** — `V12-06` | ⚠️ Partial | `exit enable` persists flags/config; daemon restart does not automatically re-apply an enabled exit. Wire explicit boot-time reapply or document as operator action |
| **`dns.policy` `use_with_exit_node`** — `V12-08` | ⚠️ Reserved | Field round-trips through validation but is not wired as a behavior; the live control is `exit.dns_through_exit` (explicit opt-in). Decide to wire it or retire it |
| **PostgreSQL DNS policy parity** — `V12-07` | ⚠️ Partial | `dns.policy` is carried by the JSON PeersStore; `PgStore` does not implement the DNS policy mixin yet and serves policy-less (`docs/DNS-POLICY.md`) |
| **TLS relay (`RELAY_TLS`)** — `V12-01` | ✅ Shipped (v1.1.x) | Materialized the reserved rung: TLS relay client shim (`client_relayc.py`), directory `--relay-tls` flags + netmap endpoint distribution, ladder bring-up/demote with per-rung hysteresis, netns UDP-blackhole acceptance rows. User-facing name **TLS relay**; dev shorthand 'Option C' is internal-only |
| **Port-count reduction** — `V12-02` | ✅ Research closed | Verdict (`t_4082db1e`, `R10-PORT-REDUCTION.md`): STUN + observer can share one UDP socket by first-byte demux (v1.2 default); relay-B joins only as opt-in `--udp-compact` until measured; control+`/api/v1` already share one TLS/ALPN listener so `10000→443` is a number change (server dual-listen v1.2, client default v1.3); WireGuard's port is never shared. Target: TCP 443 + UDP 3478 (STUN+observer) + UDP 42042 (opt-in relay) — TCP only on default deployments |
| **v1.1.0 listener defects** — `V12-10` | ⚠️ D1/D2 fixed; D3 partial | D1 `docs/RELAY-B-DEPLOY.md` now describes the two separate listeners accurately; D2 `--observe-port` help/default now agree on 3479 and the server rejects equal STUN/observer ports at startup. D3 was evaluated and deferred: packaged STUN+observer defaults stay enabled while clients default `nat_traversal` off — gate listeners on capability in v1.2 |
| **Android client** — `V12-09` | 📝 Unscoped | Largest remaining parity gap; no card and no toolchain decision yet. `path_profile` mobile constants shipped in v1.1.0 as preparation only |
| **Code review and next-milestone cards** | ✅ Done → see tracker | The review happened (R10 decisions, code-quality audit, security review); its output is the v1.2 tracker rows and the post-review hardening cards (`V12-03`, `V12-04`). `V12-03` shipped in v1.1.0 |

## Deliberately out of scope / frozen

| Item | Decision |
|---|---|
| Public inbound Funnel-style exposure | **Not planned.** Serve-only is the product posture; the design stays frozen unless a named third-party public endpoint use case is agreed with abuse handling |
| Multi-tenant hosted SaaS | Out of scope; single-operator lab/home deployment model |
| Vendor auto-update tracking | Out of scope; local release artifacts with explicit `update` |

## Technical debt and known limitations

| Issue | Severity | Notes |
|---|---|---|
| Full-suite runtime / shared-host flakes | Medium | ~2,058 tests collected; full suite is long (~15–25+ min on lab hardware) and netns/root tiers are opt-in. A few timing rows (e.g. NAT-04, RT-03/04/05, D13 AC1) have surfaced as load-context flakes on shared hosts; attribute in gate reports and rerun alone |
| Strict-xfail red-first rows | Low | 12 collected xfail rows remain as deliberately red acceptance anchors (legacy G1 escrow tripwire, selected ACL/HA/route/robustness rows); see `tests/acceptance/README.md` |
| Legacy migration/escrow code paths | Low | Kept for dual-accept migration and legacy peers; a fully migrated fleet holds no private keys on the coordinator, but stale escrow/dark code remains to retire after fleet migration |
| Legacy `acls.json` support | Low | Still supported; policy v3 is the recommended path and legacy migration is verified equivalent |
| IPv6 exit issuance | Medium | See next-step table above; IPv4 exit service works end to end |
| RPM/container/TPM matrix | Low | `.deb`/tarball built and tested; `.rpm` spec staged but not rpmbuild-verified; container/systemd/TPM cross-host checks are environment-gated (`docs/PACKAGING.md`) |
| Dashboard public exposure | Low/By design | Loopback-only by default; public bind requires a token and should sit behind TLS reverse proxy |
| Shared NAT rate-limit bucket | Low | Per-source-IP rate limiter means co-located peers share a failure bucket; accepted for home/lab |
| Relay metadata visibility | Low/By design | Relay carries WireGuard-encrypted payloads; it can observe connection metadata (source/dest IDs, timing, volume), not contents |

## Test and CI status

- CI: GitHub Actions runs pytest on Python 3.9–3.13 plus ruff/mypy baseline and static gates.
- Default suite: **2,058 tests collected** (unit, protocol, policy, DNS, web/API, identity, HA, relay, exit, telemetry, golden files, acceptance fixtures); default tier needs no root/kernel WireGuard.
- Privileged tier: netns suites (exit, relay, NAT, routes, HA) run on a Linux lab host as root with `SHOMESCALE_NETNS_TESTS=1`.
- Acceptance harness and runbooks: [tests/acceptance/README.md](tests/acceptance/README.md), `tests/acceptance/runbooks/`.
- Static gates: `ci/grep_gates.sh` (G5 no kill-by-name, G7 atomic writes, G1b no committed debug keys); G1 is a red-by-design legacy escrow tripwire.

See [README.md](README.md) for the feature overview and links to
subsystem documentation.
