# shomescale

[![CI](https://github.com/shank15217/shomescale/actions/workflows/ci.yml/badge.svg)](https://github.com/shank15217/shomescale/actions/workflows/ci.yml)

**shomescale is a self-hosted mesh VPN for Linux.** It connects machines you own into a private WireGuard network, gives each one a stable `100.64.x.x` address, and provides a Tailscale-style control plane for access policy, DNS, NAT traversal, relays, exit nodes, service sharing, SSH certificates, and operations.

It is built from scratch as a learning project and a home/lab fleet tool: the data plane is kernel WireGuard, the coordination server is Python, and the project stays small enough to read end to end.

> **Status:** active home/lab project, not a hosted product. The core feature set is implemented and merged on `main`; the current phase is testing across real WAN conditions. See [ROADMAP.md](ROADMAP.md) for shipped work and remaining gaps.

## What you can do with it

- **Connect a fleet** — laptops, servers, and Raspberry Pis join one private mesh. Traffic goes directly peer-to-peer when possible and falls back to an encrypted relay when NAT prevents a direct path: the **UDP relay** (v1.1.0) when UDP is permitted, and the **TLS relay** over TCP 443 (v1.1.x) for networks that block UDP entirely — the UDP relay can't cross them (no UDP relay path there), the TLS relay carries the same relay role inside TLS. Both carry end-to-end WireGuard-encrypted payloads; the relay host sees connection metadata and ciphertext only. See [docs/RELAYS.md](docs/RELAYS.md).
- **Control who can reach whom** — policy file v3 is deny-by-default and grants access by tags, users, groups, hosts, IP sets, and ports; a legacy `acls.json` format is still supported.
- **Route beyond the mesh** — advertise a home LAN with a subnet router, or send all internet traffic through an approved exit node.
- **Use familiar names and DNS** — `.shomescale` names, MagicDNS-style resolution, per-domain upstream resolvers, and host resolver integration that does not break existing DNS management.
- **Publish services and log in securely** — Serve local HTTP services to the tailnet with identity-aware access controls; use short-lived OpenSSH certificates for mesh SSH.
- **Operate it** — web dashboard, REST API and authenticated console, Prometheus metrics, structured logs, optional flow visibility, hash-chained audit logs, and a single-writer HA deployment on PostgreSQL.
- **Manage identity** — client-generated keys, rotation, expiry, revocation, enrollment auth keys, tags, device approval, ephemeral nodes, and optional Tailnet Lock.
- **Deploy it** — deb/RPM/systemd packaging with service lifecycle, update/recovery, and state backup/restore tooling.

## How it works

```text
                        ┌─────────────────────────────────────┐
   clients              │           coordinator               │
  ┌──────────────┐ TLS  │  server.py                          │
  │ shomescale   │─────>│  • authenticated control API        │
  │ client/daemon│      │  • policy + netmap compiler         │
  │ wg0  mesh    │      │  • DNS, dashboard, REST API         │
  │ wg-exit0     │      │  • audit / metrics / HA store       │
  └──────┬───────┘      └─────────────────────────────────────┘
         │
         ├── direct WireGuard (LAN or NAT-punched UDP) ──────> peer
         └── encrypted relay (UDP relay; TLS relay over TCP 443
             when UDP is blocked outright) ───────────────────> peer
```

The coordinator distributes configuration and policy; the actual traffic stays between nodes. A client can also be a **subnet router** (forward traffic to a LAN) or an **exit node** (forward internet traffic for other tailnet devices).

## Quick start

Requirements: Python 3.9+, WireGuard tools (`wg`, `wg-quick`), Linux networking tools, and `dnsmasq` for client DNS forwarding. The default test suite does not need root or kernel WireGuard.

### 1. Start a coordinator

```bash
# On the coordinator host (use a non-privileged DNS port for a quick local trial)
python3 server.py start --bg --dns-port 5353 --web-port 8080 --acls acls.json
python3 server.py status
python3 server.py cert show       # fingerprint clients can pin
```

The dashboard binds to `127.0.0.1` by default. To expose it beyond loopback, terminate TLS at a reverse proxy (recommended) or explicitly opt in with a mandatory token — see [docs/dashboard-security.md](docs/dashboard-security.md):

```bash
TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
SHOMESCALE_WEB_TOKEN="$TOKEN" \
  python3 server.py start --bg --web-port 8080 --web-host 0.0.0.0 --web-allow-public
```

### 2. Enroll a client

```bash
# On each machine
python3 client.py register --server <COORDINATOR_IP> --name my-node --listen-port 51820
python3 client.py start --server <COORDINATOR_IP> --bg
python3 client.py status
```

Pass `--auth-key` to `register` (or use `shomescale up --auth-key ...`) when the coordinator requires auth keys or tags. See [docs/ENROLLMENT.md](docs/ENROLLMENT.md).

### 3. Give it a policy

A minimal legacy `acls.json` is enough to start:

```json
{
  "groups": {
    "team-a": ["node-1", "node-2"],
    "team-b": ["node-3", "node-4"]
  },
  "isolate": [{ "group_a": "team-a", "group_b": "team-b" }]
}
```

For tag identity, typed grants, tests, and exit-node access, use **policy v3** instead. Start with the examples and semantics in [docs/POLICY.md](docs/POLICY.md), or validate a policy without touching a running server:

```bash
python3 shomescale_policy.py policy.json
```

## Common tasks

| I want to… | Start here |
|---|---|
| Understand policy, ACLs, tags, and exit-node access rules | [docs/POLICY.md](docs/POLICY.md) |
| Send my internet traffic through an exit node | [docs/EXIT-NODES.md](docs/EXIT-NODES.md) |
| Enroll devices with auth keys, tags, approval, or ephemeral nodes | [docs/ENROLLMENT.md](docs/ENROLLMENT.md) |
| See every client and server command | [docs/CLI.md](docs/CLI.md) |
| Publish a local service to the tailnet | [docs/SERVE-DEMO.md](docs/SERVE-DEMO.md) |
| Use short-lived SSH certificates | [docs/adr/ADR-0014-ssh-certificates.md](docs/adr/ADR-0014-ssh-certificates.md) |
| Configure DNS policy and host resolvers | [docs/DNS-POLICY.md](docs/DNS-POLICY.md), [docs/DNS-RESOLVERS.md](docs/DNS-RESOLVERS.md), [docs/QUAD100-STUB.md](docs/QUAD100-STUB.md) |
| Understand keys, rotation, expiry, and revocation | [docs/KEY-LIFECYCLE.md](docs/KEY-LIFECYCLE.md) |
| Enable Tailnet Lock | [docs/LOCK-DEMO.md](docs/LOCK-DEMO.md) |
| Run the coordinator in HA (PostgreSQL) | [docs/HA-OPERATIONS.md](docs/HA-OPERATIONS.md) |
| Monitoring, logs, flows, and audit | [docs/METRICS.md](docs/METRICS.md), [docs/FLOWS.md](docs/FLOWS.md), [docs/audit-logging.md](docs/audit-logging.md) |
| Package and operate on a host | [docs/PACKAGING.md](docs/PACKAGING.md) |
| Review the security model and threats | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Understand the relay data plane | [docs/adr-relay-dataplane.md](docs/adr-relay-dataplane.md) |
| Deploy/operate the relays (UDP relay + TLS relay) | [docs/RELAYS.md](docs/RELAYS.md) |
| Run the acceptance / netns suites | [tests/acceptance/README.md](tests/acceptance/README.md) |

## What is shipped today

- **Data plane:** WireGuard full mesh (`wg0`), the adaptive connection ladder (local-first, `LAN_DIRECT > OBSERVED_DIRECT > PUBLIC_DIRECT > PEER_RELAY > RELAY_UDP > RELAY_TLS > BLOCKED`, with per-peer "why" diagnostics — see [docs/PATH-DIAGNOSTICS.md](docs/PATH-DIAGNOSTICS.md)), NAT traversal with STUN/observed endpoints and port mapping, birthday-spraying direct-path improvement, subnet routers/HA route election, and encrypted relay fallback — the **UDP relay** (framed UDP 42042, v1.1.0) and the **TLS relay** (the same relay role inside TLS over TCP 443, v1.1.x, for networks that drop every UDP except DNS; see [docs/RELAYS.md](docs/RELAYS.md)). Honest history: in **v1.0.0** the relay code existed but the adaptive ladder was off and unwired by default, so relay fallback did **not** actually work in a default deployment; UDP-blocked networks had **no relay path at all** until the v1.1.x TLS relay shipped.
- **Exit nodes:** policy authorization (`autogroup:internet`), admin approval bound to node identity/epoch, server-rendered exit contract, client `wg-exit0` data plane with kill switch/DNS/IPv6 policy/armed revert, and serving-side apply with a dedicated routing table. See [docs/EXIT-NODES.md](docs/EXIT-NODES.md).
- **Identity and access:** policy v3 compiler with fail-closed validation and tests, client-generated key hierarchy v2, rotation/expiry/revocation, enrollment auth keys, tags, device approval, ephemeral nodes, Tailnet Lock (TKA), and audit events.
- **Services and remote access:** identity-aware Serve, short-lived SSH user certificates with host CA/KRL management, and a reserved device-local stub surface (DNS + settings UI).
- **Operations:** TLS 1.3 coordination with pinned certificates, HA single-writer coordinator on PostgreSQL, REST API v1, web console, Prometheus metrics, JSONL logs, opt-in flow visibility, telemetry snapshots, backup/restore, systemd packaging, and node state export/import.

## Known limitations and intentional scope

- **Exit-node IPv6 service is incomplete end to end:** the client data plane can route/refuse IPv6 correctly, but the coordinator currently issues service addresses and peer `AllowedIPs` from the IPv4 pool only. IPv6 transit across an exit needs a server-side IPv6 allocation follow-up. IPv4 exit service is live.
- **Public inbound exposure is intentionally not implemented:** shomescale provides Serve (tailnet-only, identity-aware) and does not expose an anonymous public Funnel-style endpoint. That design is frozen unless a concrete third-party public endpoint use case is agreed with abuse handling.
- **Not a hosted service:** nothing here is multi-tenant SaaS; backups, host hardening, and WAN test infrastructure are operator responsibilities.
- **Lab test caveats:** the full suite collects about 2,058 tests. Netns/root acceptance suites are opt-in (`SHOMESCALE_NETNS_TESTS=1`); a few timing-sensitive rows can flake under full-suite load on a shared lab host and are attributed in gate reports.

## Development and tests

Python 3.9–3.13 is supported in CI (pytest matrix + ruff/mypy).

```bash
# Install dev dependencies
uv sync --extra dev

# Fast default suite (no root, no kernel WireGuard)
uv run pytest tests/ -q

# A specific test file
uv run pytest tests/test_integration.py -q

# Lint and type check
uv run ruff check .
uv run mypy .

# Privileged netns suites (Linux lab host, root)
SHOMESCALE_NETNS_TESTS=1 uv run pytest tests/ -q
```

CI runs the same pytest matrix plus the static gates: `.github/workflows/ci.yml`, `ci/grep_gates.sh`, and the acceptance harness described in [tests/acceptance/README.md](tests/acceptance/README.md).

## Deployment

The reference lab setup is a coordinator on a small Debian VPS plus ten Debian Raspberry Pis (`192.168.35.210–219`) on a home LAN; the mesh uses the CGNAT range `100.64.0.0/24`.

- **Coordinator ports:** TCP `10000` (TLS 1.3 coordination), UDP `53` (DNS; optional), TCP `8080` (dashboard; loopback by default).
- **Client traffic:** UDP `51820` (WireGuard by default), plus relay/exit traffic on operator-chosen ports.
- **HA:** use a PostgreSQL-backed single-writer deployment; see [docs/HA-OPERATIONS.md](docs/HA-OPERATIONS.md).
- **Packaging:** build/install notes are in [docs/PACKAGING.md](docs/PACKAGING.md).

## License

MIT
