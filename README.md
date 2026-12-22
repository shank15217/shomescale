# shomescale

[![CI](https://github.com/shank15217/shomescale/actions/workflows/ci.yml/badge.svg)](https://github.com/shank15217/shomescale/actions/workflows/ci.yml)

A from-scratch WireGuard mesh VPN implementation built to understand how private mesh networks work. Features central coordination, DNS resolution, ACL-based group isolation, server-managed key rotation, and a web dashboard.

## Architecture

```
  Pi Cluster (x10)                    Directory Server (Rocky 9)
  ┌──────────────┐                    ┌─────────────────────────────┐
  │ client.py    │─── TCP :10000 ───>│ TCP Coordinator             │
  │ client_daemon│    (JSON)         │  ├─ PeersStore (peer reg)   │
  │ WireGuard    │<── rotate_keys ───│  ├─ ACL Engine (isolation)  │
  │ dnsmasq      │                   │  └─ Key Engine (rotation)   │
  │              │─── UDP :53 ──────>│ DNS Server (*.shomescale)   │
  │  wg0 mesh    │                   │                             │
  │ 100.64.0.x   │<── P2P ─────────>│ Web Dashboard :8080         │
  └──────────────┘                   └─────────────────────────────┘
```

See [shomescale-architecture.html](shomescale-architecture.html) for the full interactive diagram.

## Features

- **WireGuard full-mesh VPN** — P2P tunnels between every node via `wg syncconf`
- **Local mesh** — same-subnet nodes connect directly via LAN, avoiding relay/hairpin NAT
- **Central directory server** — TCP coordination with length-prefixed JSON protocol
- **UUID-based identity** — collision-proof peer identification (display names enforced unique)
- **DNS resolution** — `*.shomescale` domain via dnsmasq forwarding to server DNS
- **Web dashboard** — real-time peer list, topology graph, ACL rules (loopback `127.0.0.1:8080` by default; token auth required for any public bind — see [docs/dashboard-security.md](docs/dashboard-security.md))
- **ACL group isolation** — symmetric bidirectional isolation between groups
- **Server-managed key rotation** — central key authority with generation counter and live update
- **Key revocation** — exclude compromised peers from key rotation
- **Comprehensive test suite** — 106 pytest tests (protocol, ACL, rotation, DNS, dashboard, dashboard security, integration, local mesh)

## Modules

| Module | Purpose |
|--------|---------|
| `server.py` | Server entry point (TCP + HTTP + DNS) |
| `client.py` | Client CLI (register, start, stop, status) |
| `client_daemon.py` | Background daemon (heartbeat, peer sync, key rotation detection) |
| `client_wireguard.py` | WireGuard interface management |
| `client_dns.py` | DNS forwarding setup (dnsmasq) |
| `shomescale_protocol.py` | Length-prefixed JSON framing |
| `shomescale_store.py` | Peer registry + get_peers with ACL filtering |
| `shomescale_store_acls.py` | ACL engine (group isolation, revocation) |
| `shomescale_rotation.py` | KeyEngine (keypair generation, rotation, revocation) |
| `shomescale_dns.py` | DNS query parser + response builder |
| `shomescale_web.py` | Dashboard HTML + API endpoints |
| `shared.py` | Constants, intervals, ports |

## Protocol

All coordination uses a simple binary protocol over TCP:

```
[4-byte big-endian length][UTF-8 JSON payload]
```

**Client actions:**
- `register` — get UUID, IP, and server-generated keypair
- `hello` — heartbeat with current endpoint
- `get_peers` — fetch peer list (filtered by ACL)
- `get_keys` — fetch current keypair after rotation

**Server actions:**
- `rotate_keys` — rotate all online peers, bump generation counter
- `reload_acls` — reload ACL configuration from disk
- `get_status` — server uptime and peer statistics

## Quick Start

### Server (directory + DNS + dashboard)

```bash
python3 server.py start --bg --dns-port 53 --web-port 8080 --acls acls.json
python3 server.py status
python3 server.py stop
```

The dashboard binds `127.0.0.1` only. To expose it beyond the machine, put
TLS on a reverse proxy in front of loopback (recommended, see
[docs/dashboard-security.md](docs/dashboard-security.md)), or explicitly opt
in with a mandatory access token:

```bash
SHOMESCALE_WEB_TOKEN=*** rand -hex 24) \
  python3 server.py start --web-port 8080 --web-host 0.0.0.0 --web-allow-public
```

### Client (register + start)

```bash
python3 client.py register --server <SERVER_IP> --name my-node --listen-port 51820
python3 client.py start --server <SERVER_IP> --bg
python3 client.py status
python3 client.py stop
```

### ACL Configuration

```json
{
  "groups": {
    "team-a": ["node-1", "node-2"],
    "team-b": ["node-3", "node-4"]
  },
  "isolate": [
    { "group_a": "team-a", "group_b": "team-b" }
  ]
}
```

Isolated groups cannot see each other in peer lists or establish WireGuard tunnels.

## Security (coordination plane)

All coordination actions require authentication (`shomescale-auth-v1`):

* **Peers** prove possession of their own WireGuard private key via an X25519
  challenge/response — the key itself is never sent. `get_keys` returns only
  the caller's *own* keypair; `get_peers` ACL filtering binds to the
  authenticated identity.
* **Admin actions** (`rotate_keys`, `reload_acls`, `get_status`) require
  scoped credentials created on the server; only their SHA-256 hashes are
  stored, and the secret never crosses the wire:

  ```bash
  python3 server.py admin create --name ops --scopes keys:rotate,status:read
  python3 server.py admin list
  python3 server.py admin revoke --id <admin_id>
  ```

* Optional enrollment gate: set `SHOMESCALE_ENROLL_TOKEN` in the server
  environment to require a token for `register` (never put it in source).
* Failed authentications are rate-limited per source; revoked peers are
  rejected outright; after rotation an old key may only fetch its new keypair
  for a 10-minute grace window.

### Recovering a revoked node

A revoked client wipes its local WireGuard state (private key from
`config.json`, plus `wg0.conf`) and exits. `server.py unrevoke <peer>`
restores **server-side access only** — the daemon never re-registers by
itself, and its credentials are never re-created automatically. Recovery
is a one-time operator procedure:

* **Path A — restore the same identity (recommended).** The server is a
  key escrow: `keystore.json` (next to `peers.json` on the server) still
  holds the node's current keypair.
  1. `python3 server.py unrevoke <name> --admin-id <id> --admin-secret <secret>`
  2. On the server, read the node's entry from `keystore.json`
     (`privkey`, `pubkey`, `key_generation`).
  3. On the peer, write those values back into `config.json` (keep its
     existing `uuid`/`name`) and run `python3 client.py start`.
* **Path B — fresh enrollment (new identity).** Credentials are only ever
  re-created through the normal enrollment gate:
  1. On the peer, delete the wiped state: `rm config.json wg0.conf`
     (next to `client.py`).
  2. `SHOMESCALE_ENROLL_TOKEN=<token> python3 client.py register --server
     <SERVER_IP> --name <name> --listen-port 51820`. The revoked node's old
     name stays occupied by its store entry, so either pick a new name (the
     revoked entry remains excluded from the mesh) or have an operator
     unrevoke first and remove the stale entry from `peers.json` +
     `keystore.json` while the server is stopped.
  3. `python3 client.py start --server <SERVER_IP> --bg`

See `docs/THREAT_MODEL.md` for the full model and residual risks (the
coordination port is TLS 1.3 with pinned server identity since R2.1; the
server-side key-escrow residual closes in R2.2).

## Testing

**Development setup** (Python 3.9–3.13; CI tests the full matrix):

```bash
# Option A: uv (recommended)
uv sync --extra dev

# Option B: plain venv
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

# Run full suite (81 tests, ~30s; no root or kernel WireGuard needed —
# tests bind ephemeral ports only)
uv run pytest tests/ -v            # or: .venv/bin/python -m pytest tests/ -v

# Run specific test file
uv run pytest tests/test_integration.py -v

# Lint + type-check baseline (both must stay clean)
uv run ruff check .
uv run mypy .
```

**Test coverage (81 tests):**

| File | Tests | What's covered |
|------|-------|----------------|
| `test_protocol.py` | 10 | Length-prefixed JSON framing, edge cases |
| `test_acls.py` | 9 | ACL isolation, group membership, filtering |
| `test_rotation.py` | 12 | Key generation, rotation, persistence, revocation |
| `test_store.py` | 5 | Peer registration, hello, peer listing |
| `test_dns.py` | 13 | Query parsing, response building, live server |
| `test_web_dashboard.py` | 10 | HTML rendering, API endpoints, 404s |
| `test_web_security.py` | 25 | Bind policy, token auth, session cookies, CSP headers, stored-XSS |
| `test_integration.py` | 5 | Full server + client + ACL round-trip |
| `test_local_mesh.py` | 17 | Subnet detection, local IP, LAN-direct config, store |

## Deployment

**Production Directory Server:** Hetzner VPS (`debian-2gb-ash-1`, Debian 13, 2GB RAM)
**Local Test Server:** Rocky Linux 9 VM on Proxmox (`192.168.35.141`)
**Clients:** 10x Raspberry Pi (Debian 13) at `192.168.35.210-219`
**Internal mesh:** `100.64.0.0/24` CGNAT range
**WireGuard port:** UDP `51820`

### Required Ports (Directory Server)

| Port | Protocol | Purpose |
|------|----------|---------|
| 10000 | TCP | Coordination (register, hello, get_peers, key rotation) — **TLS 1.3 with pinned server identity (R2.1)**; clients pin the server certificate fingerprint (`server cert show`) |
| 53 | UDP | DNS resolution (`*.shomescale`) |
| 8080 | TCP | Web dashboard (optional, loopback-only by default) |

### TLS on the coordination port (R2.1)

Port 10000 speaks **TLS 1.3 (minimum) with ALPN `shomescale/2`**. On first
start the server generates a self-signed `server.crt`/`server.key` (0600)
next to `peers.json` — SAN: server node name + `<name>.shomescale` — and
prints its fingerprint; `server cert show` prints it again anytime.
Operators may supply their own pair with `--tls-cert/--tls-key`.

Clients verify that certificate by **pinning its sha256 fingerprint**
(Tailscale-style): `client register` stores the observed fingerprint in
`config.json` on first register (trust-on-first-use), or pass
`--server-fingerprint <sha256>` for out-of-band pinning. A mismatch is a
hard failure (`pinned_cert_mismatch`, non-zero exit).

**Migrating existing nodes (one release):** start the server with
`--allow-plaintext` so legacy plaintext clients keep working (each such
connection is logged `DEPRECATED`), re-register/upgrade every node with the
TLS client, then remove the flag. Plaintext is never silent: clients need
an explicit `--insecure-plaintext`, servers an explicit `--allow-plaintext`.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the full feature roadmap and technical debt tracking.

**Upcoming features:**
- Subnet routing (expose home LAN via mesh)
- Exit node (route all traffic through trusted node)
- NAT traversal (STUN + UDP hole-punching)
- DERP relay (fallback for unreachable nodes)
- Prometheus metrics endpoint
- Packaging (deb/rpm)

## Requirements

- Python 3.9+ (core runtime is stdlib-only; dev/test deps in `requirements-dev.txt`)
- Optional Postgres HA backend (`server.py --backend pg --dsn ...`): `psycopg[binary]` v3
  (psycopg2 fallback). Not needed for the default JSON store — install via
  `uv sync --extra pg` or `pip install "psycopg[binary]"`. See `docs/HA-OPERATIONS.md`.
- WireGuard (`wg`, `wg-quick`)
- `dnsmasq` (client DNS forwarding)
- `dnspython` (test suite only)

## License

MIT
