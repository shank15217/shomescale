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
- **Tailnet Lock (R2.6)** — TLK-signed append-only key chain (TKA): every peer's node key must carry an approval signature from a trusted TLK or it is dropped from `wg0` and reported with the exact `client lock sign` command; opaque coordinator relay (server cannot forge), TOFU adoption + `lock verify`, Argon2id disablement secrets, device-approval mutual exclusion — see [docs/LOCK-DEMO.md](docs/LOCK-DEMO.md)
- **Comprehensive test suite** — 106 pytest tests (protocol, ACL, rotation, DNS, dashboard, dashboard security, integration, local mesh)

## Modules

| Module | Purpose |
|--------|---------|
| `server.py` | Server entry point (TCP + HTTP + DNS) + coordinator CLI (`shomescale-server` verbs) |
| `client.py` | Canonical `shomescale` client CLI — one surface for the full verb union (register/up/start/stop/status, lock, serve, ssh, install-host, diag, state, update, …); full reference in [docs/CLI.md](docs/CLI.md) |
| `client_daemon.py` | Background daemon (heartbeat, peer sync, key rotation detection) |
| `client_wireguard.py` | WireGuard interface management |
| `client_dns.py` | DNS forwarding setup (dnsmasq) |
| `shomescale_protocol.py` | Length-prefixed JSON framing |
| `shomescale_store.py` | Peer registry + get_peers with ACL filtering + policy/audit surfaces |
| `shomescale_store_acls.py` | Legacy ACL engine (group isolation, revocation) |
| `shomescale_policy.py` | Policy file v3: HuJSON parse, fail-closed validation, grants compiler, `tests` evaluator, last-good `PolicyManager` |
| `shomescale_rotation.py` | KeyEngine (keypair generation, rotation, revocation) |
| `shomescale_lock.py` | R2.6 tailnet lock: canonical CBOR, TLK/TKA, AUM build/validate/replay, node-key sigs, disablement, opaque `LockRelay` sidecar |
| `shomescale_dns.py` | DNS query parser + response builder |
| `shomescale_web.py` | Dashboard HTML + API endpoints |
| `shared.py` | Constants, intervals, ports |

## Protocol

All coordination uses a simple binary protocol over TCP:

```
[4-byte big-endian length][UTF-8 JSON payload]
```

**Client actions:**
- `register` — enroll: key-hierarchy v2 sends client-generated
  `device_pub`+`node_pub` (signed by the device key); the legacy form
  (name+pubkey) still works during the dual-accept window and gets a
  server-minted keypair back
- `hello` — heartbeat with current endpoint
- `get_peers` — fetch peer list (filtered by ACL)
- `get_keys` — LEGACY only: fetch server-minted keypair after rotation
  (v2 peers get `rotation_required` and rotate client-side)
- `rotate` — v2 node-key rotation: proves possession of the current
  node key (auth envelope) AND the device key (signature over the
  canonical rotate message bound to the connection's server nonce)

**Server actions:**
- `rotate_keys` — bump generation for all online peers (legacy peers get
  a server-minted keypair; v2 peers must prove a client-side rotation)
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

### Policy file v3 (recommended)

The legacy format above still works. The `--acls` option also accepts a
**policy file v3** (`shomescale_policy.py`), a single declarative document —
HuJSON (with `//` and `/* */` comments, trailing commas) or plain JSON —
that is **compiled server-side into per-node IP:port netmap filters**, so
nodes never evaluate the policy language (Tailscale design, S1/S9/S10):

```jsonc
{
  "version": 3,

  "tagOwners": {                       // tags are service identities (S16);
    "pi-cluster": ["group:ops"],       // owners may be users, groups,
    "inference":  ["tag:pi-cluster"]   // autogroups or other tags
  },
  "groups": { "ops": ["alice@example.com"] },   // flat: no nested groups
  "hosts":  { "nas": "100.64.0.9" },
  "ipsets": { "lan": ["192.168.35.0/24"] },
  "autoApprovers": { "routes": { "192.168.35.0/24": ["tag:pi-cluster"] } },
  "nodeAttrs": [ { "target": ["tag:inference"], "attr": ["serve"] } ],

  "grants": [                          // the ONLY verb: allow. Deny-by-default.
    { "src": ["group:ops"],        "dst": ["tag:pi-cluster"], "ip": ["tcp:22", "udp:53"] },
    { "src": ["tag:inference"],    "dst": ["tag:pi-cluster"], "ip": ["tcp:8080"] },
    { "src": ["tag:pi-cluster"],   "dst": ["tag:pi-cluster"], "ip": ["*"] },
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"] }  // never matches tagged devices
  ],

  "ssh": [],                           // parsed; enforced from R2.6/R5 on

  "tests": [                           // evaluated at compile time; ANY
    { "src": "tag:inference", "proto": "tcp",   // failure rejects the whole file
      "accept": ["tag:pi-cluster:8080"],
      "deny":   ["tag:pi-cluster:22"] }
  ]
}
```

Key semantics:

* **Deny-by-default, additive union.** A pair with no covering grant is
  refused; grants only ever add capability. There is no `action` field and
  no `deny` verb (`grants` and the compat `acls` flavor both reject it).
* **Selectors:** `tag:`, `group:`, `autogroup:member|tagged|self|owner|admin`,
  `user:*@domain`, `email`, `100.x.y.z`, CIDR, `host:<alias>`, `ipset:<name>`,
  `*`. `ip` entries (`"*" | "tcp" | "udp" | "tcp:443" | "tcp:8000-8080" |
  "443"`) are mandatory and explicit. `app` capabilities, `srcPosture` and
  `via` are out of scope for v1 of this file (parsed fields are reserved).
* **Fail-closed compile.** Bad syntax, unknown tags (`tagOwners`), nested or
  empty groups, bad selectors, failing `tests`, >1 MiB files, >64 nesting or
  >5 s compile time all raise a precise error path, e.g.
  `grants[2].dst[0]: tag:prod not defined in tagOwners` — the previously
  applied policy **keeps serving** and a `policy_rejected` audit event is
  recorded (`store.get_audit_events()`).
* **Typed refusal.** `engine.check(src, dst, port, proto)` returns a
  machine-readable `CheckDecision` (`anonymous_source`, `no_matching_grant`,
  `port_or_protocol_not_granted`, `dropped_by_rule`) — the surface the R2.8
  Serve edge ACL and R5 SSH check-mode build on.
* **Exit-node grants (S3-A).** `autogroup:internet` is a valid `dst` and
  nothing else: a grant like
  `{ "src": ["tag:laptops"], "dst": ["autogroup:internet"], "ip": ["tcp:*", "udp:*"] }`
  authorizes those devices to *use* an exit node (Tailscale dst-only
  semantics — the grant names no mesh device, grants no peer visibility, and
  never appears as a netmap CIDR; `0.0.0.0/0` never rides on `wg0`). It is
  rejected with a placement error in `src`, in mixed `dst` lists, in the
  compat `acls` flavor, and in `ssh` rules. `engine.exit_access(name)` /
  `engine.can_use_exit_node(name)` answer the usage question (reason
  `no_exit_node_grant` when uncovered — deny-by-default; a mesh-wide
  `dst: ["*"]` grant never implies exit access), `compile()` carries the
  verdict per node as `exit_node: {allowed, reason, detail}`, and
  `engine.may_offer_exit(name)` reads the admin-approved offering set
  (`autoApprovers.exitNode` selectors or `nodeAttrs` `exit-node`; empty =
  nobody may offer). Datapath wiring (`wg-exit0`) is S3-B.
* **Exit-node approval + server config (S3-B).** Serving an exit requires
  the conjunction of four gates: a live request from the node
  (`advertise_exit` on register/heartbeat — telemetry, never
  self-approving), the node online, an **admin approval** bound to the
  node UUID and epoch-stamped like route approvals
  (`approve_exit` / `revoke_exit` / `list_exits` on the admin-hmac and
  `devices:write` REST surfaces: `POST /devices/{id}/exit/approve|revoke`,
  `GET /exits`), and the policy OFFERING set from S3-A — an admin cannot
  smuggle a node the operator's policy does not name, and vice versa.
  The **directory server is never an exit node by default**; approval
  refuses it (`directory_server_exit`, 403) unless the operator passes
  `--allow-directory-server-exit`. Exit SELECTION (`exit_node` on
  heartbeat / `config.json`) is refused for unapproved targets, and
  `get_peers` carries the per-node exit view: `exit_self` (state plus the
  server-rendered `dataplane` contract while serving: wg-exit0 peer
  expectations, forwarding sysctls, nft antispoof — only tailnet sources
  enter, else drop — masquerade NAT toward the egress, TCP MSS clamped in
  both directions), `exit_available` (offered exits, visible only to
  policy-authorized clients) and `exit_selected`. features.json `exit`
  block stays default-off (safe-mode forces off). The client-side
  application of that contract is S3-C (next bullet).
* **Exit-node client data plane (S3-C).** `shomescale exit enable [NAME]` /
  `disable` / `status` applies the server-rendered contract on a **dedicated
  `wg-exit0`** interface with `Table = auto`: the default route lives in the
  auto table and never on wg0 or in the main table, so the mesh keeps talking
  to peers directly while internet egress rides the tunnel. Enable is
  refuse-before-touch: it installs the control-path **bypass** (main-table
  route + `ip rule` pref 100 for the directory-server `/32`, and pref 101
  for a remote DNS `/32` when DNS is not materialised locally), then
  **preflights** — bypass rules/routes verified and a TCP probe to the
  control plane must succeed, and on a host where AppArmor confines
  `wg-quick` (enforce) a conf dir outside `/etc/wireguard` is refused
  up-front (the confined binary could not read it) — any refusal removes the
  bypass and changes nothing else. The **kill switch** is on by default: an
  nft `inet` output-hook chain drops every non-local egress that is neither
  fwmarked onto the tunnel nor exempt (server, LAN, remote-DNS CIDRs), and
  its PostUp ends in `test -n "$m"` on the WG fwmark — if the mark is
  missing, `wg-quick up` *fails* rather than leaking traffic. Sysctls follow
  design §6.5 (`ip_forward`, `src_valid_mark=1`, `rp_filter` all=2 +
  `wg-exit0`=0 — max(all, iface) semantics); the netns rows pin the
  **observed** rp_filter contract on kernel 7.0.0-44: strict `all=1` was
  measured *not* to break the reverse path because wg-quick's pref-99
  inverted-fwmark policy rule is consulted by the rp lookup (documented in
  `tests/test_netns_exit_s3c.py` rather than silently asserted). After
  `wg-quick up`, four post-up verifications must all pass — default egress
  resolves via `wg-exit0` (`ip route get`, not `route show`, because of
  `Table = auto`), the control-plane route is not swallowed by the tunnel,
  the control-plane TCP probe still succeeds with the tunnel up, and the
  kill-switch chain really holds a drop rule — any failure runs the full
  disable path and returns `rolled_back: true`; enable never leaves a
  half-enabled state. `disable` measures teardown (the netns row gates
  `wg-quick down` + bypass removal + route restore at **< 1 s**, kill switch
  flushed by PreDown). `status` is local-only (config + `wg show`; it
  parses the machine-format transfer counters and the `flags` token because
  a live `wg-exit0` prints `state UNKNOWN`). Enable additionally requires
  the feature grant (`features.json: exit.enabled`), root, and interactive
  confirmation (`--yes` to script it).
* **Exit policy & safety (S3-D)** closes the two leak classes and the
  lockout class on the client. **IPv6 is refuse-or-route, never
  half-tunnelled:** with `exit.route_ipv6` the peer advertises `::/0` and
  a v6 tunnel address is mandatory (a `::/0` route without an address is
  a silent no-op, so that combination REFUSES); without it, a client that
  has a real IPv6 default route is refused up front while the policy
  `exit.require_ipv6_route` (default on) is in force — an operator who
  explicitly waives it gets v6 staying direct, disclosed, never silent. A
  v4-only enable renders a fail-closed nft IPv6 OUTPUT guard so an RA
  appearing mid-session cannot leak. **DNS default is unchanged** —
  dnsmasq keeps `.shomescale` and the pref-101 bypass plus the DNS
  kill-switch exemption keep directory/upstream DNS reachable direct (the
  exit does NOT see queries); `exit.dns_through_exit` is an explicit
  opt-in that removes both and discloses it: *the exit node now sees your
  DNS queries*. **Armed revert (design §7.2) wraps every apply:** before
  any dataplane change a transient `systemd-run --on-active=180` timer
  (`AccuracySec=1s`; coalesced timers are not a watchdog) is armed whose
  payload — `python client_exit.py revert`, idempotent and
  never-failing — tears down exactly what enable installs; the timer is
  disarmed only after every post-up verification passes, a rollback that
  fails deliberately leaves it armed as the only cleanup, a vanished
  timer or failed disarm forces a rollback, and a host without
  `systemd-run` refuses the apply outright. Exit mode and every policy
  flag persist to `config.json` (`exit.dns_through_exit`,
  `route_ipv6`, `armed_revert`) and round-trip through
  `load_exit_state`. The netns rows add dual-stack refusal with zero
  residue, DNS default-vs-opt-in on the real dataplane, and a live
  systemd-timer harness proving the armed revert restores connectivity
  inside its window with no human action
  (`tests/test_netns_exit_s3c.py` rows 7–9). **Documented residual:**
  the server issues service addresses and peer `AllowedIPs` from the
  IPv4 pool only (`internal_ip + "/32"`, `shomescale_store.py`), so
  end-to-end IPv6 through an exit additionally needs the server-side
  IPv6 address allocation + AllowedIPs issuance follow-up; until that
  lands, `--route-ipv6` proves the *client* dataplane (route, tunnel
  address, verification) and the refusal/guard paths, not live v6
  transit across the tailnet.
* **Exit serving is live (S4): the serving node consumes its own
  `exit_self.dataplane`.** `shomescale exit serve enable|disable|status`
  on an approved node drives the same authenticated `get_peers` fetch
  that carries `exit_self`: once the server marks this node serving, the
  rendered contract is applied **on this node** by
  `client_exit.enable_exit_serving` — `wg-exit0` brought up from the
  issued peers (conf rendered `Table = off`), the golden nft render
  (NAT/masquerade, antispoof, MSS clamp) applied **verbatim**, and the
  contract sysctls applied after backing the global values up. **The
  wg0/wg-exit0 `/32` overlap is resolved with a dedicated routing
  table:** per-client `<client_ip>/32` host routes live ONLY in table
  `exit` (numeric 100), and selection is per-session — `ip rule iif
  wg-exit0 lookup 100` priority 100 for traffic arriving from clients,
  plus a companion `inet shomescale_exit_serve` connmark stamp
  (`ct mark set 0x1`) with `ip rule fwmark 0x1/0x1 lookup 100` priority
  101 for the replies, which arrive on the WAN uplink where an `iif`
  rule can never match (kernel semantics pinned by the netns rows). The
  **main table is never modified** — wg0 keeps full mesh authority
  (byte-identical `ip route show table main` across apply and teardown
  is asserted in `tests/test_netns_exit_s3c.py` rows 11–13). Re-apply
  on a contract change is idempotent (`wg syncconf`, route/rule
  *replace*, atomic nft table reload); a listen-port change honestly
  refuses until teardown. `serve disable` removes EVERYTHING the
  applier owns fail-closed — the interface, its conf and `.sync`
  key-bearing files, the table-100 routes, both rules, both nft tables
  — and restores the sysctls it changed from the backup captured at
  ENABLE time: a re-apply never banks its own values over it, so a full
  enable → contract-change re-apply → disable cycle returns the exact
  pre-serve values (zero orphans is a netns acceptance row; the main
  table is not in the teardown set because it is not in the apply set).
  `serve status` reconciles fail-closed — when the server stops showing
  this node serving (revoke, withdraw) it tears everything down;
  `serve enable` in that state REFUSES (exit 3) without tearing down
  existing kernel state — run `serve disable` to remove it. The client-side live-egress probe from S3-F2b now
  SUCCEEDS against a real S4-served exit — enable still rolls back
  under the armed revert if a tunnel carries no traffic.
* **Visibility is bidirectional** (P2-6): a one-direction grant shows no
  peer, because the WireGuard tunnel could not carry return traffic.
* **Legacy migration:** `compile_policy("acls.json", device_names=[...])`
  translates `{groups, rules, isolate}` into complementary allow-only
  grants plus generated `tests` proving both directions of every isolation
  pair fail; the migration is verified byte-identical to the old engine's
  per-node peer sets (`tests/test_policy_v3.py`, acceptance ACL-04).

Validate/inspect a policy file without touching the running server:

```bash
python3 shomescale_policy.py policy.json          # ok -> prints hash + summary
```

```python
from shomescale_policy import compile_policy
engine = compile_policy("policy.json", devices=[{"name": "pi-01", "tags": ["pi-cluster"],
                                                 "internal_ip": "100.64.0.11"}])
engine.is_allowed("pi-01", "pi-02", port=22, proto="tcp")   # True (group ops)
engine.netmap_filters("pi-01")   # [{proto, dst_cidr, port_from, port_to}, ...]
engine.compile("pi-01", peers, config_epoch=store.current_epoch())  # per-node netmap
```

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
  environment (shared token). For per-device credentials use
  **auth keys** instead — see *Enrollment: auth keys, tag identity,
  device approval (R2.4)* below.
  environment to require a token for `register` (never put it in source).
* Failed authentications are rate-limited per source; revoked peers are
  rejected outright; after rotation an old key may only fetch its new keypair
  for a 10-minute grace window.

### Key hierarchy v2: client-generated keys (no server escrow)

Every node now holds its own keys; the coordination host only ever sees
PUBLIC halves (the Tailscale model):

| File (on the node)   | Type                    | Purpose |
|----------------------|-------------------------|---------|
| `state/device.key`   | Ed25519 (0600)          | machine identity; signs enroll/rotate. Sent: public half only. |
| `state/node.key`     | X25519 = WireGuard (0600) | data-plane identity; NEVER transmitted — public half only. |

`state/` here is the directory holding `config.json`. The durable subject
is `device_id = base32(sha256(device_pub)[:16])`: node-key rotations keep
the node's uuid (kept as an alias of `device_id`), IP, name, ACL position
and history. Server-side, `keystore.json` (bulk private-key escrow) is
migrated on first start into:

* `pubkeys.json` — public material, generations, revocation flags;
* `devices.json` — signed device records (public only);
* `escrow.json` — **quarantine** for private keys of peers that have NOT
  yet migrated. Every entry is a migration TODO: deleted when that peer
  proves a client-side rotation, or when it is revoked. When it empties,
  the file is removed — a fully migrated fleet's server holds zero
  private keys.

**Rotating:** a client authenticates with its CURRENT node key (auth-v1
wg-keyproof) and delivers an Ed25519 device signature over the canonical
rotate message bound to the connection's server nonce — possession of
BOTH keys, mirroring Tailscale's key replacement. `rotate` is peer-gated;
there is no server-side way to mint keys for v2 peers.

#### Operator migration steps (the 10 Raspberry Pis)

Protocol is dual-accept in both directions: an upgraded server still
answers legacy `register`/`get_keys`, and an upgraded client still speaks
legacy auth. Ordering is safe:

1. **Upgrade the coordination host first.** On first start it splits the
   old `keystore.json` into `pubkeys.json` + `escrow.json` and DELETES
   the bulk file. Nothing else changes for the old clients — they keep
   heartbeating and fetching keys as before.
2. **Upgrade each node's software, then restart its daemon.** On startup
   the daemon generates `device.key`, performs its one-time migration
   `rotate` (proving the old escrowed key + the new device key), keeps
   its uuid/IP/name/ACL entry, and deletes its local copy of the old key.
   The server simultaneously deletes that peer's `escrow.json` entry.
3. Repeat until `escrow.json` is gone — that file's absence is the
   migration-complete signal. `server.py status` shows each peer's
   `legacy_escrow` flag meanwhile.
4. Newly enrolled nodes are v2 from day one (`client.py register`). Only
   pass `--legacy` when deliberately pointing at a pre-R2.2 coordinator.

**Backout:** old clients keep working against the new server for as long
as `escrow.json` holds their keys, so a node can be rolled back simply by
restoring its previous software; re-run `register --legacy` only if its
local state was wiped.

#### Design decision: the `sshcert` envelope (drift item D3)

The device record schema is FROZEN as-is — the SSH certificate path
(R5.1, `t_6fc75154`) does NOT add fields to it. Signed statements share
one canonical format (`SCHEMA_TAG|type|sorted-JSON`); an `sshcert`
statement will be its own signed type keyed by the same `device_id`.
R5.1 can therefore ship without any device-record migration.

### Enrollment: auth keys, tag identity, device approval (R2.4)

Beyond the shared `SHOMESCALE_ENROLL_TOKEN`, the server supports
**per-purpose auth keys** (`skey-<id8>-<secret>`), **tag identity**, an
opt-in **device-approval gate**, and **ephemeral nodes** — modeled on
Tailscale's auth keys / tags / device approval / ephemeral nodes.

**Mint a key** (admin scope `enroll:manage`; the secret is shown ONCE,
the server stores only its sha256):

```console
$ python3 server.py keys create --name ci-pod --ephemeral --tag pi-cluster \
      --expiry-days 30 [--reusable --max-uses 5] [--preapproved]
$ python3 server.py keys list          # capabilities, never secrets
$ python3 server.py keys revoke <id>   # kills FUTURE use only
```

**Enroll with it**:

```console
$ python3 client.py up --server host --name pi01 --auth-key <secret>
# or: client.py register --auth-key <secret>  then  client.py start
```

Semantics (Tailscale parity):

* **ONE-OFF by default**; `--reusable --max-uses N` (0 = unlimited).
  Expiry 1..90 days (default 90). Redeem is atomic: a one-off key
  presented by N concurrent enrollments has exactly ONE winner.
* **Revoking a key does NOT deauthorize already-enrolled nodes** — it
  only refuses future enrollments. Removing a device is `revoke`
  (device revocation), a different operation.
* **Tag identity**: tags ride on the KEY, never on the client request
  (a client-claimed `tags` field is ignored). A device enrolled with
  `tag:pi-cluster` is addressed in policy v3 by `tag:pi-cluster` — and
  by nothing that targets `autogroup:member` (tagged devices are not
  members; `autogroup:tagged` covers them).
* **tagOwners gates minting, fail-closed**: a key may only carry tags
  its CREATOR owns, where the creator is the authenticated admin
  credential name and ownership is defined solely by the policy file's
  `tagOwners` map (exact principal, `group:`, `tag:` hierarchy,
  `autogroup:*`). No policy file (or a legacy `acls.json`) → tagged
  keys cannot be minted at all.
* **Device approval** (opt-in): `server approval on` (or env
  `SHOMESCALE_REQUIRE_DEVICE_APPROVAL=1` at first start, persisted to
  `settings.json`, 0600). Devices enrolling WITHOUT a `--preapproved`
  key come back `pending_approval`: they hold credentials and may
  heartbeat, but receive NO netmap (`get_peers` →
  `{"status":"pending_approval","peers":[]}`) and are invisible to
  every other device until approved.
  ```console
  $ python3 server.py pending
  $ python3 server.py approve <device_id>
  $ python3 server.py unapprove <device_id>   # re-lock
  ```
  Both transitions are audit events (`device_approved` /
  `device_unapproved`). **Tailscale incompatibility (documented, S4):
  Tailnet Lock and device approval are mutually exclusive products** —
  and R2.6 enforces it in BOTH directions: `server approval on` is
  refused with `lock_active` while a live lock chain exists, and
  `client lock init` refuses to start a chain while the gate is ON.
* **Ephemeral nodes** (`--ephemeral` key): state is MEMORY-ONLY (never
  written to `peers.json`, `pubkeys.json`, or `devices.json`), the
  node is auto-removed 45 min after its last hello (band 30–60 min),
  `client.py`-side `logout` removes it immediately, and a re-created
  node is a NEW enrollment with a NEW IP. Like Tailscale: an ephemeral
  node that vanishes cannot come back on the old identity.
* Auth keys require **key-hierarchy v2** (client-generated device/node
  keys); a legacy `register` carrying `auth_key` is refused
  (`auth_key_requires_v2`).
* **Secrets hygiene**: `grep -rn skey- <state dir>` must find nothing —
  `keys.json` holds sha256 hashes only (0600, atomic replace).

OIDC/SSO enrollment is deliberately deferred (design §7.4.6): its
trigger is the day shomescale grows a real multi-user store; auth keys
cover every headless flow in the meantime.
### Short-lived SSH certificate login (R5.1)

`python3 client.py ssh <host> [--user U] [--ttl 5m] [--print-cert]
[--request-only]` asks the coordinator to sign a user certificate for the
target mesh host (network grant AND the policy `ssh` rule must allow it;
TTL capped by the policy, default max 15 m), writes the cert to
`~/.ssh/shomescale/<host>-cert.pub` and execs `ssh` with an explicit
`CertificateFile`/`IdentityFile`/`IdentitiesOnly=yes` — nothing is ever
auto-picked-up from `~/.ssh`. `--request-only` prints the cert without
connecting; `--print-cert` shows it before exec.

On the target host, root runs `python3 client.py install-host`: it fetches
the SSH CA public keys + current KRL from the coordinator and writes
`/etc/shomescale/ssh-ca/` (per-CA `.pub` files, `trusted_cas.pub` — the
single file `TrustedUserCAKeys` names, because OpenSSH 10.x does **not**
expand globs there — and an always-present valid `revoked.krl`), an EMPTY
principals dir (`/etc/shomescale/ssh-principals/%u`: no file = nobody
logs in via cert; the operator adds Unix names), and the managed drop-in
`/etc/ssh/sshd_config.d/60-shomescale-ssh.conf`. `sshd -t` gates every
apply and applying is **reload only, never restart**. `uninstall-host`
removes exactly these artefacts (documented one-liner rollback: delete
the drop-in + `systemctl reload sshd`).

Two properties operators must know (full reasoning in
`docs/adr/ADR-0014-ssh-certificates.md`): certificate **expiry does NOT
terminate an already-established SSH session** — revocation of a live
session still means what it always meant on OpenSSH (kill the session or
rotate); and **enrolling the ten Pis is L2, operator-run** — one Pi at a
time, with an existing session kept open across the reload as your
lifeline. Revocation: `server.py ssh-revoke` (by device and/or cert
serial) updates the KRL; hosts pick it up on the next `install-host`.

### Recovering a revoked node

A revoked client wipes its local WireGuard state (private key material
from `config.json`, plus `wg0.conf`, plus v2 `device.key`/`node.key`)
and exits. `server.py unrevoke <peer>` restores **server-side access
only** — the daemon never re-registers by itself, and its credentials
are never re-created automatically. Recovery is a one-time operator
procedure:

* **No escrow restore (R2.2).** The old Path A — reading the node's
  private key back out of the server's `keystore.json` — is GONE by
  design: revocation deletes any remaining quarantined private key
  (`escrow.json` entry), and for migrated v2 nodes the server never
  held the private half in the first place. A revoked-then-unrevoked
  peer keeps its registered PUBLIC key (so its identity/IP/ACL entry
  can serve again), but a node that lost its local keys must re-enroll.
* **Fresh enrollment (new identity).** Credentials are only ever
  re-created through the normal enrollment gate:
  1. On the peer, delete the wiped state: `rm config.json wg0.conf
     device.key node.key` (next to `client.py`).
  2. `SHOMESCALE_ENROLL_TOKEN=<token> python3 client.py register --server
     <SERVER_IP> --name <name> --listen-port 51820`. The revoked node's old
     name stays occupied by its store entry, so either pick a new name (the
     revoked entry remains excluded from the mesh) or have an operator
     unrevoke first and remove the stale entry from `peers.json` +
     `pubkeys.json` + `devices.json` while the server is stopped.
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
