# Exit nodes

An **exit node** is an approved tailnet device that forwards other devices'
internet traffic. Clients keep their mesh tunnel (`wg0`) for tailnet traffic
and use a dedicated `wg-exit0` interface for internet egress.

Current status on `main`:

- **IPv4 exit service is live end to end:** client data plane (`exit enable`)
  and serving-side apply (`exit serve enable`) both exist and are exercised
  in netns acceptance rows.
- **IPv6 service is not end to end yet:** clients correctly refuse
  half-tunnelled IPv6 or route it when explicitly configured, but the
  coordinator still issues IPv4-only service addresses and peer
  `AllowedIPs`. Until server-side IPv6 issuance lands, `--route-ipv6`
  validates the client data plane/refusal paths, not live IPv6 transit.

## 1. Authorize and approve an exit node

Policy must authorize clients to use an exit and must allow the serving node
to offer one; an admin must approve the specific node. See
[POLICY.md](POLICY.md#exit-node-access-autogroupinternet) for the policy
rules. In short:

1. Add a grant with `"dst": ["autogroup:internet"]` for the clients that may
   use an exit.
2. Put the serving node in the offering set (`autoApprovers.exitNode` or
   `nodeAttrs: exit-node`).
3. Start/keep the serving node online and enable the exit feature grant
   (`features.json: exit.enabled`).
4. Approve the device by UUID/name through the admin surface
   (`approve_exit` / `revoke_exit` / `list_exits`, or REST
   `POST /devices/{id}/exit/approve|revoke`, `GET /exits`). Approvals are
   epoch-stamped and bound to the node UUID. The directory server is never an
   exit by default (`--allow-directory-server-exit` overrides explicitly).

## 2. Serve an exit node

On the approved serving node:

```bash
shomescale exit serve enable --yes
shomescale exit serve status
shomescale exit serve disable
```

- `enable` advertises the node; once the coordinator marks it serving,
  `get_peers` carries `exit_self.dataplane` and the node applies the
  rendered contract on itself:
  - `wg-exit0` interface block (conf rendered `Table = off`)
  - NAT/masquerade, antispoof nft policy, TCP MSS clamp
  - forwarding sysctls (backed up at enable time)
  - per-client `/32` host routes
- **Routing isolation:** the main routing table is never modified. Per-client
  `/32` routes live only in table **`exit` (numeric 100)**. Traffic arriving
  from clients uses `ip rule iif wg-exit0 lookup 100` (pref 100); replies are
  matched with a connmark (`ct mark 0x1`) plus `ip rule fwmark 0x1/0x1 lookup
  100` (pref 101), because replies arrive on the WAN uplink where an `iif`
  rule cannot match. A non-exit mesh peer keeps using `wg0`/main as before.
- **Idempotent apply:** contract changes re-apply with `wg syncconf`,
  route/rule replace, and atomic nft reload. A listen-port change refuses
  until teardown rather than silently half-applying.
- **Fail-closed teardown:** `exit serve disable` removes the interface, its
  key-bearing conf and `.sync` files, table-100 routes, both rules, and both
  nft tables, and restores sysctls from the **enable-time** backup. Re-apply
  never overwrites that backup, so enable → contract refresh → disable returns
  pre-serve values. `serve status` reconciles fail-closed when the coordinator
  stops showing this node serving; `serve enable` in that state refuses
  (exit 3) without tearing down existing state.

## 3. Use an exit node from a client

On a client allowed by policy:

```bash
shomescale exit enable [NAME] --yes
shomescale exit status
shomescale exit disable
```

`enable` creates a dedicated `wg-exit0` with `Table = auto`; the default
route lives in the auto table and never on `wg0` or in the main table.

- **Refuse before touch:** it installs control-path bypasses (main route +
  `ip rule` pref 100 for the coordinator `/32`, pref 101 for a remote DNS
  `/32` when DNS is not local) and verifies them plus a TCP probe to the
  control plane before changing dataplane state. On hosts where AppArmor
  confines `wg-quick`, a conf dir outside `/etc/wireguard` is refused up
  front.
- **Kill switch (default on):** an nft `inet` output chain drops non-local
  egress that is neither fwmarked to the tunnel nor exempt (coordinator,
  LAN, remote DNS). If the WireGuard fwmark is missing, `wg-quick up` fails
  closed instead of leaking.
- **DNS default is unchanged:** dnsmasq keeps `.shomescale` and upstream DNS
  on the direct bypass; the exit does **not** see queries. Setting
  `exit.dns_through_exit` is an explicit opt-in that removes the DNS bypass
  and exposes queries to the exit (disclosed in CLI output/status). The
  policy field `nameservers[].use_with_exit_node` is reserved/round-trips
  but is not wired as of this release; use `exit.dns_through_exit`.
- **IPv6 is refuse-or-route:** with `exit.route_ipv6`, the peer advertises
  `::/0` and a v6 tunnel address is required (a `::/0` route without an
  address refuses). Without it, a dual-stack client is refused up front
  while `exit.require_ipv6_route` is in force; an explicit waiver keeps v6
  direct and disclosed. A v4-only enable installs a fail-closed IPv6 OUTPUT
  guard so a later RA cannot leak.
- **Post-up verification:** after `wg-quick up`, checks confirm default
  egress resolves via `wg-exit0` (`ip route get`), the coordinator route
  survives, the coordinator probe succeeds, and the kill switch holds a
  drop rule. Any failure rolls back through the full disable path
  (`rolled_back: true`).
- **Live tunnel check:** enable probes real egress through the tunnel and
  rolls back under the armed revert if the exit is not serving — a dead exit
  cannot report a successful enable whose kill switch then blackholes
  internet.
- **Armed revert:** before any dataplane change, a transient
  `systemd-run --on-active=180` timer is armed to run
  `python client_exit.py revert` (idempotent). The timer is disarmed only
  after every post-up check passes; a vanished timer or failed disarm forces
  rollback. A host without `systemd-run` refuses the apply.
- **State:** exit mode and flags persist in `config.json`
  (`exit.dns_through_exit`, `route_ipv6`, `armed_revert`). Enable/disable is
  an explicit CLI action; a daemon restart does not automatically re-apply
  an enabled exit.

`exit enable/disable/status` require root, the feature grant
(`features.json: exit.enabled`), and interactive confirmation (`--yes` to
script). See [CLI.md](CLI.md) for every flag and machine-readable output.

## 4. Safe defaults and failure behavior

| Situation | Behavior |
|---|---|
| No policy grant for `autogroup:internet` | Client cannot select/use an exit |
| No admin approval, or node not online | Exit is not offered/selectable |
| Directory server proposed as exit | Refused unless explicitly allowed |
| `wg-quick up` loses fwmark/kill-switch rule | Enable fails and rolls back; no leak |
| Tunnel cannot carry real egress | Enable rolls back under armed revert |
| Client goes dual-stack without IPv6 route policy | Refused up front (or explicit waiver) |
| Coordinator stops showing node serving | `serve status` reconciles teardown; `serve enable` refuses exit 3 |
| `serve disable` after a contract re-apply | Routes/rules/nft/interface/key files removed; sysctls restored from enable-time backup |

## 5. Acceptance coverage

Netns acceptance rows live in `tests/test_netns_exit_s3c.py` (client
dataplane, kill switch, DNS/IPv6/armed revert, coexisting `wg0`, serving
apply/teardown) and unit coverage in `tests/test_exit_*.py`. Run privileged
rows with:

```bash
SHOMESCALE_NETNS_TESTS=1 uv run pytest tests/test_netns_exit_s3c.py -q
```

## Co-located mesh + exit (listen-port split)

A node that **joins the mesh AND serves exit clients** runs two
WireGuard interfaces (`wg0` + `wg-exit0`) in one network namespace. Two
interfaces cannot bind the same UDP port, and both shipped defaults are
51820 — so on a co-located host the **mesh keeps 51820 and the exit
moves**:

```bash
shomescale exit serve enable --listen-port 51821 ...
```

`enable` now refuses up front (no partial state) when the live `wg0`
already holds the requested port; pick any free UDP port. Verify with:

```bash
wg show wg0        # listening port: 51820
wg show wg-exit0   # listening port: 51821
```

Real-kernel proof rows: `tests/test_netns_colocated_ports.py`
(root + `SHOMESCALE_NETNS_TESTS=1`); refusal semantics:
`tests/test_exit_serve_colocated.py` (always-on unit lane).

Related: [POLICY.md](POLICY.md), [CLI.md](CLI.md),
[tests/acceptance/runbooks/exit-node-l2-runbook.md](../tests/acceptance/runbooks/exit-node-l2-runbook.md).
