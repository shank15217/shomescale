# Access policy: ACLs and policy file v3

shomescale supports two access-control formats. Both compile **server-side**
into per-node netmap filters: clients never evaluate policy themselves.

- **Legacy `acls.json`** — groups plus pairwise isolation. Still supported.
- **Policy file v3** — the recommended format: tags, users/groups, typed
  grants, `tests`, auto-approvers, and exit-node usage grants.

`--acls` on `server.py` accepts either format. The rest of this page covers
the current policy v3 semantics; it is the reference for the policy compiler
in `shomescale_policy.py`.

## Legacy `acls.json`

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

Isolated groups cannot see each other in peer lists or establish WireGuard
tunnels. `compile_policy("acls.json", device_names=[...])` translates the
legacy format into complementary allow-only v3 grants plus generated `tests`
proving both directions of every isolation pair fail; the migration is
verified byte-identical to the old engine's per-node peer sets
(`tests/test_policy_v3.py`).

## Policy file v3

A single declarative document — HuJSON (with `//` and `/* */` comments and
trailing commas) or plain JSON — compiled into per-node `IP:port` netmap
filters.

```jsonc
{
  "version": 3,

  "tagOwners": {                       // tags are service identities
    "pi-cluster": ["group:ops"],       // owners may be users, groups,
    "inference":  ["tag:pi-cluster"]   // autogroups, or other tags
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
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"] }
  ],

  "ssh": [],                           // parsed and enforced by the SSH cert flow

  "tests": [                           // evaluated at compile time; ANY
    { "src": "tag:inference", "proto": "tcp",   // failure rejects the whole file
      "accept": ["tag:pi-cluster:8080"],
      "deny":   ["tag:pi-cluster:22"] }
  ]
}
```

### Key semantics

- **Deny-by-default, additive union.** A pair with no covering grant is
  refused; grants only ever add capability. There is no `action` field and
  no `deny` verb (`grants` and the compat `acls` flavor both reject it).
- **Selectors:** `tag:`, `group:`, `autogroup:member|tagged|self|owner|admin`,
  `user:*@domain`, `email`, `100.x.y.z`, CIDR, `host:<alias>`, `ipset:<name>`,
  `*`. `ip` entries (`"*" | "tcp" | "udp" | "tcp:443" | "tcp:8000-8080" |
  "443"`) are mandatory and explicit. `app` capabilities, `srcPosture`, and
  `via` are reserved/out of scope for v1 of this file.
- **Fail-closed compile.** Bad syntax, unknown tags (`tagOwners`), nested or
  empty groups, bad selectors, failing `tests`, >1 MiB files, >64 nesting or
  >5 s compile time all raise a precise error path, e.g.
  `grants[2].dst[0]: tag:prod not defined in tagOwners` — the previously
  applied policy keeps serving and a `policy_rejected` audit event is
  recorded (`store.get_audit_events()`).
- **Typed refusal.** `engine.check(src, dst, port, proto)` returns a
  machine-readable `CheckDecision` (`anonymous_source`, `no_matching_grant`,
  `port_or_protocol_not_granted`, `dropped_by_rule`) — the surface the Serve
  edge ACL and SSH check-mode build on.
- **Visibility is bidirectional** (P2-6): a one-direction grant shows no
  peer, because the WireGuard tunnel could not carry return traffic.

### Exit-node access: `autogroup:internet`

Exit-node usage is a policy decision separate from ordinary peer grants.

- `autogroup:internet` is a valid `dst` and nothing else:
  ```jsonc
  { "src": ["tag:laptops"], "dst": ["autogroup:internet"], "ip": ["tcp:*", "udp:*"] }
  ```
  It authorizes those devices to *use* an exit node. It names no mesh
  device, grants no peer visibility, and never appears as a netmap CIDR;
  `0.0.0.0/0` never rides on `wg0`.
- Placement is strict: `autogroup:internet` is rejected in `src`, in mixed
  `dst` lists, in the compat `acls` flavor, and in `ssh` rules.
- `engine.exit_access(name)` / `engine.can_use_exit_node(name)` answer the
  usage question (`no_exit_node_grant` when uncovered — deny-by-default; a
  mesh-wide `dst: ["*"]` grant never implies exit access). `compile()`
  carries the verdict per node as `exit_node: {allowed, reason, detail}`.
- `engine.may_offer_exit(name)` reads the admin-approved offering set
  (`autoApprovers.exitNode` selectors or `nodeAttrs` `exit-node`; empty =
  nobody may offer).

**Offering an exit node requires four gates:** a live request from the node
(`advertise_exit` on register/heartbeat — telemetry, never self-approving),
the node being online, an admin approval bound to the node UUID and
epoch-stamped like route approvals
(`approve_exit` / `revoke_exit` / `list_exits` on the admin-hmac and
`devices:write` REST surfaces: `POST /devices/{id}/exit/approve|revoke`,
`GET /exits`), and the policy offering set above — an admin cannot smuggle
in a node the operator's policy does not name, and vice versa.

The **directory server is never an exit node by default**; approval refuses
it (`directory_server_exit`, 403) unless the operator passes
`--allow-directory-server-exit`.

Exit selection (`exit_node` on heartbeat / `config.json`) is refused for
unapproved targets. `get_peers` carries the per-node exit view: `exit_self`
(state plus the server-rendered dataplane contract while serving),
`exit_available` (offered exits, visible only to policy-authorized clients),
and `exit_selected`. The `features.json` `exit` block is default-off
(safe-mode forces off). Datapath details and commands are in
[EXIT-NODES.md](EXIT-NODES.md).

## Validate and inspect a policy

```bash
python3 shomescale_policy.py policy.json    # ok -> prints hash + summary
```

```python
from shomescale_policy import compile_policy

engine = compile_policy(
    "policy.json",
    devices=[{"name": "pi-01", "tags": ["pi-cluster"], "internal_ip": "100.64.0.11"}],
)
engine.is_allowed("pi-01", "pi-02", port=22, proto="tcp")
engine.netmap_filters("pi-01")
engine.compile("pi-01", peers, config_epoch=store.current_epoch())
```

Related: [ENROLLMENT.md](ENROLLMENT.md) (auth keys and tags),
[EXIT-NODES.md](EXIT-NODES.md), [CLI.md](CLI.md).
