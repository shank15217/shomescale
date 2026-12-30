# Enrollment and identity

This page covers how devices join a shomescale tailnet: key hierarchy v2,
enrollment auth keys, tag identity, device approval, ephemeral nodes, and
recovering a revoked node.

## Key hierarchy v2: client-generated keys

Every node holds its own keys; the coordination host sees **public halves
only** (the Tailscale model). File locations are relative to the directory
holding `config.json` (normally `state/`).

| File (on the node) | Type | Purpose |
|---|---|---|
| `state/device.key` | Ed25519 (0600) | machine identity; signs enroll/rotate. Sent: public half only |
| `state/node.key` | X25519 = WireGuard (0600) | data-plane identity; NEVER transmitted — public half only |

The durable subject is `device_id = base32(sha256(device_pub)[:16])`.
Node-key rotations keep the node's UUID (an alias of `device_id`), IP, name,
tags, ACL position, and history.

On the coordinator, legacy private-key material is migrated on first start:

- `pubkeys.json` — public material, generations, revocation flags
- `devices.json` — signed device records (public only)
- `escrow.json` — **quarantine only** for private keys of peers not yet
  migrated. Each entry is a migration TODO; it is deleted when that peer
  proves a client-side rotation or is revoked. When it empties the file is
  removed — a fully migrated fleet's server holds zero private keys.

**Rotation:** a client authenticates with its current node key (auth-v1
wg-keyproof) and delivers an Ed25519 device signature over the canonical
rotate message bound to the connection's server nonce — possession of BOTH
keys. `rotate` is peer-gated; there is no server-side way to mint keys for
v2 peers. See [KEY-LIFECYCLE.md](KEY-LIFECYCLE.md) for expiry, grace, and
operator commands.

### Migrating a legacy fleet

Protocol is dual-accept in both directions: an upgraded server still answers
legacy `register`/`get_keys`, and an upgraded client still speaks legacy
auth. Ordering is safe:

1. **Upgrade the coordinator first.** On first start it splits an old
   `keystore.json` into `pubkeys.json` + `escrow.json` and deletes the bulk
   file. Existing clients keep working.
2. **Upgrade each node's software, then restart its daemon.** On startup the
   daemon generates `device.key`, performs its one-time migration `rotate`
   (proving the old escrowed key + the new device key), keeps its
   uuid/IP/name/ACL entry, and deletes the local copy of the old key.
3. Repeat until `escrow.json` is gone — that is the migration-complete
   signal. `server.py status` shows each peer's `legacy_escrow` flag.
4. New enrollments are v2 from day one (`client.py register`). Use
   `--legacy` only when deliberately pointing at a pre-R2.2 coordinator.

**Backout:** old clients keep working against the new server as long as
`escrow.json` still holds their keys; restoring previous software is enough
for a node. Re-run `register --legacy` only if its local state was wiped.

## Auth keys

Beyond the shared `SHOMESCALE_ENROLL_TOKEN`, the server supports per-purpose
auth keys (`skey-<id8>-<secret>`), tag identity, an opt-in device-approval
gate, and ephemeral nodes. Minting requires the `enroll:manage` admin scope;
the secret is shown ONCE and only its sha256 is stored.

```console
$ python3 server.py keys create --name ci-pod --ephemeral --tag pi-cluster \
      --expiry-days 30 [--reusable --max-uses 5] [--preapproved]
$ python3 server.py keys list          # capabilities, never secrets
$ python3 server.py keys revoke <id>   # kills FUTURE use only

$ python3 client.py up --server host --name pi01 --auth-key <secret>
# or: client.py register --auth-key <secret>  then  client.py start
```

Semantics:

- **ONE-OFF by default**; `--reusable --max-uses N` (0 = unlimited).
  Expiry 1..90 days (default 90). Redeem is atomic: a one-off key presented
  by N concurrent enrollments has exactly ONE winner.
- **Revoking a key does NOT deauthorize already-enrolled nodes** — it only
  refuses future enrollments. Removing a device is `server.py revoke`
  (device revocation), a different operation.
- **Tag identity:** tags ride on the KEY, never on the client request (a
  client-claimed `tags` field is ignored). A device enrolled with
  `tag:pi-cluster` is addressed in policy v3 by `tag:pi-cluster` — and not
  by anything targeting `autogroup:member` (tagged devices are not members;
  `autogroup:tagged` covers them).
- **tagOwners gates minting, fail-closed:** a key may only carry tags its
  CREATOR owns, where the creator is the authenticated admin credential name
  and ownership is defined solely by the policy file's `tagOwners` map
  (exact principal, `group:`, `tag:` hierarchy, `autogroup:*`). No policy
  file (or a legacy `acls.json`) means tagged keys cannot be minted.
- Auth keys require **key-hierarchy v2**; a legacy `register` carrying
  `auth_key` is refused (`auth_key_requires_v2`).
- **Secrets hygiene:** `grep -rn skey- <state dir>` must find nothing —
  `keys.json` holds sha256 hashes only (0600, atomic replace).

## Device approval

Enable with `server.py approval on` or `SHOMESCALE_REQUIRE_DEVICE_APPROVAL=1`
at first start (persisted to `settings.json`, 0600). Devices enrolling
without a `--preapproved` key come back `pending_approval`: they hold
credentials and may heartbeat but receive no netmap (`get_peers` returns
`{"status":"pending_approval","peers":[]}`) and are invisible to other
devices until approved.

```console
$ python3 server.py pending
$ python3 server.py approve <device_id>
$ python3 server.py unapprove <device_id>   # re-lock
```

Both transitions are audit events (`device_approved` / `device_unapproved`).

**Tailnet Lock and device approval are mutually exclusive** and enforced in
both directions: `server approval on` is refused with `lock_active` while a
live lock chain exists, and `client lock init` refuses while the gate is ON.
See [LOCK-DEMO.md](LOCK-DEMO.md).

## Ephemeral nodes

With an `--ephemeral` auth key:

- State is MEMORY-ONLY (never written to `peers.json`, `pubkeys.json`, or
  `devices.json`).
- The node is auto-removed 45 min after its last hello (band 30–60 min).
- `client.py logout` removes it immediately.
- A re-created node is a NEW enrollment with a NEW IP — an ephemeral node
  that vanishes cannot come back on the old identity.

## Recovering a revoked node

A revoked client wipes its local WireGuard state (private key material from
`config.json`, `wg0.conf`, and v2 `device.key`/`node.key`) and exits.
`server.py unrevoke <peer>` restores **server-side access only** — the
daemon never re-registers by itself, and credentials are never re-created
automatically.

- **No escrow restore.** For migrated v2 nodes the server never held the
  private half; revocation deletes any remaining quarantined private key.
  A revoked-then-unrevoked peer keeps its registered PUBLIC key and
  identity/IP/ACL entry, but a node that lost its local keys must re-enroll.
- **Fresh enrollment (new identity):**
  1. On the peer, delete wiped state: `rm config.json wg0.conf device.key node.key`.
  2. Re-enroll through the normal enrollment gate:
     `SHOMESCALE_ENROLL_TOKEN=<token> python3 client.py register --server <SERVER_IP> --name <name> --listen-port 51820`.
     The revoked node's old name stays occupied by its store entry, so pick a
     new name, or have an operator unrevoke first and remove the stale entry
     from `peers.json` + `pubkeys.json` + `devices.json` while the server is
     stopped.
  3. `python3 client.py start --server <SERVER_IP> --bg`.

Related: [POLICY.md](POLICY.md) for tags/grants,
[KEY-LIFECYCLE.md](KEY-LIFECYCLE.md), and [THREAT_MODEL.md](THREAT_MODEL.md).
