# shomescale Key Lifecycle (R2.5)

Node keys are no longer immortal. Every device carries an expiry on its
node key, rotation is client-driven (the server never holds a node private
key after the R2.2 migration), and expiry/rotation propagate through the
`config_epoch` bump so peers drop a dead key within one netmap epoch.

## Device record fields

Each key entry (mirrored into the signed device record and the peers
view) carries:

| field | meaning |
|---|---|
| `expires_at` / `key_expires_at` | epoch seconds when the current node key expires (`None` = never) |
| `expiry_disabled` | bool — set automatically for **tagged** devices at registration |
| `last_rotation` | epoch seconds of the most recent proven rotation |
| `grace_until` | epoch seconds until which the *rotated-away* old key may still call `get_keys` |

Verdict rule: an entry is expired only when `now > expires_at + 300`
(clock-skew tolerance `CLOCK_SKEW_TOLERANCE_SECONDS`, so ±300 s of skew
between the coordinator and devices never causes a false expiry).

## Expiry policy

- **Default: 180 days.**
- Per-device override at registration: `--key-expiry DAYS` (1..180).
- **Tagged devices default to `expiry_disabled`** unless `--key-expiry`
  is passed explicitly (it overrides the tagged default).
- An entry that predates R2.5 (no `expires_at`) is *not* expired;
  expiry begins at its next rotation or policy change.

## What expiry does

An expired node key still authenticates (proof-of-possession succeeds),
but until it re-auths:

1. only `get_keys` / `rotate`-class actions are allowed — enough to
   self-heal, nothing else;
2. its own netmap contains **no peers** (it cannot learn anyone's public
   key, so it cannot build a tunnel);
3. every peer's netmap drops it — the store flags `key_expired`, emits
   `node_key_expired`, and bumps `config_epoch` once, so revocation-by-
   expiry propagates in a single epoch.

## The three operator commands

### 1. Rotate (client-driven, routine churn or expired-key re-auth)

```
python client.py rotate [--server HOST] [--server-port PORT]
```

The client generates a fresh X25519 node key locally and signs
`{old_node_pub, new_node_pub, device_id, ts}` with **both** the old node
key (auth-v1 wg keyproof) and the device key (Ed25519 over the canonical
rotate message). The server verifies both proofs, swaps the stored pubkey,
keeps `device_id` / IP / name / tags untouched, bumps `config_epoch`, and
audits `node_key_rotated`. Because an expired key may still reach the
rotate class, **`rotate` is also the self-service recovery path for an
expired device you can physically/logically reach.**

### 2. Extend (admin rescue for a stranded device)

```
python server.py extend <name-or-uuid> --minutes 30 \
    --admin-id ID --admin-secret SECRET    # needs keys:rotate scope
```

Pushes the expiry out by N minutes (1..1440, default 30) from
`max(now, expires_at)`, works on already-expired keys, touches no key
material, audits `node_key_extended`, and bumps the epoch once so peers
re-include the device on their next map. This is the "one-click 30-minute
extension" for a remote box you cannot log into.

If you have no admin credential yet:
`python server.py admin create --name ops --scopes keys:rotate`.

### 3. Set / disable expiry policy (admin)

```
python server.py expiry <name-or-uuid> --days 90      # 1..180
python server.py expiry <name-or-uuid> --disable      # long-lived infra
python server.py expiry <name-or-uuid> --enable       # back to default
```

`--disable` audits `expiry_disabled`; day changes take effect on the
stored expiry horizon.

## Grace semantics after rotation

Once a rotation is proven, the **old** node key may only authenticate
`get_keys`, for `AUTH_GRACE_SECONDS` (600 s, `shomescale_auth.py`) —
`grace_until` in the record. It is a continuity aid for a client that was
mid-fetch when the key swapped, **not** a key-distribution channel and
not a way to keep talking to peers. After the grace window the old key
authenticates as nothing.

## Audit events

Every transition emits an audit event into `audit.jsonl` (0600, replayed
on restart; R2.7 upgrades this file to the hash-chained log):

| event | trigger |
|---|---|
| `node_key_expired` | valid→expired transition detected (once per transition, epoch bumped once) |
| `node_key_rotated` | proven client-driven rotation |
| `node_key_extended` | admin `extend` |
| `expiry_disabled` | `expiry --disable` or tagged-device default |

## Survival rules (operator runbook for the 10 Pis)

A device that is **offline past its expiry** has two exits:

1. reach it and run `client rotate` (the expired key still authenticates
   the rotate class — self-service re-auth);
2. if you cannot reach it (or its `device.key`/`node.key` are gone), an
   admin runs `server extend <peer> --minutes 30` and the device
   reconnects on its own when it returns, or the device re-enrolls with a
   fresh auth key (loses its identity binding).

**Standing rule for this cluster:** subway / router / pvellm-class boxes
— anything that must never be stranded by an expiry while unattended —
should be **tagged** (expiry auto-disables) or explicitly
`server expiry <peer> --disable`. Laptops and ephemeral test nodes keep
the 180-day default so a forgotten box self-revokes.

## Failure modes

- **Device offline past expiry** → sees empty netmap on return until it
  rotates or is extended; peers already dropped it (one epoch).
- **Lost `device.key`** → rotation is impossible (both proofs required);
  re-enrollment is the only path. Keep it backed like any secret.
- **Clock skew** → ±300 s tolerated; beyond that the coordinator's clock
  is authoritative. Fix NTP, do not "fix" the tolerance.
- **Tampered rotation message** (wrong new key, replayed message, foreign
  device_id) → rejected; the stored key does not change.
- **Rotation crash mid-swap** → the server persists the new pubkey before
  acking; a client that never got the ack can safely retry (the retired-
  pub history makes the retry idempotent).
- **Grace window abuse** → old rotated-away keys can only `get_keys` for
  600 s, never peer traffic; revoked devices get no grace at all.
