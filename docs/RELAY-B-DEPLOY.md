# UDP relay (RELAY_UDP) — deployment & operations (since v1.1.0)

The `RELAY_UDP` rung: a blind, framed-UDP fallback for peers that cannot
hole-punch. The relay forwards **WireGuard ciphertext only** inside a
70-byte header keyed by a directory-granted VNI — it never sees
plaintext, key material, or identities, and it can only forward pairs the
coordination server explicitly granted (`grant_lookup` is re-checked at
bind time; revocation lands within one rebind).

Ladder position (decision t_3c1ed27c D1):
`LAN_DIRECT > OBSERVED_DIRECT > PUBLIC_DIRECT > PEER_RELAY > RELAY_UDP >
RELAY_TLS > BLOCKED`. `RELAY_TLS` (the **TLS relay**, TLS over TCP 443)
materialized in v1.1.x — see [RELAYS.md](RELAYS.md) for both relays, and
the directory's `--relay-tls` / `--relay-tls-cert` / `--relay-tls-key` flags for
TLS relay startup. Networks that block UDP entirely ride the TLS
relay when the directory advertises TLS relay endpoints, and settle on
`BLOCKED` with a reason when it does not. (Historical note: in v1.1.0
`RELAY_TLS` was reserved-empty, so UDP-blocked networks had no relay
path in that release.)

## Topology: co-located in shomescaled ONLY

The relay runs **inside the directory process**. The standalone
`python3 shomescale_relayb.py` CLI has no grant source (no
`grant_lookup`; every bind answers `ERR_NO_GRANT`) and is a **dev tool,
unsupported in v1.1.0**. Do not deploy it standalone; do not build a
grant RPC around it without a new decision card.

## Server enablement

```
shomescale-server start \
  --relay-b \
  --relay-b-port 42042 \
  --relay-b-state /var/lib/shomescale-server/relayb.json \
  --relay-b-advertise relay.example.net:42042
```

| flag | default | meaning |
|---|---|---|
| `--relay-b` | off | run the co-located relay + control plane in-process |
| `--relay-b-port` | `42042` | UDP bind port |
| `--relay-b-state` | none | relay grants/bindings JSON; the **directory** allocation table persists next to it at `<state>.cp`. Without a state path grants do not survive a restart (pairs lazily re-allocate on next hello, so nothing breaks — live relayed sessions just drop) |
| `--relay-b-advertise` | required with wildcard bind | the `host:port` clients dial, distributed in the netmap as `relay_b: {"endpoint": ...}`. Set the public FQDN when bind ≠ advertise. Startup refuses (exit 2) if a wildcard bind has no advertise address |

Packaged default (`/etc/default/shomescale-server`): relay **off**
(needs your advertise address), STUN/observer **on**. Uncomment the
documented stanza to enable. There is **no separate systemd unit** —
the relay lives and dies with `shomescale-server.service`.

Startup is loud either way: `RELAY_UDP tier ENABLED ...` (with the
firewall port) or `RELAY_UDP tier DISABLED ...` in the journal.

## Firewall / port matrix (operator gate)

| port | proto | direction | purpose | required |
|---|---|---|---|---|
| control TCP (default 10000) | tcp | inbound | existing control plane | already open |
| 51820 (per node) | udp | inbound | WireGuard data plane | unchanged |
| **42042** | **udp** | **inbound to relay host** | UDP framed relay (`--relay-b-port`) | only with `--relay-b` |
| **3478** | **udp** | inbound | STUN binding responder (`--stun-port`) | recommended (`OBSERVED_DIRECT`) |
| **3479** | **udp** | inbound | NAT observer ledger (`--observe-port`) | recommended (`OBSERVED_DIRECT`) |

STUN and the observer are **two separate UDP listeners in v1.1.0**:
`start_server` binds `run_stun_responder` and `start_observer` on their
own sockets (`--stun-port` / `--observe-port`). They therefore need
distinct ports; the server rejects equal non-zero values at startup
instead of failing later with `EADDRINUSE`. Sharing one socket via a
one-byte demultiplexer is possible and tracked for v1.2 (V12-02), but is
not implemented in this release. Recommended split: **3478 STUN,
3479 observer** (3478 is the IANA STUN port; the observer is a
proprietary beacon listener and takes the neighbor port).

Gate checklist before deploying with the tier on (INTEGRATE card owns the
release gate): 42042/udp confirmed open; STUN/observer open and flags
set; `--relay-b-advertise` verified reachable from a WAN-side client.

## Client behavior (no config needed)

`config.relay_b.endpoint` is **no longer required** — the node reads the
relay address from the netmap. Precedence
(`client_relayb.RelayBService`):

1. **netmap** `relay_b.endpoint` (directory wins; invalid strings refused, never dialed),
2. `config.relay_b.endpoint` — operator override for when the directory ships no endpoint (relay hosted apart from a server too old to advertise, etc.),
3. **last-known-good cache** (`relayb_endpoint.json` next to the node config, written on every accepted netmap endpoint): a directory outage never kills a live relay path, and a cold start with a cache still grows the rung (DERP offline semantics).

An advertise-address **change** rebuilds the shim (binds re-establish on
the next tick). The field merely disappearing never tears down a live
bridge. Capability is announced (`hello.relay_b=true`) only while the
node actually has a shim.

## Allocation lifecycle (auth + GC)

- **Provisioning is lazy and mutual.** Both peers must advertise the
  capability; the first `get_peers` view pairing two capable nodes mints
  ONE vni per pair and pushes the grant to the relay.
- **Bind auth** = per-bind challenge served only to the authenticated
  owner over the `relayb_challenge` RPC (identity from the session
  proof, never from request fields).
- **Instant drops**: admin revoke (`drop_uuid`), node-key rotation, and
  logout all ungrant every affected pair on the spot.
- **GC backstop** (`RelayBControlPlane.prune`, hourly reaper thread):
  reconciles lazy departures — expired leases, out-of-band removals,
  capability marks of nodes that never returned. A store enumeration
  failure **skips** the pass (never mass-revokes). Wrongly-dropped pairs
  re-allocate lazily; wrongly-kept ones would be grants for gone nodes.
- **Abuse bounds** (unchanged from R6.2/R8): per-source token buckets +
  shared overflow bucket, per-destination queue bounds, bind/steady
  lifetimes with refresh, spoof counters, atomic state files.

## Failure semantics

| event | behavior |
|---|---|
| relay down, direct path settled | zero impact (rung only used when higher rungs failed); rebind retries are background noise |
| relay dies under a live RELAY_UDP session | bind expiry → peer vanishes from bridge report → ladder demotes one rung (v1.1.0: BLOCKED-with-reason if nothing else; ~one rebind window) |
| directory down | grants keep working on the relay; binds refresh from cached endpoint; new allocations pause until the directory returns |
| peer revoked mid-session | CP drop → `grant_lookup` refuses the next bind/answer recheck → ERR_REVOKED; forward path dies within one recheck |

## Sizing notes (lab)

Single co-located relay per directory (multi-relay failover deferred by
decision D4). The relay is stateful-but-small: allocations scale as
capable-pairs (O(n²) worst case, lazy), per-pair forwarding state is
bounded by bind lifetimes. CPU cost is per-datagram header + token
bucket; a Pi 5 headroom-tests this easily at lab scale.
