# Relays: UDP relay and TLS relay

When no direct path between two nodes survives (NAT, VLAN ACLs,
carrier-grade NAT), the mesh falls back to an **encrypted relay**. Two
relays ship, differing only in the transport they cross networks with:

| Rung token | User-facing name | Transport | Use it when |
|---|---|---|---|
| `RELAY_UDP` | **UDP relay** | blind framed UDP, port 42042 | direct paths fail but UDP is permitted |
| `RELAY_TLS` | **TLS relay** | the same framing inside TLS, TCP 443 | the network blocks UDP entirely (only TCP/DNS get through) |

Internal developer shorthand: UDP relay = "Option B", TLS relay =
"Option C". Those letters are dev-only shorthand; users, CLI output,
diagnostics and docs always say UDP relay / TLS relay. The rung tokens
stay stable as machine-readable diagnostics labels.

Both relays are **blind forwarders of WireGuard ciphertext**: the relay
host sees connection metadata (which two nodes are talking, when, how
much) and never the plaintext. A completed WireGuard handshake remains
the only commit evidence in the ladder — the relay never makes a path
"look up" on its own.

Ladder order:
`LAN_DIRECT > OBSERVED_DIRECT > PUBLIC_DIRECT > PEER_RELAY > RELAY_UDP >
RELAY_TLS > BLOCKED`. UDP beats TLS when UDP works; TLS is the
always-available channel when it doesn't. UDP-blocked networks (the
"conference WiFi" class: every UDP except DNS dropped) have no UDP relay
path by definition — for them the TLS relay is the only relay, and
without one the pair honestly lands `BLOCKED`.

## UDP relay (server: `--relay-b`)

Prerequisites: **inbound UDP 42042** on the relay host (plus 3478 STUN /
3479 observer for the traversal that usually avoids relaying). Deploy
details live in [RELAY-B-DEPLOY.md](RELAY-B-DEPLOY.md).

```
shomescaled serve --relay-b --relay-b-port 42042 \
    --relay-b-state /var/lib/shomescale/relay-b.json \
    [--relay-b-advertise relay.example.com:42042]   # required on wildcard bind
```

Allocation model: the directory mints one **vni per ordered pair** the
first time two relay-capable, mutually visible nodes appear in each
other's netmap; each side receives a per-bind challenge (possession
proof) and the relay admits a datagram only when its (src dst vni)
triple was granted. Departure/revocation drops the grant instantly;
departed nodes lose their whole allocation.

## TLS relay (server: `--relay-tls`, v1.1.x)

Prerequisites: **inbound TCP 443** on the relay host plus a TLS
certificate (the relay terminates TLS itself; like DERP it opens with an
HTTP/1.1 `200` protocol switch inside the TLS session — a plain HTTP
proxy in front of the port breaks it, by design no ALPN `h2` is offered).

```
shomescaled serve --relay-tls --relay-tls-port 443 \
    --relay-tls-cert /etc/shomescale/relay.crt \
    --relay-tls-key  /etc/shomescale/relay.key \
    --relay-tls-state /var/lib/shomescale/relay-tls.json \
    [--relay-tls-advertise relay.example.com:443]   # required on wildcard bind
```

Certificate trust: the directory computes the certificate's SHA256 pin
and publishes it **inside the authenticated netmap** — clients never
have to trust the relay about its own identity. A client with the pin
verifies only the pin (private-CA or self-signed certs work); a client
that was given no pin (operator runs a public-CA cert and set no pin)
falls back to normal CA verification. Rotate by publishing a new pin in
a netmap reload; clients rebuild the shim on the next tick.

Allocation model mirrors the UDP relay's bounds, control-plane side of
the pair:

* capability: a node announces TLS-relay capability only while its shim
  is LIVE (connected to the advertised relay); the directory marks the
  authenticated node key, sticky until logout/rotate/revoke;
* lazy pair allocations, auto-allocated on first mutual appearance,
  durable in `--relay-tls-state` across restarts;
* **revocation is instant**: logout, key rotation and admin revoke drop
  the pair AND close the revoked node's live relay connections now
  (the relay's unregister is the revoke primitive);
* hourly GC prunes allocations of departed nodes and skips (never
  prunes) whenever store enumeration fails — a flaky store can lose
  grants, never mint or keep stale ones on dead nodes.

Client side (`client_relayc`): the shim holds one TLS connection per
node to the relay and injects forwarded WG ciphertext into a loopback
port per allocated peer — `wg0` is aimed at the loopback port exactly
like the UDP relay's shim. A de-provisioned pair, a revoked node or a
dropped TLS connection makes the candidate vanish and the next ladder
tick demotes. Reconnects back off exponentially (0.25 s → 30 s cap) so
a refused admission can't hammer the relay.

## Shape and SNI review (v1.1.x framing decision)

The TLS relay speaks **plain TLS over TCP 443 with honest SNI** — the
client sends the advertised relay hostname as SNI, and the session
switches to the framed relay protocol via the `DERP/1:` line and an
HTTP/1.1 `200` inside the TLS session (no ALPN is offered, so a
misconfigured `h2`-only peer fails closed at the switch). On-the-wire
shape: an outbound TLS session to a named host, indistinguishable from
any private service endpoint; payload volumes look like an opaque long
TLS stream to anyone past the handshake.

Deliberately **not** done in v1.1.x: SNI masquerade (pretending to be a
popular domain), certificate mimicry, or full HTTP/2/WebSocket
encapsulation. Those defend against a middlebox class that *requires*
complete HTTPS-look-alike framing (captive portals that reset
non-HTTP-looking TLS), not the UDP-blocking-but-TCP-open class this
rung targets, and each one trades honest pinning for mimicry that
rotates with the impersonated service. If that harder class becomes a
requirement it is a v1.2 design item ( DERP-style WebSocket-over-TLS
mode), not a change to this framing.

## Relay outages

Both tiers degrade the same way: a dead relay only removes its rung.
Peers already ON it demote (or stay on a still-healthy alternate);
peers below it never promote onto it; direct-path recovery proceeds
normally. Server shutdown sends the framed relay's `Restarting` drain
so connected nodes retry instead of thrashing.

## Troubleshooting

* `shomescale diag` / `status --json` → `paths`: a peer on
  `RELAY_UDP`/`RELAY_TLS` shows `relayed=true`; the footnote line states
  when the TLS rung exists at all (directory advertises one).
* No `RELAY_TLS` candidates anywhere: check the server started with
  `--relay-tls` (startup log: `RELAY_TLS tier ENABLED`), the netmap
  carries `relay_tls`, and BOTH nodes announced capability
  (`relay_tls=…/…` in the relay host's log lines from `client_relayc`).
* Pin mismatch refusals in the client log (`pin mismatch; endpoint
  refused`) mean the relay's certificate changed without a netmap pin
  update — republish, or the port is being terminated by something else.
