# Serve demo: two nodes publish, a third is denied (R2.8)

End-to-end walkthrough of the Tailscale-serve analogue: a node publishes a
LOCAL service to the tailnet over HTTPS with proven identity headers and
edge ACL enforcement. Lab only — nothing here starts a system service or
touches `main`.

Actors:

| host          | role                  | tailnet IP (allocated) |
|---------------|-----------------------|------------------------|
| `coordinator` | control plane + CA    | —                      |
| `node-b`      | publishes a service   | 100.64.0.x (from netmap)|
| `alice-laptop`| allowed consumer      | 100.64.0.y             |
| `carl-laptop` | **denied** consumer   | 100.64.0.z             |

## 0. Coordinator + CA

```console
# on the coordinator (state dir = wherever peers.json lives)
python3 server.py ca init
# CA kind:      tls
# cert file:    ./ca.crt
# key file:     ./ca.key.json (0600, coordinator-only)
# fingerprint:  sha256:…
python3 server.py ca status        # fingerprint + validity window
```

`ca init` is idempotent; first issuance works even without it (lazy root).
Clients **pin the CA cert** (TOFU, first fingerprint wins), never leaf
certs — node cert rotation therefore needs no client-side trust churn.
A swapped CA is a loud pin-mismatch error, not a silent downgrade.

**Two trust anchors by design (drift item D3 / R5.1).** The OpenSSH
user-certificate CA of R5.1 is a **separate key pair**:
`shomescale_ca.CertAuthority(base, kind="ssh")` uses `ca_ssh.key.json` /
`ca_ssh.crt` next to the TLS CA's `ca.key.json` / `ca.crt`. TLS node certs
and SSH user certs have different lifetimes, principals and revocation
mechanics (a KRL is not a CRL) — sharing one key would couple R5.1 SSH
revocation to mesh TLS. R2.8 wires and uses **only** `kind="tls"`; R5.1
(`t_6fc75154`) ships `kind="ssh"` on top of the same module.

## 1. Enroll both consumer/provider nodes (auto-issue)

```console
# on node-b, alice-laptop, carl-laptop each:
python3 client.py register --server <coordinator> --name <node-name>
python3 client.py start --bg
```

Registration is key-hierarchy v2: the node also generates its **TLS
keypair locally** and sends only the public half. The CA auto-issues a
30-day cert with SANs `<name>.home.shomescale` + `<name>.shomescale`
directly in the register response; the client installs
`node_tls.crt`/`node_tls.meta.json` and pins `ca.crt`. The server never
sees a TLS private key.

Renewal is automatic at **2/3 lifetime** (daemon heartbeat); manual/
offline re-signing is:

```console
python3 server.py ca issue --name node-b          # reuses stored tls_pub
python3 server.py ca issue --name node-b --tls-pub <b64> --out node.crt
```

## 2. Publish the service (node-b)

Start the local app FIRST, loopback-pinned (here: any HTTP app on
127.0.0.1:8080):

```console
python3 client.py serve 8080 --https-port 8443
# Published svc-8080: tailnet 100.64.0.11:8443 -> 127.0.0.1:8080
python3 client.py serve status
# Daemon running: True
# Node TLS cert: expires in 30.0 days
#   svc-8080    tailnet :8443  -> local :8080   UP 100.64.0.11:8443
```

Properties enforced at this edge:

* **Tailnet IP only.** The listener binds the netmap-allocated tailnet IP
  the daemon was given — `0.0.0.0`, `::`, and `""` are structurally
  refused, and there is no CLI flag that overrides it. Off-tailnet,
  identity headers would be forgeable, so off-tailnet there is no service.
* **Wildcard backend refused.** If the local app listens on `0.0.0.0`,
  anyone who reaches it directly bypasses TLS and forges identity
  headers (the S13 trap). `serve` refuses; `--allow-public-backend`
  overrides only when you accept that.
* `serve.json` holds the config; the daemon reconciles live listeners
  against it each loop (`serve status` reads the daemon-written
  `serve_status.json`). Removing: `client.py serve x --remove svc-8080`.

## 3. Allow alice in the policy (coordinator)

Edge ACL = the SAME policy v3 file the coordinator enforces (§11.4,
two layers, one policy). Grants are per **destination device + tcp port**:

```jsonc
// acls.json (server --acls path)
{
  "version": 3,
  "grants": [
    { "src": ["user:alice@example.com"], "dst": ["node-b"],
      "ip": ["tcp:8443"] }
    // carl-laptop: no grant -> deny-by-default
  ]
}
```

Reload (`server admin`/`reload_acls`). The edge re-checks every request
against the live policy fetched over the authenticated peer channel
(`get_policy`: raw text + hash + signed device records; decisions cached
≤ 5 s keyed on policy hash).

## 4. Alice connects (allowed)

```console
# on alice-laptop — trust the pinned CA from her state dir:
curl --cacert state/ca.crt --resolve node-b.home.shomescale:8443:100.64.0.11 \
     https://node-b.home.shomescale:8443/
```

The backend sees:

```http
Shomescale-User-Id: alice@example.com
Shomescale-Device-Id: <device_id>
```

Any inbound `Shomescale-*` headers from the client are **always stripped**
before injection. Tagged devices (no user exists) get
`Shomescale-Device-Tags` ONLY. Identity comes from the WireGuard peer
binding (tailnet IP ↔ pubkey) resolved through the coordinator's **signed
device record** carried in each peer entry; a record that fails signature
verification against the pinned `server_pub` yields NO headers and an
anonymous (refused) ACL check — fail-closed.

## 5. Carl is denied (the third node)

```console
# on carl-laptop, same URL:
HTTP/1.1 403
{"error": "acl_denied", "reason": "no_grant", "detail": "…"}
```

Zero bytes reached the backend (deny happens before any proxying). Same
for anyone off-tailnet (nothing listens there) and for sources whose
device record can't be verified (anonymous → refused). Ambiguous request
framing (`Transfer-Encoding`) is a 400 refusal, bodies > 1 MiB a 413 —
the proxy re-frames with its own exact `Content-Length` and never
normalizes.

## What the integration tests pin down

`tests/test_serve.py` (unit/proxy level) + `tests/test_serve_integration.py`
(wire/CLI level, real `server.handle_client`): enrollment auto-issue +
`openssl verify` of the chain against our CA; `ca_issue` ignores any
client-claimed name (subject = authenticated identity's canonical name);
renewal fires exactly at 2/3 lifetime; `get_policy`/`get_ca` require peer
auth; signed `device_record` rides every v2 peer entry and tampering fails
verification; **socket audit**: with a service published, `/proc/net/tcp*`
shows listeners ONLY on the injected tailnet address — a wildcard tailnet
IP never reaches `bind()` and the failure surfaces in `serve status`;
allowed peer gets identity headers while the denied third gets 403 with
backend hit-count 0.

## Residual risks (known, accepted for R2.8)

* CA private key lives on the coordinator (design §11.2; offline issuance
  is a later hardening step).
* `get_policy` transports the raw policy to any authenticated peer; the
  mesh ACL already discloses the same grant structure.
* The policy fetch pins the configured coordinator (failover replica not
  yet wired); fetch failure → fail-closed denial.
* Response relay is capped at 1 MiB like requests (streaming later).
