# shomescale DNS policy (`dns.policy`)

**Status:** shipped on `main` together with resolver adapters (P3), the
reserved Quad100 stub surface (P4), and exit-node DNS behavior (S3/S4).
The client-side exit DNS control is `exit.dns_through_exit` (see
[EXIT-NODES.md](EXIT-NODES.md)); the per-nameserver
`use_with_exit_node` field below is reserved and not yet wired.

## The model

DNS is **state, not config files**. The store holds ONE versioned policy
document; the directory server delivers it inside the netmap (the same
epoch-guarded payload as the peers); each client renders resolver config
*from* the document — never the reverse. The client **materialises** the
document to local disk on every accepted payload, so a directory-server
outage costs a connected device neither resolution nor policy: `dns
status`, `dns query`, and the rendered config all read local state.

## Document schema (strict)

Unknown keys are refused wholesale — the payload crosses a trust
boundary and flows into rendered resolver config lines (a newline in a
domain would be config injection, same class as a newline in a wg
endpoint).

```json
{
  "magicdns": true,
  "zone": "home.net",
  "aliases": {"nas": "192.168.35.9"},
  "nameservers": [
    {"addr": "192.168.35.1", "domains": ["lan"],
     "override": false, "use_with_exit_node": false}
  ],
  "search_domains": ["lab.lan"],
  "negative_ttl": 30,
  "rebind_protection": true
}
```

* `nameservers[].domains` — `[]` means GLOBAL (public path); non-empty
  means RESTRICTED to those suffixes (split DNS). The longest matching
  domain suffix wins, dnsmasq semantics.
* `override` — a global nameserver with `override=true` renders
  `no-resolv`: **no operator upstream on the public path**. With
  `override=false` the policy's globals are *added alongside* the
  upstreams (preserved).
* `use_with_exit_node` — **reserved, not wired**: the field round-trips
  through validation, storage, netmap delivery and rendering, but it does
  not change resolution behavior today. To send DNS through an exit node,
  use the client-side `exit.dns_through_exit` opt-in documented in
  [EXIT-NODES.md](EXIT-NODES.md) (that mode exposes queries to the exit).
  Do not claim vendor parity for this field until it is wired.
* `negative_ttl` — 0..604800, default 30. `rebind_protection` filters
  private-IP answers arriving on the PUBLIC path (restricted/split
  routes are trusted); an all-private public answer is refused with
  rcode 5 `rebind-blocked`.

**Epoch is server-assigned.** A `set` request must NOT carry `epoch`;
the store stamps `current + 1` per *real* change. Re-applying an
identical document is idempotent: same epoch, no audit record, no file
touch.

## Deny-by-default (G3)

An empty policy (`magicdns: false`, no aliases, no nameservers) grants
NOTHING. This is a property, not a default value: the rendered config
contains no `server=`, `address=/` or `addn-hosts=` line, and the
resolver's forward-target set is empty for EVERY name — even with warm
peer-host caches and operator upstreams configured. Nothing is ever put
on the wire.

## Delivery and surfaces

* `get_peers` (peer payload) carries `dns` = the policy document.
  Epoch-guard rules apply unchanged: a rejected payload moves neither
  peers nor DNS. JSON stores carry it; the Postgres backend does not
  yet (S2 precedent) and serves policy-less (`hasattr` guards).
* Admin actions (scope `dns:admin`): `get_dns_policy`,
  `set_dns_policy` (bumps the netmap epoch on real change),
  `get_dns_audit`.
* Peer action `set_device_prefs` — PARTIAL update: only the fields
  present change; the allow-list is `accept_dns` (bool); identity is
  the AUTHENTICATED uuid, so cross-device writes are structurally
  impossible.

## CLI

* `shomescale set --accept-dns=true|false` — partial update; sends only
  the flags given, follows locally immediately from the cached policy
  (an opt-out takes effect without waiting for the next poll).
* `shomescale dns status [--json]` — accept_dns, cached policy (epoch,
  nameservers, search domains, override state), rendered-file presence.
  Pure local read; no control-plane round trip.
* `shomescale dns query <name> [--type A|AAAA] [--json]` — resolves
  strictly through the policy: aliases → materialised peer hosts →
  longest-suffix restricted nameservers → public path. An opted-out
  device refuses WITHOUT touching the network; with no cached policy it
  refuses (deny, never a silent system-resolver fallback).

## apply / rollback semantics (client)

Rendering is file-level: `apply_dns_policy()` writes
`/var/lib/shomescale/dns-resolver.conf` atomically and NEVER restarts or
signals a resolver (P3 installs the adapter and owns lifecycle).
Consequences:

* two sequential policy updates converge with no resolver flap —
  identical bytes are not rewritten;
* a foreign incumbent file is preserved once at
  `<file>.shomescale-orig`; `accept_dns=false` rolls back to those
  bytes **byte-identically** and removes all managed state (file we
  created ourselves is deleted);
* the policy document is cached at
  `/var/lib/shomescale/dns_policy.json` (0644) for outages, the CLI,
  and boot re-apply (the daemon re-applies the cached policy at start).

## Audit (G8)

Every accepted change appends exactly one JSONL record
(`peers.json.dns_audit.jsonl`, 0600, capped 200): `ts`, `actor`,
`dns_epoch`, full `old`/`new` documents, and a field-level `diff`
(semantics only — the epoch is metadata and excluded from the diff).
The policy is persisted BEFORE the audit append; an audit failure rolls
the state back rather than ship an unaudited change. Idempotent
re-applies emit nothing.

## Validation rules worth knowing

* domains: RFC-label charset, ≤253 chars, canonicalised lowercase,
  trailing dot accepted in, never out; newlines/spaces/control
  characters refused (injection gate).
* `addr`: IPv4 (`:port` optional) or IPv6 (`[v6]:port`); `0.0.0.0`,
  multicast refused; octal-ambiguous octets (`192.168.035.9`) refused —
  `ipaddress` semantics.
* limits: ≤32 nameservers, ≤32 search domains, ≤256 aliases; duplicate
  (addr, port, domains) tuples refused.
* invalid documents are refused WHOLESALE — never partially applied.

## Tests

`tests/test_dns_policy.py` — L1 lines run against two REAL fake UDP
resolvers on ephemeral ports (routing proven by per-resolver query
logs), override semantics asserted on the rendered file bytes, rollback
byte-compared against a fixture, G3 as a seeded property over 200
generated names.
