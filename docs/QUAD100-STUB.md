# The Quad100 stub surface (P4, t_d5c2e80d)

Every shomescale device serves two device-local surfaces at a **reserved
address inside the tailnet's own CGNAT block**:

| Surface | Address | Port |
| --- | --- | --- |
| Stub DNS (our dnsmasq: mesh names + `dns.policy` forwarding) | `127.0.0.1` **and** `100.64.0.100` | 53 |
| Per-device settings UI (status + `accept_dns` toggle) | `127.0.0.1` **and** `100.64.0.100` | 41555 |

`100.64.0.100` is `shared.STUB_ADDRESS` — the first entry of the reserved
register `shared.RESERVED_MESH_IPS` (ADR-0014). The allocator (S6b,
`shomescale_store`) skips the register under lock, and
`tests/test_reserved_allocator.py` property-tests 10,000 churned
allocations to prove the address is never handed out to a device.

## Why not 127.0.0.1 alone

* A resolver pointed at `127.0.0.1` collides with any other local DNS
  server and gives no stable, human-typeable target.
* `dig @100.64.0.100 laptop.shomescale` works identically on **every**
  device — the vendor (Quad100) pattern.

## How the address stays device-local

`client_stub.place()` runs exactly one mutation:

```
ip addr add 100.64.0.100/32 dev lo
```

* **Loopback, `/32`.** Kernel `local` routing-table entries are consulted
  before `main`, so locally generated packets for `.100` terminate on this
  host even while `main` routes `100.64.0.0/24` out via `wg0`. Nothing
  for `.100` ever egresses `wg0` — asserted with an nft counter snapshot
  inside a network namespace (`tests/test_netns_quad100.py`).
* **Never routed.** There is deliberately no `ip route` / `ip rule` call
  anywhere in `client_stub.py` (a unit test greps the module for route
  programming), and the server never advertises the stub address in any
  peer view or AllowedIPs set (allocator register, S6b). A second device
  that dials `100.64.0.100` hits **its own** local route — its attempt
  dies on its own `lo`, never reaching the first device. The negative
  test in `tests/test_netns_quad100.py` proves this over a real wg0 link.
* **Ownership discipline (P3 rule):** `clean_dns()` and daemon shutdown
  remove the address **only if we recorded placing it**
  (`/var/lib/shomescale/stub_address.json`). An address someone else
  placed is left exactly as found.

## Lifecycle in the daemon

1. Boot applies NOTHING (P3 gate): the stub surface is created only
   after a proven control-plane payload **and** a live tunnel
   (`client_daemon._ensure_stub_surface`).
2. `setup_dns()` places the address before starting our dnsmasq, and
   emits one `listen-address=` line per bind target (`127.0.0.1` plus
   the reserved address while placed). System resolvers keep pointing at
   loopback (adapters, P3); the reserved address is the stable external
   query target. A placement failure **degrades to loopback-only,
   loudly** — it never aborts DNS.
3. The settings UI runs even when the device declined `accept_dns` —
   the UI is precisely where the flip happens. Flipping it rewrites
   `config.json` (atomic, 0600); the daemon loop notices the change on
   disk and re-runs the standard apply/rollback pass. There is no
   second DNS code path.
4. Mesh names are answered locally from `addn-hosts` (netmap mirror), so
   they keep resolving with every upstream dead — verified by killing a
   fake upstream against a live dnsmasq in
   `tests/test_stub_live_upstream.py` (skip-guarded on the dnsmasq
   binary). Everything else forwards per the P2 `dns.policy` render.
5. Refusal contract: if no device-local address can bind, the UI returns
   `None` (never a silent half-start); the daemon retries on the resync
   cadence.

## Userspace-networking modes: UNSUPPORTED

The Quad100 surface requires the kernel data plane plus iproute2.
In a userspace-networking mode (no `ip`, or placement refused):

* `client_stub.place()` returns `{"ok": false, "reason": "iproute2 not
  available (unsupported in userspace-networking mode)"}` and records
  nothing;
* DNS degrades to a loopback-only dnsmasq (warning logged);
* the settings UI serves on loopback only, or refuses if even that fails.

Nothing in this surface claims the reserved address works when it is not
placed — the status endpoint reports `stub.placed: false` verbatim.

## Threat model

The UI is a **device-local** surface: reachable by local users and
processes exactly like the `config.json` (0600) it edits — the same
trust level as the server dashboard on its loopback bind. No token, no
auth, by design, because the bind set is hard-filtered to
`{127.0.0.1, ::1, 100.64.0.100}` (`client_settings_ui.bind_addresses`)
and that set is loopback-plumbed by construction. If a public bind is
ever added, gate it with a token like the dashboard first. The mesh
cannot reach it at any address (see "Never routed" above), which is what
makes the no-auth stance defensible; G4 keeps the bind set review-visible.
