# shomescale resolver adapters (P3, t_58bbde0e)

How the client makes the **host's** system resolver answer `*.shomescale`
without breaking whatever already owns resolution. Design lineage:
R3 §4.3 (vendor Linux-DNS failure catalogue), R4 §6 W3, parity row N12,
QA-L acceptance rows DNS-11/13/14/15.

## The rule

The host's DNS belongs to whoever manages it. The client detects that
manager and speaks **its** protocol. It never sweeps processes by name,
never rewrites files a manager owns, and refuses outright when nothing
supported is detected.

## Adapter interface (`client_resolvers.py`)

```
probe(paths) -> bool            # do I own this host's resolution?
apply(paths, spec) -> (ok, why) # install our per-manager config
verify(paths, spec) -> bool     # MECHANICAL post-check (manager reports ours)
rollback(paths) -> (ok, why)    # undo; preserve rule (below)
resync(paths, spec) -> bool     # re-assert after network change
```

Selection is first-probe-win in this order:

| order | adapter            | how it installs                                            | resolver file touched? |
|-------|--------------------|------------------------------------------------------------|------------------------|
| 1     | `systemd-resolved` | `resolvectl dns <link> 127.0.0.1` + `resolvectl domain <link> ~shomescale` | **no** — the `/run/systemd/resolve` stub symlink stays |
| 2     | `networkmanager`   | `nmcli connection modify <profile-of-tunnel-iface> ipv4.dns … ipv4.dns-search … ipv4.never-default yes` + `connection up` | no (NM regenerates it) |
| 3     | `openresolv`       | `resolvconf -a -m 6 <iface>.dnsmasq` (real interface registration — this is the answer to "openresolv refuses to act without a registered interface") | no (resolvconf owns it) |
| 4     | `resolv.conf`      | last resort: managed-marker takeover of a plain regular file | yes, with baseline     |

`rollback` on the resolved adapter is `resolvectl revert <link>`; on NM it
restores the **saved** pre-apply profile properties; on openresolv it is
`resolvconf -d <handle>` + `-u`.

**No adapter detected → refuse.** `setup_dns()` returns
`{applied: false, reason: "no supported resolver adapter detected"}` with a
loud warning and *zero* mutations (no dnsmasq started, no conf written).

## Lifecycle gates (daemon, `client_daemon.py`)

* `setup_dns` is **not** called at boot any more. It runs once per session
  when **both** hold: the tunnel is up (`is_up()`) **and** a guard-accepted
  server payload proved connectivity. An unreachable directory server
  leaves resolver state byte-unchanged and dnsmasq unstarted (DNS-14).
* `accept_dns=false` in `config.json`: nothing is applied, ever — not even
  `/etc/dnsmasq.d/shomescale.conf`; a rollback-only cleanup pass still runs
  at boot (rollback never needs the control plane) (DNS-11).
* Every ~60 s the daemon calls `resync_dns()`: manager adapters re-apply
  only if their mechanical verify failed; the plain adapter additionally
  **re-baselines** when the file was rewritten underneath it (DHCP renew)
  and re-applies on top of the *new* upstream, so a later rollback restores
  the fresh DHCP state, never a stale one.
* Revocation / SIGTERM / normal exit run `clean_dns()` (adapter rollback,
  preserve-rule aware). Crash: the adapter state file and baseline on disk
  are the whole contract — the next `clean_dns()` from any process restores
  correctly.

## The preserve rule (DNS-15, R3 §4.3)

On the plain adapter, rollback restores the baseline **byte-identically**
only while the live file is still ours (carries the managed marker) or
byte-unchanged since the baseline. If a third party (dhclient, an admin)
rewrote it mid-session, **the current bytes are the state we leave
behind**, byte-identical — a stale backup never clobbers fresh DHCP state.

Self-reference rule ("Amazon-Linux loop class"): a baseline may never
contain our own managed output. Orphaned managed state found with no
baseline (backup deleted by someone else) is stripped back to a usable
non-managed baseline before re-applying, and cleanup of orphaned managed
state strips our lines in place instead of restoring anything.

The card-body phrasing "restores the pre-install resolver state
byte-identically, including when a DHCP client rewrote resolv.conf in the
meantime" is implemented as QA-L's executable contract: the state that is
byte-identically restored/preserved is *whatever the host legitimately
owns at that moment* — the pre-install bytes while we still hold the file,
the DHCP client's bytes once it has taken over.

## The one documented surface

| path                                | owner        | purpose |
|-------------------------------------|--------------|---------|
| `/etc/dnsmasq.d/shomescale.conf`    | client_dns   | the single dnsmasq config (peer hosts + zone forward + upstreams) |
| `/var/run/shomescale-dnsmasq.pid`   | client_dns   | the single pidfile; our dnsmasq is started with `-x` it and stopped only after `/proc/<pid>/cmdline` verification |
| `/var/lib/shomescale/dns-adapter.json` | client_resolvers | which adapter is active + manager-specific restore data (NM profile props, resolvconf handle, link name) |
| `/etc/resolv.conf.shomescale.bak(.meta)` | client_resolvers | plain-adapter baseline + symlink metadata (only exists while we own the file) |

`/etc/resolv.conf` itself is touched **only** by the last-resort plain
adapter. There is no package installation on the runtime path: missing
dnsmasq means refusal, packaging (P9) owns installation.

## Process safety (G5)

There is no name-based process killing anywhere in Python sources —
`ci/grep_gates.sh` G5 and the acceptance row in
`tests/acceptance/test_gates_g1_g5.py` are GREEN as regression guards. A
foreign dnsmasq (Pi-hole) is never signalled: we signal only the PID in
our own pidfile after verifying its cmdline contains our config path
(DNS-13 asserts a foreign PID across a full setup/clean cycle).

## Honest caveats (keep until fixtures exist)

* The three lab fixtures — a real `systemd-resolved` host, a real
  NetworkManager+resolved host, a plain dhclient host — **do not exist
  yet**, and QA-L's container worlds (DNS-11/13/14/15) still
  LOUD-SKIP as BLOCKED-FX on runners without a container runtime.
* What ships verified: adapter selection and per-manager call protocols
  against faithful fake CLIs (`resolvectl`/`nmcli`/`resolvconf` PATH
  shims), and the full DNS-11/13/14/15 semantics on sandboxed files with
  real foreign PIDs (`tests/test_resolver_adapters.py`).
* What remains aspirational until fixtures land: `resolvectl status` on a
  real resolved host showing the tailnet domain/nameserver on the
  shomescale link, and a mesh name resolving through the *real* system
  resolver end-to-end.

## Last-resort upstream (R10-M7)

When *nothing* usable was captured (empty resolv.conf, or an orphaned
managed file that strips to zero nameservers), the fallback upstream is
resolved in this order — it is **never** a baked-in operator LAN address:

1. `SHOMESCALE_DNS_FALLBACK_UPSTREAM="10.1.2.3,10.1.2.4"` — validated
   comma-separated IP literals (required config for island networks where
   no public resolver is reachable; invalid entries are dropped loudly).
2. The **default-route gateway** read from `/proc/net/route` (lowest
   metric) — the home-router-runs-DNS case without baking its address in.
3. Public anchors `1.1.1.1`, `8.8.8.8` as the documented final resort.

Gate: `tests/test_hardcoded_ip_literals_gate.py` (AST, authoritative) +
`ci/grep_gates.sh` G8 (tripwire) fail any new RFC1918 default literal in
runtime modules.
