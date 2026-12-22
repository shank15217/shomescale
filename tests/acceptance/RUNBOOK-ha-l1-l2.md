# RUNBOOK — HA L1/L2 legs (QA-X t_39b85312, gates S6b/R2.5)

**Lab-only. Operator-executed. NEVER unattended, NEVER against the Pi fleet
in production rotation, NEVER a Hetzner host.** These are the legs the
in-process acceptance rows (tests/acceptance/test_ha_failover_key_expiry.py)
cannot run on a CI runner: real-tunnel data-plane continuity and physical
failover. Runner reality (verified 2026-12-21): no kernel `wg` module on this
host, netns tier needs root — so every command below is a *procedure to run
on a lab box*, not a CI step.

Reference numbers below (15 s failover, ~1 s ACL propagation) are
**references-to-measure, never assertions** (matrix section 5).

## L1 — control-plane down while traffic flows (HA-03, HA-06)

Prereq: lab host with `wg` module + F1 netns testbed (tests/acceptance/
fixtures/f_netns.py), root.

1. Bring up the 3-ns testbed; run `server.py` in the `qah-srv` namespace and
   a client daemon in `qah-client` joined to the mesh; verify baseline
   `ping` between two clients through the tunnel.
2. Start a background ping stream client→client (1 pps, timestamps).
3. **Kill the control plane**: `kill -9` the server process (F6-style). Do
   NOT touch the tunnels.
4. PASS = ping stream keeps flowing ≥ 60 s (data plane independent),
   gaps ≤ 1 packet at the kill instant; server-side actions attempted during
   the outage (register / hello / ACL reload) fail **cleanly** (typed error,
   no client crash/traceback loop).
5. Peer ADD during outage: register a 4th node against a restarted server in
   a separate state dir — the original mesh must NOT route to it until the
   client reconnects and applies a fresh (epoch-guarded) map.
6. Restart the server; client must reconnect **from its cached map** (S6
   `peers_cache.json`) without re-enrollment, and stale/low-epoch responses
   must appear in the client log as `HA STALE-EPOCH REFUSAL` (T10 noise).
7. HA-06 leg: revoke a peer, fail over to a *same-epoch* standby that missed
   the revocation write (stop its DB sync before the revoke, then promote).
   PASS = revoked peer is not re-applied by any client; any client that sees
   the stale map refuses it (lease-confirmed-writer behavior from S6b).

Record: pps continuity %, time-to-reconnect, refusal log lines.

## L2 — pi-cluster failover (operator-run only)

Prereq: two control-plane hosts + shared Postgres with the S6
`ip_leases`/`config_epoch` schema (feat/ha-epochs-leases), pi-cluster01..10
enrolled against the active front. Announce the window on the lab channel
before starting; the fleet is a lab, but treat it like production traffic.

1. Steady state: every pi node streaming 1 pps to every other node
   (10×9 matrix, timestamped).
2. `kill -9` the active control plane (or `systemctl stop`), note `date +%s.%N`.
3. PASS criteria (measured, not vendor-quoted):
   - tunnel pings continue with no manual client action;
   - clients re-home to the standby within the measured failover budget;
   - standby accepted only after its writer **lease is confirmed** — before
     that, every write attempt returns the named lease refusal (HA-02);
   - after standby promotion, re-run the allocator check:
     `SELECT internal_ip, COUNT(*) FROM ip_leases GROUP BY 1 HAVING COUNT(*)>1;`
     MUST return zero rows (HA-07 on the real allocator);
   - revoke one pi node during the failover window; after convergence the
     revoked node has no netmap entry on any peer (HA-06) and its durable
     cache is refused with the loud health warning (KEY-05).
4. Repeat 3× rolling (fail back and forth). Attach the pps logs and the SQL
   output to the S6b card (t_ee7697a8) as the L1/L2 evidence rows.

## Clock injection rule (KEY-03/04)

Never set the system clock on any cluster host. All expiry acceptance is
driven by the F6 `FakeClock` injected through the store/engine API
(`set_clock` / `clock=`). An operator needing real-clock drift evidence uses
a throwaway VM, `timedatectl set-ntp false` inside it, and destroys the VM
after — never the fleet.
