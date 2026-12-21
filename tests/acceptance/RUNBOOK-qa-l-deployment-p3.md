# RUNBOOK — QA-L L2: deployment lifecycle + P3 resolver worlds

Operator-run procedures for the rows that are **BLOCKED-FX on the CI
runner** (matrix 2/F7: no container runtime, no swtpm — both verified
absent on orange-pi01 on 2026-12-21). The same assertions live as pytest
items (`tests/acceptance/test_deployment_lifecycle.py`,
`tests/acceptance/test_resolver_adapter_p3.py`); on a machine that passes
the prereqs below they execute for real:

```bash
git checkout qa/deployment-lifecycle-t_e286f68a
python -m pytest tests/acceptance -m container -q   # loud skips become runs
```

## Prerequisites (L2 host)

1. `podman` or `docker` on PATH (F7 probe).
2. Host kernel with the WireGuard module — **verified present on
   orange-pi01 (wireguard 1.0.0)**; DEP-02's daemon bring-up needs it.
   (Corrects the matrix §6 note "kernel wg module absent".)
3. Egress from build/run containers (`apt-get` inside the worlds installs
   python3 and dnsmasq at start).
4. `swtpm` + `swtpm-tools` only for §DEP-04b.
5. Build the three worlds first (one-time, ~5 min):

```bash
podman build -t debian-13-resolved  -f tests/acceptance/images/debian13-resolved.Dockerfile  .
podman build -t debian-13-nm        -f tests/acceptance/images/debian13-nm.Dockerfile        .
podman build -t debian-13-dhclient  -f tests/acceptance/images/debian13-dhclient.Dockerfile  .
```

Until P9 ships the real installer + units, seed a world manually:
`podman exec <c> mkdir -p /opt/shomescale /etc/shomescale`, `podman cp
client*.py shared.py shomescale_protocol.py <c>:/opt/shomescale/`,
`podman exec <c> apt-get update && podman exec <c> apt-get install -y
python3 dnsmasq`, and write `/etc/shomescale/config.json` (see
`SERVER_CFG` in the test module for the shape).

## DEP-02 — install → start → wait → online target

1. Install per P9 artifact; `systemctl start shomescaled`.
2. `time shomescale wait` — must exit **rc=0**; record wall-clock (vendor
   "15 s" is a reference-to-measure; CI bound: 120 s).
3. `systemctl is-active shomescale-online.target` must print `active`.

## DEP-03 — uninstall hygiene

1. `sha256sum /etc/resolv.conf` → record.
2. Seed a foreign dnsmasq: `dnsmasq -C /foreign.conf` with its own
   pidfile; record `/foreign.pid`.
3. Start, `shomescale wait`, stop, `shomescale uninstall`.
4. Assert: `/etc/resolv.conf` sha256 **byte-identical** to step 1;
   `/proc/<foreign-pid>` still exists. A dead foreign dnsmasq here is the
   G5 name-sweep class — P3's pidfile-scoped restart must fix it.

## DEP-04 — encrypted state

- **Refusal (runs in CI, L0):** `client.py register --encrypt-state ...`
  on a TPM-less host must exit non-zero **before network I/O**, stderr
  names the TPM with actionable guidance, no state file written.
- **Cross-host unseal (§b, swtpm):** run two worlds, each with its own
  emulated TPM: `swtpm chardev --tpm2 -c <dir>/tpm2 &` and pass the socket
  into the container. Seal state on A (`--encrypt-state`), copy the sealed
  blob to B, attempt unseal: **must refuse** (non-zero, sealed blob
  unchanged). Never accept with a warning.

## DEP-06 — update lifecycle

1. `shomescale update --dry-run`: exit 0; binary+config sha256s and
   `/var/lib/shomescale/state.json` **unchanged**; old version still
   serving (`shomescale version`).
2. Interrupt: start a real update, SIGKILL the updater mid-flight; the
   OLD version must still run and state bytes must equal the pre-update
   snapshot (snapshot-restore, R3 §4.12).
3. Downgrade guard: target a build without the `update` subcommand ⇒
   non-zero exit naming the downgrade refusal.

## DNS-11..15 — resolver adapter, per world (×3 images)

Run the pytest items; manually, in one world:

- **DNS-11:** `/etc/shomescale/config.json` with `"accept_dns": false`;
  run adapter setup+clean; `/etc/resolv.conf` sha256 unchanged throughout;
  `/etc/dnsmasq.d/shomescale.conf` never created.
- **DNS-13:** foreign dnsmasq (own conf+pidfile) alive across setup+clean
  (`test -d /proc/<pid>`). Today this is RED (name-based dnsmasq sweep at
  client_dns.py:152, tracked by G5).
- **DNS-14:** point the client at a TEST-NET-3 blackhole (`203.0.113.7`),
  run `client_daemon.py <config> 203.0.113.7` under `timeout 25`;
  `/etc/resolv.conf` byte-unchanged and no dnsmasq process started.
  Today RED (DNS applied at client_daemon.py:82 before connectivity).
- **DNS-15:** (a) after adapter setup, rewrite `/etc/resolv.conf`
  (`printf 'nameserver 192.0.2.53\nsearch dhcp.example\n' > ...`), then
  clean: the CURRENT (rewritten) content must survive byte-compared
  (preserve contract — never clobber live DHCP config with a stale backup).
  (b) Loop class: remove the backup, leave the file in OUR managed format,
  re-setup: any newly created backup must NOT contain our managed marker
  (self-reference ⇒ Amazon-Linux-style dead 127.0.0.1 loop); after clean,
  `nameserver 127.0.0.1` must not remain.

## Reporting

Paste `pytest -m container -q` output (or per-step commands + hashes)
into card `t_e286f68a` comments. Rows flip PASS only in CI; L2 runs feed
QA-R's train verification (t_68ce175e).
