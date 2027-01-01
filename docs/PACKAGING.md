# Packaging, service lifecycle, upgrade, restore

Status: shipped on `main` (P9). Starting with **v1.0.0** the package contains both
the client (`shomescale`, `shomescaled`) and the coordinator (`shomescale-server`,
`shomescale-server.service`). See [RELEASING.md](RELEASING.md) for the versioning convention.
Packaging assumes the DNS adapter layer
(`client_resolvers` probe→apply→verify→rollback→resync) so uninstall can
safely roll back host resolver changes.

## What ships

| Artifact | Source | Status |
|---|---|---|
| `.deb` | `packaging/build_packages.sh` → `dpkg-deb` | **built + contents-verified in tests** |
| static tarball + install README | same script | built |
| `.rpm` | `packaging/rpm/shomescale.spec` + staged tree | **staged only — rpmbuild not verified in the lab** |
| systemd units | `packaging/systemd/` | `shomescaled.service`, `shomescale-server.service`, `shomescale-online.*` |
| `/etc/default/shomescaled` | `packaging/etc-default-shomescaled` | ships `SHOMESCALED_ARGS` |
| `/etc/default/shomescale-server` | `packaging/etc-default-shomescale-server` | ships `SHOMESCALE_SERVER_ARGS` |
| sshd drop-in | `packaging/sshd/` | shipped disabled until a real CA file exists (R5.1) |

Install layout: modules in `/usr/lib/shomescale`, wrappers
`/usr/bin/shomescale` + `/usr/bin/shomescaled` (stdlib-only, no venv),
state in `/var/lib/shomescale/state.json` via `StateDirectory=shomescale`.

## Service lifecycle

* `shomescaled.service` — `Type=simple`, `EnvironmentFile=-/etc/default/shomescaled`,
  `StateDirectory=shomescale`, `Restart=on-failure`. Postinst never enables
  or starts it (enrol first: `shomescale register`, then
  `systemctl enable --now shomescaled`).
* `shomescale wait --timeout N` — exit 0 when registered **and** tunnel up.
* `shomescale-online.service` (oneshot running `wait`) +
  `shomescale-online.target` (network-online pattern; the target reaches
  only after the wait service completes).
* **Uninstall order**: deb `prerm` / rpm `%preun` run
  `shomescale uninstall-dns` **first** (adapter rollback is preserve-rule
  aware and idempotent; foreign resolv.conf/DNS processes untouched), then
  stop the units. State survives remove; only `purge` drops config.

## State durability (QA-L DEP-01 class)

`shomescale_state.write_json_atomic`: tmp in same dir → fsync → rotate old
file to `{state}.bak{1..5}` → `os.replace` → fsync dir. All three G7 live
sites (`client.py` `_save_config`, `client_daemon.py` `_persist_config` +
revocation wipe) now go through it; `ci/grep_gates.sh` gained the G7
tripwire (GREEN); the authoritative test is the 100× SIGKILL fault
injection in `tests/test_p9_service_lifecycle.py`.

* `--ephemeral` — identity lives in-process only; zero disk writes.
* `--encrypt-state` — TPM 2.0 seal (tpm2-tools OAEP wrap key + openssl
  AES-256-CBC envelope). **Refuses** (exit 2, actionable message) without
  `/dev/tpm{rm,}0` + tools, before touching state — never silently
  downgraded.
* `shomescale state export [--with-key]` — keyless exports are
  schema-checked (`assert_no_private_material`).
* `shomescale state import FILE` — rotate-then-adopt (pre-import state
  always recoverable in `.bak1`); if the imported uuid is live on this
  node the identity is **rotated** (fresh uuid + WG keypair) and an
  `identity_rotation_duplicate` audit entry is appended — never a silent
  clone. `state status` prints backups/recovery/TPM facts.

## Update

`shomescale update [--dry-run | --yes] [--version X | --artifact P]` with a
local release dir model (`$SHOMESCALE_INSTALL_ROOT/active` symlink +
`$SHOMESCALE_UPDATE_DIR/shomescale-<ver>.tgz`; no vendor auto-track by
card scope):

1. refuse targets below `shared.UPDATE_MIN_VERSION` — a release without
   `update` would strand the host (guard message explains the override),
2. artifact integrity/version-metadata verification,
3. state snapshot to `pre-update-<ts>/`, marker `update.json{status:running}`,
4. stage → swap `active` symlink atomically → marker `ok`.

Any invocation while the marker says `running` first **recovers**:
previous `active` is restored, the half-installed tree removed, the state
snapshot adopted through the atomic writer, audit `update_recovered`.
Tested by SIGKILL-ing a real update child between swap and completion.

## Audit

JSON-lines append-only at `/var/lib/shomescale/audit.log`
(`identity_rotation_duplicate`, `state_import`, `update_*`,
`uninstall_dns_*`). Redaction not required (no secrets written by design).

## dnsmasq ownership (P3 hand-off)

P3 removed the runtime `apt/dnf` installer from `ensure_dnsmasq` (it now
refuses cleanly when dnsmasq is absent). Packaging owns installation:
both deb and rpm declare `Recommends: dnsmasq`, so a package install
provides it, and a host that explicitly removed it degrades to "DNS policy
not applied" instead of the daemon exiting.

## Honest limitations (container matrix stays aspirational)

* No docker/systemd-viable container, **no TPM and no swtpm on this
  runner**: the L1 lines "clean container `systemctl start` →
  `shomescale wait` < 10 s", "`dpkg -r` byte-compare on a live host", and
  "sealed state copied between two swtpm containers fails to unseal" are
  **NOT executed here**. Covered instead by: real deb build + contents +
  prerm assertions, sandboxed unit-file semantics, in-process fault
  injection (100 SIGKILLs), and refusal-path TPM tests. The cross-host
  unseal test exists and is `skipif`-gated on TPM availability.
* rpm spec staged but not rpmbuild-verified (no rpmbuild here).
* G1 grep tripwire remains RED by design on the legacy escrow/migration
  identifiers still present in the server/store; it is a historical
  baseline, not a packaging gate. See `ci/grep_gates.sh` and
  [THREAT_MODEL.md](THREAT_MODEL.md) for the current key model.
* `state import` duplicate detection uses this host's pre-import live uuid
  + pidfile liveness as the "live" oracle; a *remote* node holding the
  same uuid is detected server-side on the next authenticated heartbeat,
  not here (no server call in the restore path by design — restore must
  work during a control-plane outage).

## WireGuard bootstrap on RHEL-8-family (R10-M8)

`shomescale` client install can bootstrap WireGuard on RHEL/Rocky/CentOS/
Alma 8 by adding the EPEL-8 and elrepo-8 release packages. That path is a
**convenience, not a supported production channel**:

* Both release RPMs are downloaded to a temp dir, the vendor GPG key is
  imported, and `rpm --checksig` must report `digests signatures OK`
  before the verified **local** copy is installed (fail-closed; nothing
  is installed on any verification failure). This is trust-on-first-use
  on the key material — stricter hosts should provision the repos out of
  band.
* Fleet/production installs should pre-provision `wireguard-tools` +
  `kmod-wireguard` through their own repo management and treat this
  bootstrap as unsupported. EL9+ needs no third-party repo at all.
