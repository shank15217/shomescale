# shomescale CLI reference (canonical surface — O1 consolidation)

One canonical `shomescale` client surface and one `shomescale-server`
(coordinator) surface. This file is **machine-checked**:
`tests/test_cli_parity.py` parses the verb tables below and cross-checks
them against `client.build_client_parser()` /
`server.build_server_parser()` in both directions — a verb added to a
parser without a table row (or vice versa) fails CI. Sub-command verbs
are scoped under their parent (`lock status` ≠ `dns status` ≠
`state status`), so no top-level verb is ever duplicated or aliased.

## Conventions

- **Exit codes:** `0` success · `1` operational failure (not registered,
  diverged, timeout, unreachable) · `2` usage/config error (argparse).
  A command that promises to bring the node up (`up`) must exit non-zero
  when it did not.
- **JSON output:** every read-only status surface has a machine-readable
  mode: `status --json`, `flows --json`, `dns status --json`,
  `dns query --json`, `state status` (always JSON), `state export`
  (always JSON; **no private key material unless `--with-key`**).
  `status --json` never round-trips to the coordinator — it works during
  a control-plane outage.
- **Secrets are shown ONCE, by the command that mints them** (`lock init`
  disablement secrets, `server keys create`, `token create`, …). No
  status/diag/export output ever prints private keys or tokens;
  `tests/test_cli_parity.py` tripwires stdout for key/token shapes.
- `shomescale --version` prints the client version; unknown verbs exit 2.

## Client — `shomescale` (console script → `client:main`)

| Verb | Summary | JSON | Notes |
|---|---|---|---|
| `register` | Enrol this node with the coordinator | — | `--auth-key skey-…` (R2.4); TOFU cert pinning; `--legacy` pre-R2.2 hatch |
| `up` | Register (if needed) with an auth key, then start | — | Exits 1 if it did not come up |
| `rotate` | Client-driven node-key rotation proving BOTH keys | — | Routine churn + expired-key re-auth (R2.2) |
| `start` | Start the mesh client (`--bg` daemonizes) | — | `--safe-mode`, `--encrypt-state` (TPM), `--ephemeral` |
| `stop` | Stop the client daemon | — | Idempotent |
| `status` | Node/daemon state + health array | `--json` | Offline-capable; shows lock-locked-out peers; **R10-DIAG:** `--json` carries the `paths` block (per-peer rung, endpoint, handshake/transfer ages, reasons, bounded transition history, per-rung thresholds) and text mode prints a one-line ladder posture — see [PATH-DIAGNOSTICS.md](PATH-DIAGNOSTICS.md) |
| `metrics` | P7 metrics snapshot: `print`, `write` a node-exporter textfile | textfile | Prometheus node-exporter textfile collector |
| `flows` | P8 opt-in local flow visibility (off by default) | `--json` | `--export/--ingest/--reconcile` peer reports |
| `diag` | Read-only dataplane diagnostics | — | Features, netcheck cache, port-map posture, route diff, route-HA, connection ladder with per-peer `why:`/`history:`/`kick:` lines (R10-DIAG; see [PATH-DIAGNOSTICS.md](PATH-DIAGNOSTICS.md)) |
| `lock` | R2.6 tailnet lock: `init`, `status`, `sign`, `add`, `remove`, `disable`, `local-disable`, `local-enable`, `verify` | — | `verify` exits 1 on divergence; `init` prints disablement secrets ONCE |
| `serve` | Publish a LOCAL service to the tailnet over HTTPS (R2.8) | — | Target: `serve <port>` or `serve status`; remove via `--remove NAME` |
| `ssh` | SSH to a mesh host with a short-lived coordinator-signed cert (R5.1) | — | Pass extra ssh args after `--`; `--print-cert`, `--request-only` |
| `install-host` | Enrol THIS host for certificate SSH (R5.1): fetch SSH CAs + KRL, stage sshd drop-in, `sshd -t` + reload | — | Root; never restarts sshd |
| `uninstall-host` | Remove EXACTLY the artefacts `install-host` wrote | — | Principals dir kept unless empty |
| `set` | Update device preferences (partial) | — | `--accept-dns true|false` |
| `dns` | DNS policy surface: `status`, `query` NAME | `--json` | Policy-aware resolver |
| `exit` | S3 exit-node data plane: `enable` [NAME], `disable`, `status`; **S4 serving side: `serve` sub-verbs `enable`, `disable`, `status`** | `status --json`; enable `--yes`, `--lan CIDR`, `--dns-ip`, `--conf-dir`, `--route-ipv6` [+ `--client-ipv6`], `--dns-through-exit`, `--armed-revert-seconds N`; serve enable `--yes`, `--listen-port PORT` (default 51820), `--conf-dir`; serve status `--json` | Dedicated `wg-exit0` (Table=auto) — never a default route on wg0; control-path bypass `ip rule` pref 100/101; rp_filter all=2 + iface=0; kill switch default on (flushed in PreDown); preflight refuses without bypass+control-plane proof; enable needs features `exit.enabled` + root + confirmation; `status` local-only. S3-D: dual-stack client REFUSES enable unless `--route-ipv6` (or explicit `require_ipv6_route` waiver); DNS stays on the direct bypass unless `--dns-through-exit` (then the exit sees queries — disclosed); every apply runs under a `systemd-run --on-active=180` armed-revert timer, disarmed only after verification. **S4 serve:** `enable` advertises and, once the server marks this node serving, applies `exit_self.dataplane` on THIS node (wg-exit0 `Table = off`, per-client /32s in dedicated table `exit`/100 only, `ip rule iif wg-exit0 lookup 100` pref 100 + fwmark return rule pref 101 — **the main table is never touched**; idempotent re-apply, listen-port change refuses); `disable` removes everything fail-closed (zero orphans — incl. the conf and `.sync` key files; sysctls restored from the enable-time backup, which re-apply never overwrites) and withdraws the advertisement; `status` reconciles fail-closed (tears everything down when the server's `exit_self` view is no-longer-serving); `enable` refuses (exit 3) while no-longer-serving without tearing down |
| `wait` | Block until this node is online (exit 0) or timeout (exit 1) | — | P9 service lifecycle |
| `state` | Device state: `export`, `import` FILE, `status` | always JSON | Export omits key material unless `--with-key` |
| `update` | Install a local release artifact with snapshot guard (P9) | — | `--dry-run`, `--recover` |
| `uninstall-dns` | Revert the resolver adapter (package prerm hook) | — | Idempotent |

## Coordinator — `shomescale-server` (`server.py`)

| Verb | Summary | Notes |
|---|---|---|
| `start` | Start the coordinator (`--bg`, `--web-port` dashboard) | |
| `status` | Server status | |
| `stop` | Stop the server | |
| `cert` | TLS certificate: `show` (fingerprint for pinning) | |
| `keys` | Enrollment auth keys: `create`, `list`, `revoke` (R2.4) | Secret shown ONCE |
| `pending` | List devices waiting for approval | |
| `approval` | Device-approval gate on/off | Mutually exclusive with tailnet lock |
| `approve` / `unapprove` | Admit or refuse a pending device | |
| `revoke` / `unrevoke` | Revoke or restore a peer | |
| `extend` / `expiry` | Node-key lifetime management (R2.2) | |
| `admin` | Admin credentials: `create`, `list`, `revoke` | No secrets on list |
| `ca` | Node TLS CA: `init`, `status`, `issue`; `ssh-init` (R5.1 SSH CAs) | |
| `ssh_revoke` | KRL revoke of an SSH user key (R5.1) | |
| `audit` | Hash-chain audit log: `verify`, `export`, `archive`, `checkpoint` | |
| `token` / `oauth` / `webhook` | API credentials (admin scope): create/list/revoke(add/remove) | Secrets shown ONCE |

## Provenance (consolidation history)

`main` shipped 4 verbs (`register/start/stop/status`). The union merged
in `integration/parity-train`: P9 packaging/lifecycle (`wait`, `state`,
`update`, `uninstall-dns`, `metrics`, `diag`-adjacent), R2.6 tailnet
lock (`lock …`), R2.8 (`serve`), R2.10 (`flows`, `set`, `dns`), R5.1
host SSH (`ssh`, `install-host`, `uninstall-host`), S-series network
train (`diag` dataplane snapshot). All live in ONE parser in `client.py`
— no per-branch CLI forks remain.
