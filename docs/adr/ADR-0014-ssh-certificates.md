# ADR-0014: SSH access via short-lived OpenSSH certificates (R5.1)

Status: accepted (provisional number — next free after ADR-0013 in the
design series; renumber at integration if the registry says otherwise)
Date: 2026-12-22
Deciders: R5 report (researchkat, 23 sources), R5.1 build (t_6fc75154 /
t_33bdc3c7 / t_45d9408b)

## Context

We want identity-derived SSH across the mesh **without writing an SSH
server**: the coordinator mints short-lived OpenSSH user certificates, the
host's own `sshd` verifies them against an installed CA public key, and
the policy engine decides whether a certificate is minted at all. The
alternative considered (a bespoke relay/proxy, Tailscale-SSH-style) is a
permanent dataplane we would own forever; certificate delegation keeps
OpenSSH as the only SSH implementation in the path.

## Decisions (settled on the R5 card — recorded here for the audit trail)

1. **Separate SSH CA from the R2.8 TLS CA.** Two ed25519 SSH CA keys
   (`ca_ssh_active`, `ca_ssh_standby`) live next to the coordinator state;
   the standby key is trusted by every host from day one so a future
   rotation has an overlap window (BLESS pattern). A KRL is not a CRL:
   SSH revocation churn must never touch mesh TLS.
2. **Fixed certificate profile**, asserted field-by-field by tests:
   `ssh-keygen -s <ca> -I dev_<device_id> -n <principal> -V <abs>:<abs>
   -z <serial> -O clear -O permit-pty -O no-agent-forwarding
   -O no-port-forwarding -O no-x11-forwarding -O no-user-rc
   -O source-address=100.64.0.0/24`. `-O clear` first (OpenSSH's default
   extension set would otherwise grant agent/port/X11/user-rc).
   `source-address` is the WHOLE mesh CIDR, not the requester's IP:
   under S2 SNAT / S3 exit-node forwarding sshd sees the ROUTER's
   address; identity binding is the device signature's job, not the
   source address's.
3. **key_id is per-DEVICE** (`dev_<device_id>`): one KRL `id:` line kills
   a device's entire certificate history; `serial:` lines revoke a single
   cert.
4. **Two host-side gates.** The cert must be signed by a TrustedUserCAKeys
   CA *and* the principal must appear in
   `AuthorizedPrincipalsFile /etc/shomescale/ssh-principals/%u` (dir
   installed EMPTY — fail-closed: no file means certificate logins are
   granted to nobody until the operator adds names).
5. **TTL: default 5 minutes, per-rule `maxTTL` cap (default 15 m, hard
   ceiling 60 m).** An over-cap request is REFUSED (`ttl_exceeds_max`),
   never silently clamped.
6. **KRL is never signed.** OpenSSH >= 9.4 refuses signed KRLs; a signed
   KRL would silently kill publickey auth host-wide. install-host refuses
   to install a file whose KRL flags byte says "signed" (second line of
   defense after the build side).
7. **RevokedKeys must always be a valid file.** A *missing* RevokedKeys
   target disables publickey auth for every user; install therefore
   always ships an EMPTY-but-valid KRL.

## The security property we do NOT claim (read this twice)

**Certificate expiry does NOT terminate an established SSH session.**
OpenSSH validates the certificate during user authentication and never
again; a shell authenticated by a 5-minute certificate keeps running
after minute 5 — and after revocation, and after the device is deleted.
There is no mechanism in OpenSSH to bound a live session by certificate
lifetime. What DOES bound sessions:

* `ClientAliveInterval`/`ClientAliveCountMax` — dead-connection detection,
  not a session cap;
* `ChannelTimeout` (OpenSSH >= 9.8) — bounds channels that are *idle or
  unused* (e.g. a multiplexed channel awaiting activation); an active
  interactive shell is never idle in that sense;
* `UnusedConnectionTimeout` — unauthenticated connections only.

We deliberately do NOT claim Tailscale's "stopping existing connections"
property. Revocation semantics, honestly stated:

| action                    | new sessions | live sessions |
|---------------------------|--------------|---------------|
| cert expiry (<= 15 m max) | blocked      | unaffected    |
| KRL push + sshd reload    | blocked      | unaffected    |
| mesh revocation of device | blocked (coordinator refuses to mint) | unaffected (dataplane drops only once routes go away) |

If killing live sessions is ever a requirement, it is an explicit host
operation (`pkill -u <user>` class) or a future R-feature, not a property
of this design.

## Trust flow

```
device                       coordinator                     host
──────                       ───────────                     ────
ssh-ed25519 user key  ──┐
device-sig over         ├── sshcert action (peer envelope,
{device_id,dst,user_pub,│   wg-keyproof, R2.2)
principal,nonce,ts}  ───┘   authenticate → network grant      sshd:
                              (tcp:22) ∧ ssh rule → TTL       TrustedUserCAKeys
audit ssh_cert_issued/denied  BEFORE signing → sign           AuthorizedPrincipalsFile
       ←── {cert, ca_pub, serial, validity} ──                RevokedKeys (KRL)
```

`dst` rides INSIDE the signed payload: the destination is part of what
policy evaluates; unsigned, it could be re-targeted in transit.

## Host enrolment (install-host) and rollback

`client.py install-host` (root, on a registered node) fetches CA lines +
KRL via the peer-gated `get_krl` read, then writes EXACTLY:
`/etc/shomescale/ssh-ca/{ca_ssh_active.pub,ca_ssh_standby.pub,
trusted_cas.pub,revoked.krl}` — `trusted_cas.pub` (both CA lines) is the
file `TrustedUserCAKeys` names: OpenSSH 10.2p1 takes ONE un-expanded path
there (a glob reaches auth literally and ENOENTs -> every cert refused,
while `sshd -t` stays happy; verified via `sshd -T` and the
`user_cert_trusted_ca` debug log), so bundling, not globbing, is what
makes the standby key trusted from day one,
the empty principals dir, and
`/etc/ssh/sshd_config.d/60-shomescale-ssh.conf`. `sshd -t` MUST pass
before the config is applied; on failure every file rolls back to its
prior content. Applying uses **reload only** (`systemctl reload`, else
SIGHUP to the sshd master — sshd's own reload semantics; sessions
survive). A restart is never attempted: on a headless Pi a failed
restart is a lockout.

Rollback is one documented command:
`rm /etc/ssh/sshd_config.d/60-shomescale-ssh.conf` + `systemctl reload sshd`
(`client.py uninstall-host` is the tidy version; it removes exactly the
managed artefacts and keeps a non-empty principals dir).

**Ten-Pi enrolment is L2, operator-run** (one Pi at a time, keep an
existing session open across the reload, verify a certificate login
before closing it).

## Client identity hygiene

The cert is written to `~/.ssh/shomescale/<host>-cert.pub` and offered
ONLY via explicit `-o CertificateFile= -o IdentityFile= -o
IdentitiesOnly=yes` on the exec'd `ssh`. We deliberately do NOT use the
`~/.ssh/id_ed25519-cert.pub` auto-pickup convention — it silently offers
the certificate to every host you ever connect to.

## Deny contract

Every denied issuance emits exactly ONE `ssh_cert_denied` audit event
(reason codes: policy_denied, principal_not_permitted, ttl_exceeds_max,
check_unavailable, rate_limited, bad_signature, bad_timestamp,
nonce_replay, unknown_device, ca_unavailable) and returns NO cert. The
success path audits BEFORE signing, so the chain evidences the decision
even if the signing subprocess then dies. The audit chain itself is the
R2.7 hash chain; `server.py audit verify` proves it.

## Verification (what the tests prove, real binaries)

`tests/test_sshcert.py` — CA/policy/issuance/KRL units incl.
`ssh-keygen -Lf` profile assertions and `ssh-keygen -Q` revocation proof.
`tests/test_sshcert_host.py` — install/uninstall exactness + rollback,
material fetch refusals, the client request/exec path over the real wire.
`tests/test_sshcert_sshd.py` — **real sshd** (two instances, ephemeral
loopback ports; "two containers" divergence: no container runtime on the
lab host, two independent sshd daemons give the identical property):
positive login through the INSTALLED fragment, and the four required
negatives — unknown CA, expired cert, principal outside the principals
file, KRL'd key_id — each with a positive control, plus SIGHUP-reload
KRL push vs a control host that still accepts the same cert, and an
audit-chain check across the session.
