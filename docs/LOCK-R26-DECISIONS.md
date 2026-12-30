# R2.6 lock — implementation decisions (historical worker memo)

> **Historical note:** this is the original implementation memo for the
> branch that shipped Tailnet Lock. It is kept for design traceability; for
> current usage see [LOCK-DEMO.md](LOCK-DEMO.md), [CLI.md](CLI.md), and
> [THREAT_MODEL.md](THREAT_MODEL.md).

Base: branch sec/lock-r26-t_82ac8934 @ 4b6881f (sec/enrollment-r24-t_5d275094 tip;
contains R2.2 5244b3e + R2.4). Env has NO cryptography/argon2/cbor2 → pure stdlib,
repo policy. Reuse Ed25519 from shomescale_identity (ed25519_sign/verify, b64).

## Data structures (shomescale_lock.py, new)
- CTAP2 canonical CBOR encode + STRICT canonical decode (shortest-form ints,
  byte-sorted map keys, no indefinite lengths, no tags). ~150 Lo.
- AUM transport object: {"p": b64(canonical CBOR payload), "s":[{"tlpub":t,"sig":b64}]}.
  hash = blake2b(payload_bytes, digest_size=32), id rendered b32.
  sigs ride OUTSIDE the hashed payload (design 9.1). sigs[].weight is NOT trusted:
  validation uses the weight from the parent key set.
- payload map: {v:1, kind, prev:bytes32 (omitted for genesis), ts:int, nonce:bytes,
  add:[{tlpub:str, pub:bytes32, weight:int}], remove:[tlpub],
  digest:[{salt:bytes,t:int,m:int,p:int,tag:bytes}], secret:bytes, at:bytes}
- kinds: genesis | add_key | remove_key | disable | fork.
  local-disable is LOCAL ONLY (no AUM) per card §1 + S4.
  fork = advisory record {"at": hash}, no key-set change, recorded in changelog.

## Validation order (exactly design §9.2 / S3 quote)
1. Signature check FIRST: >=1 sig verifies over payload bytes under a key present
   in the PARENT state. Genesis: >=1 sig by a key it itself adds (possession
   proof; documented addition — white paper silent).
2. prev hash known (except genesis).
3. remove_key: targets present; result non-empty.
4. add_key: full params (tlpub == base32(pub) binding! weight int >=1); no dup.
5. genesis: >=1 key, >=1 digest, no dups.
Plus caps: AUM <= 1 MiB, v==1, ts/nonce present, tlpub format check.
disable AUM: secret must re-derive (Argon2id) to a stored digest — checked at
apply time (structural), sig check still first.

## Fork resolution (ledger quote: per-AUM greedy)
From divergence point, among VALID sibling AUMs with same prev pick:
(sum of parent-keyset weights of keys with valid sigs, then kind==remove_key,
then lower hash-as-int); descend. Engine = full replay from genesis over local
AUM set; noisy local warning whenever a fork is resolved (design §9.3).

## Argon2id
Pure-Python RFC 9106 impl (blake2b-based H'/G/P), backend-detect: use
cryptography.hazmat...argon2 or argon2-cffi if importable, else pure-Python.
Params chosen by backend, RECORDED per digest in TKA ({salt,t,m,p,tag}) so any
node re-derives regardless of backend. Pure-Python prod params ~ (t=2,m=64 blocks,
p=1) + printed warning; tests use tiny params. Validate against published
RFC 9106 / argon2 reference vectors (fetch & quote in code comment).
Secrets: 32 random bytes, 10 generated at `lock init`, printed once, digests only.

## Node-key signature
message = canonical bytes kind "nodekey-sig-v1" over {"v":1,"node_pub":b64}.
NOT bound to lock head (documented divergence: sigs survive unrelated key-set
changes; rotation changes node_pub → forces fresh sig). device_id NOT in sig
(signer knows only nodekey; §15.3 noted as not-claimable parity).
Verifier: any key in HEAD key set; peer["pubkey"] must equal signed node_pub.

## TLK
state/tlk.key Ed25519 seed b64 0600, created on first run ALWAYS (daemon start
calls load_or_create_tlk even when lock disabled). tlpub = "tlpub:" + b32(pub)
no padding.

## Local state state/tka.json (0600, survives restart)
{head:b32, keys:{tlpub:{pub:b64,weight:int}}, digests:[{salt,t,m,p,tag}],
 changelog:[b32..] cap 10k (prune oldest aum bytes, keep genesis),
 aums:[b64..], disabled:bool, local_disabled:bool, fork_events:[...],
 expected_head:optional pin}
--no-state: re-fetch chain each check, no TOFU anchor — documented weaker (S4).

## Server = opaque relay (cannot forge; no private keys)
lock.json 0600 sidecar: {"aums":[b64], "nodekey_sigs":{node_pub:{tlpub,sig}}}.
New PEER_ACTIONS (shomescale_auth): lock_aum_publish{aum:b64},
lock_aum_since{head} → {aums, head, disabled}, nodekey_sig_publish{node_pub,tlpub,sig}
(node_pub must match SOME registered peer's current pubkey; any authenticated
peer may publish — signer isn't the subject). Server does size/parse checks only,
NEITHER validates nor trusts sigs; head computed by public replay for advertisement.
hello + get_peers responses carry lock_head (+lock_disabled, approval_gate for
mutual-exclusion UX). PgStore: not supported → hasattr-guarded, explicit error
(same pattern as enrollment).
MUTUAL EXCLUSION: set_approval(on) rejected while lock chain active; `lock init`
refuses when approval gate on (S4). Policy apply NEVER touches relay (test).

## Daemon enforcement (client_daemon.run)
Per peer-check: load_or_create_tlk; if engine enabled && !disabled && !local_disabled:
fetch chain since local head → ingest; head changed → force re-verify.
Filter accepted peers: drop peers w/o valid node-key sig → locked_out list →
write state/locked_out.json {pubkey, name, cmd:"lock sign nodekey:<pub> tlpub:<own>"}
+ log once. Self-check warn if own pubkey unsigned. Rotation: after v2_key_sync,
auto self-sign new node key iff own TLK trusted at head, else loud warning.
client `status` shows locked_out peers + exact command (card §2).

## CLI (client.py `lock` subcommand; server CLI untouched)
lock init --trust tlpub,.. [--secrets 10] | status | sign <nodekey[:b64]> [tlpub]
| add <tlpub> [weight] | remove <tlpub> | disable --secret S | local-disable
| verify (local head vs server chain; TOFU/expected_head). warn >10 signing
keys, refuse add beyond 20 (design §9.6).

## Deliverables
shomescale_lock.py, hooks (server.py, client.py, client_daemon.py,
shomescale_auth.py, shomescale_store.py relay wiring, shared.py consts),
tests/test_lock.py (~25 incl. coordinator-forges-node-key e2e),
docs/LOCK-DEMO.md, docs/THREAT_MODEL.md update (T8/T9/T10/T15 + 2 limits:
TOFU at enablement; DoS/partition not prevented), README section.
Gates: uv run pytest tests/ -q; ruff; mypy. py39 runtime floor (no match stmt,
no | types in runtime annotations on py39 surface… mypy py310 ok).
