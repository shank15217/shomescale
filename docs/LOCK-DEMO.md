# shomescale Tailnet Lock — operator demo (R2.6)

End-to-end walkthrough of `client lock ...`: enabling the lock, approving
node keys, watching a rogue peer get locked out, and emergency disable.
Concepts: **TLK** (tailnet lock key; a signing keypair whose public half
`tlpub` is trusted by the chain), **AUM** (update message, appended to an
append-only chain), **TKA** (the tailnet key authority = the chain your
node holds and enforces). The coordinator is an **opaque relay**: it
stores and forwards AUM bytes it cannot read-signed and never validates;
every node verifies against its own copy of the chain.

## 0. Baseline: three nodes in a tailnet, lock off

```console
$ client status            # lock line absent / "Lock enabled: False"
```

Daemon-side: the lock engine is created at daemon start (load-or-create
of the local TLK under the state dir) but enforces nothing until a chain
exists locally.

## 1. Enable the lock (exactly one node runs `init`)

On the node that should bootstrap the tailnet:

```console
$ client lock init
Tailnet lock ENABLED.
  head:        5WIJ4JCBIRRFU4VLGWICQENLPX...
  local TLK:   Y2FkZIGjY3B1Ylgg...
  signing keys: 1
  ...
Disablement secrets — shown ONCE, digests-only are stored. Store them
OFFLINE; any one of them disables the lock tailnet-wide:
  7JVRUU5W5HUVU47E...
  ...
Genesis published to the coordinator.
```

Notes:

* `init` REFUSES while the coordinator's device-approval gate is ON
  (mutual exclusion — lock and device approval are alternative
  enrollment authorities). Turn the gate off first (`server approval off`).
* `--trust "tlpubB:3,tlpubC:1"` adds extra signing keys at genesis
  (weight matters for fork resolution).
* The disablement secrets are Argon2id-verifiable; only their digests
  are ever stored or transmitted.

## 2. Other nodes adopt the chain (TOFU)

No command needed — each node's daemon syncs on its next peer check and
logs:

```
lock: chain head -> 5WIJ4JCBIRRFU4VL... (1 signing key(s))
lock: ADOPTED the coordinator's chain (head 5WIJ4JCB...) — first sight
      is TOFU. Verify the hash out-of-band: `client lock verify`
```

**Verify the head hash out-of-band** (operator copy from step 1, a
second node, an offline note) before trusting the tailnet. Adoption is
one-time: a later head change is only accepted if the chain extends
yours, with loud fork warnings.

## 3. The lock is ON — unapproved peers drop out

Each lock-enforcing node now requires every peer's node key to carry a
signature from a TLK trusted at the current head. Unsigned peers are
removed from `wg0` and reported:

```console
$ client lock status
...
Locked out by this node (1) — approve on a signing node:
  - node-c (d7c2247c...): client lock sign nodekey:d7c2247c...
```

The daemon self-approves its OWN node key when its TLK is trusted (and
re-signs after key rotation), so enabling the lock cannot lock *you*
out of your own tailnet.

## 4. Approve a peer

From ANY node whose TLK is in the signing set (the approval follows the
peer's node key, not the approver's identity):

```console
$ client lock sign nodekey:d7c2247c...
Approved node key d7c2247c... under Y2FkZIGj.... The peer is accepted by
every lock-enforcing node on its next peer check.
```

On the locked-out node's next peer check, `node-c` returns. A node key
rotation invalidates its approval — the node's daemon re-signs itself
when it can, otherwise `lock status` shows it locked out with the exact
command again.

## 5. Key management

```console
$ client lock add <tlpub> --weight 3   # new signing key (quorum-style weights)
$ client lock remove <tlpub>           # revokes a TLK; ALL node-key sigs
                                       # made under it become invalid NOW
$ client lock verify                   # local chain vs coordinator:
CONSISTENT: local chain and coordinator agree.
```

`lock verify` exits non-zero and prints the divergence warnings if the
coordinator advertises a head your chain cannot derive (malicious or
out-of-date coordinator). Never trust a coordinator head you cannot
reproduce from AUM bytes.

## 6. Emergency disable

Tailnet-wide (needs one disablement secret; burns that secret):

```console
$ client lock disable --secret 7JVRUU5W5HUVU47E...
Tailnet lock DISABLED (head QN7K...). Enforcement stops on every node as
the disable AUM replicates.
```

Give-up-on-this-node-only (no secret; other nodes keep enforcing;
audited loudly):

```console
$ client lock local-disable
$ client lock local-enable
```

## Security properties (what the coordinator cannot do)

| Malicious coordinator | Result |
|---|---|
| Publish an AUM signed by an untrusted TLK | Stored (opaque) — **never applied** by any node |
| Roll the chain back / drop AUMs | Nodes keep their own head; replay is monotone |
| Vouch for an attacker-generated node key | Rejected: signature must come from a TLK trusted at the head, over the exact pubkey installed on `wg0` |
| Forge a disablement | Disable AUMs are signed; secrets are Argon2id-checked locally, digests never leave a node |
| Withhold the chain | **Accepted limitation: DoS.** New nodes cannot adopt; existing nodes keep enforcing their own head |

First-sight adoption is TOFU (documented limitation): a coordinator
compromised *before* your first-ever sync can bootstrap a fake chain —
which is exactly why step 2 says verify the head out-of-band.
