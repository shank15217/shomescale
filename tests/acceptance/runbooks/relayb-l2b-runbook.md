# RelayB L2-B acceptance runbook — R6.2c/R6.2d kernel rows

Scope: the three `tests/test_netns_r62c_relayb.py` rows (real netns +
kernel WireGuard + real `RelayBServer`/`ShimB` over the injection shim).
These rows are the ONLY end-to-end proof of the writer/wakeup timing of
`shomescale_relayb.py`; unit lanes run loopback and cannot see a
destination-Condition regression or a phase shift.

## Acceptance gate (HARD — F-4 lesson, review t_15f05ea1)

**Any change to `shomescale_relayb.py` writer/wakeup paths
(`_DestQueue`, its `Condition`, `_on_data` notify, `_writer_loop`,
`stop()`) must re-run ALL 3 rows of `tests/test_netns_r62c_relayb.py` on
a QUIET host before the branch is called green.** The delta that fixed
the 1-in-600k 500 ms writer tail (86d95d7) shipped with 71/71 relayb
unit lanes green yet deterministically broke row 2 — it changed the
demote/resume *phase* the kernel rows assert against. Unit lanes are
structurally blind to this class of change.

Quiet-host checklist before the run (shared fixed-name netns testbeds
collide across concurrent worktrees):

1. `ps aux | grep -E 'pytest|f_modelnat' | grep -v grep` — empty, or all
   listed runs are yours. The `qah` testbed lock
   (`/tmp/shomescale-qah-testbed.lock`) held by another suite means
   NOT-QUIET: NAT-04 and friends red under that contention are
   environment, not branch (review t_15f05ea1 exoneration).
2. Root, with `ip`/`nft`/`wg` on PATH.

## Run

```
cd <worktree-at-SHA-under-test>
SHOMESCALE_NETNS_TESTS=1 <py3.12+> -m pytest tests/test_netns_r62c_relayb.py -v
```

Expected: 3 passed (~50–60 s). Record `git rev-parse HEAD` next to the
result; a lone row-2 re-run (~15 s) is a spot-check, never the gate.

## Row-2 phase pin (R6.2d, why it is not `aims() == TLS_EP` outright)

After relay kill + demote to RELAY_TLS + session resume, an
OBSERVED_DIRECT promotion probe toward the nft-partitioned direct rung
may legitimately be IN FLIGHT: `aims()` then reports `WAN_EP` while
`state()` stays RELAY_TLS (R6.2c leg-guard: observed kernel endpoint =
splice != aim => never confirmed). The row pins the phase honestly —
state RELAY_TLS, aim ∈ {TLS_EP, WAN_EP}, no `promote`/`BLOCKED` event —
then requires the probe to collapse via `retry_failed` and the aim to
settle to `TLS_EP` within 20 s. Do not "simplify" that back to a bare
`aims()` equality: it re-introduces a writer-speed-dependent flake.
