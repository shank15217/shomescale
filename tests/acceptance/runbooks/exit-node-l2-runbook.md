# Exit-node L2 acceptance runbook — RT-08 / RT-09 (operator-run ONLY)

Source: acceptance matrix §3.5 rows RT-08/RT-09 + R4 W4 ("operator-only").
**QA never runs these unattended, never on the Pi fleet, never on the
Hetzner production host.** They flip default routes and upstream resolvers
on the executing machine — run them ONLY on a throwaway lab VM or a
dedicated lab netns runner that you own.

Preconditions (verify each before step 1; state-bearing claims are
re-measured, not remembered):
- shomescale client + server built at the SHA under test; `git rev-parse HEAD`
  recorded in the run log next to every result.
- One lab tailnet: server on host `sh-lab-srv`, exit-node candidate
  `sh-lab-exit`, one test client `sh-lab-cli`. Lab addressing example:
  tailnet `100.64.0.0/10`, exit LAN `192.168.99.0/24`, WAN uplink on exit.
- Capture baseline first on the client: `ip route`, `resolvectl status` (or
  `cat /etc/resolv.conf`), `dig +short TXT o.opennic.labs.invalid` style
  canary of the *pre*-exit resolver, `nstat` snapshot. Save to `PRE.txt`.

## RT-08 — default route flips only with explicit accept

1. On `sh-lab-exit`: start client with advertise-exit flag per S3 CLI
   (`--advertise-exit-node`); server-side: approve the exit request the same
   way routes are approved (approval ledger must show an explicit admin
   action — if it auto-approves, that is finding RT-08a, FAIL).
2. On `sh-lab-cli` WITHOUT exit accept: `ip route show default` MUST still
   point at the LAN gateway. Record actual output (do not assume).
3. Enable exit accept (`--exit-node=<exit>` + accept flag). Re-check:
   - default route now via `wg0`/tunnel interface,
   - `autogroup:internet` materialises as dst-only semantics: the tailnet
     prefixes must remain reachable through their normal paths (probe two
     tailnet peers before and after; both must stay reachable),
   - return path symmetric: from a lab host OUTSIDE the tailnet, traceroute
     to a tailnet client's service must show exit as the egress AND return
     via exit (capture `mtr -r` both directions). Asymmetric NAT return =
     finding RT-08b.
4. Disable exit accept: default route must restore to the PRE.txt gateway
   within the documented teardown timer; measure and record the seconds —
   published, not assumed.
5. Negative control: with exit approved server-side but client NOT
   accepting, confirm zero traffic leaves via the tunnel
   (`tcpdump -i wg0 -c 5` on the client during an internet fetch must be
   empty). A positive capture here is finding RT-08c (accept not honored).

Pass = steps 2,3,4,5 all as specified with captured outputs pasted into the
run log; any deviation = FAIL row with the capture attached to the QA board.

## RT-09 — exit-node DNS override

Spec (R4 §10.2, marked *unverified until S3*): with exit active, the exit
node becomes the DNS resolver **regardless** of split/global MagicDNS
config, EXCEPT per-namespace `use_with_exit_node=false` exceptions.

1. Configure on the tailnet: a split DNS map with at least two namespaces
   (e.g. `lab.example` → internal resolver A, `corp.example` → resolver B)
   so "regardless of split/global" is actually exercised; mark resolver B's
   namespace `use_with_exit_node=false` via per-NS exception config.
2. On the client with exit ACTIVE:
   - `resolvectl status` / resolv.conf must show the exit-node resolver as
     the general path (override of BOTH split and global defaults).
   - Query a name in `corp.example`: must go to resolver B (exception
     honored), verifiable by making resolver A authoritative for a canary
     name — a canary ANSWER from A on a corp.example query = exception
     violated = finding RT-09a.
   - Exit INACTIVE: split map must return to normal (capture diff vs
     PRE.txt).
3. Record which resolver answered every canary (dnsmasq-style query logs on
   A and B are the receipt; a green client-side `dig` proves nothing about
   WHICH server answered).
4. Publish the run log (HEAD SHA, PRE/POST captures, mtr, query logs) to
   the acceptance board; QA flips RT-08/RT-09 rows ONLY from this artifact,
   and only if every step names its captured output (no "looked fine").

Timing note: exit rows are L2 — one clean pass on the operator's rig is the
evidence bar; repeat across one client restart to catch persistence bugs
(default route or DNS resurrecting after daemon bounce).
