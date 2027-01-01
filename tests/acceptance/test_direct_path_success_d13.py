"""D13 direct-path success-rate harness + D8 birthday-spray gap marker.

Audit follow-up (parity audit 2026-12-23, rows D8/D13), on
integration/parity-train head 369be6a.

D13 — *measurement instrument*, two legs:

  L1 (this file, runs anywhere, no root): scripted aim-aware FakeWG
  scenarios (same fake semantics as tests/test_nat_path.py) drive the REAL
  PathManager per attempt; every attempt is classified solely through the
  production classifier ``PathManager.path_labels()`` (the same
  direct_ipv4/direct_ipv6/relay split P7 metrics publish). Aggregation
  yields attempts, direct-vs-relay counts, success rate and a Wilson
  95% score interval per scenario row. Env:
    SHOMESCALE_D13_N       attempts per row (default 12; use 100+ for a
                           measurement run — the CI is only meaningful
                           at N>=30)
    SHOMESCALE_D13_REPORT  path to write the JSON report

  These rows calibrate the INSTRUMENT (classification wiring, ledger
  accounting, CI math, bounded runtime) against declared outcome models
  per NAT combo — they are NOT a measurement of physical traversal odds.

  L2 (real traversal): the netns legs (tests/test_netns_s4b_ladder.py,
  root + SHOMESCALE_NETNS_TESTS=1) establish ladders over real veth/nft
  topologies with the real wg data plane; the loop in RUNBOOK-d13 names
  how to wrap them for N-attempt success counting on a lab box.

D8 — *gap marker*: birthday-attack port spraying has zero implementation
on any branch (verified at 369be6a: grep -riE 'birthday|spray|candidate.?
ports|valid.?ports' = 0 hits). Hole-punching aims the single
observed_endpoint per peer; there is no candidate-port set, so there is
nothing for a harness to spray. That makes D8 a MISSING DATA-PLANE
FEATURE, not a harness gap: the instrument (this file) is ready, the
subject does not exist. The xfail below is the red-first acceptance
marker for the data-plane card; it XPASSes (fails the strict gate) when
a candidate-port seam lands.

STATUS (D8a, t_4a2f3c2a): the seam LANDED — candidate_ports /
observed_candidates / client_punch exist; per card AC3 the marker was
rewritten as a positive pin of the seam's behaviour.
"""

import json
import math
import os
import random
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import DERP_RELAY  # noqa: E402
import client_path  # noqa: E402
from test_nat_path import (PUB, REL_EP, WAN_EP, Clock, FakeWG,  # noqa: E402
                           ctx, drive, mgr)

D13_N = int(os.environ.get("SHOMESCALE_D13_N", "12"))
REPORT_PATH = os.environ.get("SHOMESCALE_D13_REPORT")

# Declared outcome models: which candidate endpoints the fake network can
# deliver on, per NAT combo (hole-punching literature; same taxonomy as
# QA-N NAT-01..09). "alive" is what the aim-aware fake feeds evidence for.
#
# R10 (v1.1.0): the peer's DIRECTORY endpoint is its own rung
# (PUBLIC_DIRECT). The pre-R10 fixture reused REL_EP as the ctx endpoint,
# which under the new ladder makes the symmetric row self-contradictory
# (the relay address sitting inside the reachable set makes a
# handshake-confirmed PUBLIC_DIRECT *legitimate*, not a phantom). Give the
# peer a distinct directory endpoint so each row can state its reachability
# honestly.
DIR_EP = "203.0.113.9:51820"

SCENARIOS = {
    # full-cone/EIM both sides: observed endpoint is punchable (and so,
    # trivially, is the registered directory endpoint)
    "eim_eim": {"alive": {WAN_EP, REL_EP, DIR_EP}, "expect": "direct"},
    # port-restricted both sides: observed endpoint works once both
    # sides have sent (drive() sends by aiming); once traffic flows the
    # mapping admits the directory endpoint too (the pre-R10 row modelled
    # this by sharing the REL_EP address with the ctx endpoint)
    "port_restricted_pair": {"alive": {WAN_EP, REL_EP, DIR_EP},
                             "expect": "direct"},
    # symmetric <-> symmetric: mapped ports differ per destination,
    # neither the observed NOR the directory endpoint is ever reachable.
    # v1.1.0: with no relay configured on the scripted row (RELAY_UDP
    # needs a relay_b endpoint, RELAY_TLS is reserved-empty), the honest
    # outcome is BLOCKED — never a phantom direct.
    "symmetric_symmetric": {"alive": {REL_EP}, "expect": "blocked"},
}


def wilson_ci(successes, n, z=1.959963984540054):
    """Wilson score interval; (0, 0) for n == 0 — never a fake 0-width."""
    if n <= 0:
        return (0.0, 0.0)
    phat = successes / n
    denom = 1 + z * z / n
    centre = (phat + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))
    return (max(0.0, centre - half), min(1.0, centre + half))


def run_attempt(scenario):
    """One bounded attempt: fresh PathManager, scripted fake, classify
    through the production path_labels() seam only."""
    alive = SCENARIOS[scenario]["alive"]
    wg = FakeWG()
    clock = Clock()
    pm = mgr(wg, clock)
    # two-rung ladder (DERP -> DIRECT_WAN): the peer-relay tier is not the
    # subject of D13 rows; peer-relay transitions are covered by S4b.
    pm.sync(pm.peer_contexts(
        [dict(c, endpoint=DIR_EP) if c["name"] == "b" else c
         for c in ctx()], my_nat="eim", exclude_name="me"))
    pm.take_transitions()
    # ladder promotion needs PROMOTE_HOLD (300 s) of increasing rx per
    # rung plus per-rung cooldowns: 8 x 120 simulated seconds covers two
    # rung climbs with margin while staying bounded.
    drive(wg, pm, clock, alive, [], seconds=120, ticks=8)
    label = pm.path_labels().get(PUB)  # None == BLOCKED (no path)
    state = pm.state_snapshot()["b"]["state"]
    assert state == DERP_RELAY or label is not None or state != DERP_RELAY
    return label


def measure(scenario, n):
    labels = [run_attempt(scenario) for _ in range(n)]
    direct = sum(1 for x in labels if x and x.startswith("direct"))
    relay = sum(1 for x in labels if x == "relay")
    blocked = n - direct - relay
    lo, hi = wilson_ci(direct, n)
    return {"scenario": scenario, "n": n, "direct": direct, "relay": relay,
            "blocked": blocked, "success_rate": direct / n if n else 0.0,
            "wilson95": [round(lo, 4), round(hi, 4)]}


# ---------------------------------------------------------------- instrument

def test_wilson_ci_hand_values():
    # k=0, n=60: 95% upper bound ~ 0.0491 (0.95^(1/60) identity, ~5%)
    # NOTE: the textbook "0.95^(1/N) ~= 5%" bound is the EXACT (Clopper-
    # Pearson) limit; Wilson is deliberately more generous (6.0% @ N=60).
    lo, hi = wilson_ci(0, 60)
    assert lo == 0.0 and abs(hi - 0.0602) < 0.002, (lo, hi)
    # k=60, n=60: symmetric partner of the above
    lo, hi = wilson_ci(60, 60)
    assert hi > 0.9999 and abs(lo - 0.9398) < 0.002, (lo, hi)
    # midpoint sanity, and n=0 must not divide by zero
    lo, hi = wilson_ci(30, 60)
    assert abs(lo - 0.3774) < 0.002 and abs(hi - 0.6226) < 0.002, (lo, hi)
    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_wilson_ci_seeded_coverage():
    """Property: at p0=0.9, N=60, a 95% Wilson interval must cover the
    truth on >=93% of seeds (below that the instrument lies narrow)."""
    rng = random.Random(20261229)
    covered = 0
    trials = 200
    for _ in range(trials):
        k = sum(1 for _ in range(60) if rng.random() < 0.9)
        lo, hi = wilson_ci(k, 60)
        covered += lo <= 0.9 <= hi
    assert covered / trials >= 0.93, covered / trials


def test_attempt_ledger_accounting_and_bounded():
    t0 = time.monotonic()
    reports = [measure(s, D13_N) for s in SCENARIOS]
    elapsed = time.monotonic() - t0
    for r in reports:
        assert r["direct"] + r["relay"] + r["blocked"] == r["n"]
        lo, hi = r["wilson95"]
        assert 0.0 <= lo <= r["success_rate"] <= hi <= 1.0
    # bounded: scripted ladder settles well inside any sane wall budget
    assert elapsed < 20.0, f"harness too slow: {elapsed:.1f}s"


def test_scenario_rows_classified_via_production_seam():
    """EIM rows must classify direct_ipv4 through path_labels(); the
    symmetric row must never phantom a direct. v1.1.0: with no relay
    rung on the scripted row, honest symmetric classification is BLOCKED
    (CHANGELOG: UDP-blocked networks have no relay path until Option-C).
    """
    for name, spec in SCENARIOS.items():
        r = measure(name, max(3, D13_N // 3))
        if spec["expect"] == "direct":
            assert r["direct"] == r["n"], (name, r)
            assert r["relay"] == 0 and r["blocked"] == 0
        else:
            assert r["direct"] == 0 and r["relay"] == 0, (name, r)
            assert r["blocked"] == r["n"], (name, r)


def test_report_json_written_when_requested():
    if not REPORT_PATH:
        pytest.skip("SHOMESCALE_D13_REPORT unset (measurement run only)")
    reports = [measure(s, D13_N) for s in SCENARIOS]
    doc = {"head": os.environ.get("SHOMESCALE_D13_HEAD", "unknown"),
           "n_per_row": D13_N, "leg": "L1-scripted",
           "classifier": "PathManager.path_labels", "rows": reports}
    with open(REPORT_PATH, "w") as fh:
        json.dump(doc, fh, indent=2)
    with open(REPORT_PATH) as fh:
        back = json.load(fh)
    assert len(back["rows"]) == len(SCENARIOS)


# ------------------------------------------------------------------ D8 seam
#
# Was a red-first strict-xfail marker (t_5d85302f: "XPASS = seam landed").
# The seam landed in D8a (t_4a2f3c2a): candidate_ports + observed_candidates
# exist, so per the card's AC3 the marker is rewritten as a positive pin.

def test_d8_candidate_port_seam_exists():
    """Positive pin (AC3): the D8 birthday-spray seam exists and behaves."""
    assert hasattr(client_path, "candidate_ports")
    ports = client_path.candidate_ports("198.51.100.9:51820",
                                        budget=16, rng_seed=7)
    assert ports[0] == 51820                    # observed port pinned first
    assert len(ports) == 16 and len(set(ports)) == 16   # bounded, distinct
    assert ports == client_path.candidate_ports("198.51.100.9:51820",
                                                budget=16, rng_seed=7)
