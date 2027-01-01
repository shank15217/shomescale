"""Shared test time budget (R10-AUDIT-CODE Q2, t_0e29f46d).

The audit reproduced the full suite hanging on a root lab host: a netns
row's `wait_state` never released because one poll (`client_path._ns_run`)
was an unbounded `ip netns exec`. The runtime fix put `timeout=` on those
probes; this module is the suite-level backstop so *no* future hang can
cost more than one bounded test.

Policy (mirrored in pyproject [tool.pytest.ini_options]):

* Default per-test budget: 120 s (ini `timeout = 120`).
* Netns-tier rows get 900 s (NAT-04 legitimately waits that long on a
  ladder transition). The boost is applied here — one place — keyed on the
  `netns` marker, so a row can never silently opt out by forgetting a
  per-file marker: every `tests/test_netns_*.py` file and every acceptance
  netns row carries `pytest.mark.netns`.
* An explicit `@pytest.mark.timeout(n)` on a row always wins (we do not
  overwrite existing timeout markers).
"""

import pytest

#: Hard ceiling for one netns-tier row (matches the NAT-04 900 s wait bound).
NETNS_TIMEOUT_SECONDS = 900


def netns_timeout_marker_needed(item):
    """True when `item` is a netns-tier row with no explicit timeout marker."""
    if item.get_closest_marker("netns") is None:
        return False
    return item.get_closest_marker("timeout") is None


def boost_netns_timeouts(items):
    """Add `pytest.mark.timeout(900)` to netns items lacking an explicit one.

    Called from tests/conftest.py's pytest_collection_modifyitems so it
    applies to both tiers (top-level tests/test_netns_*.py and the
    acceptance matrix rows). Mutates `items` in place; returns the count
    boosted (handy for the guard test).
    """
    boosted = 0
    for item in items:
        if netns_timeout_marker_needed(item):
            item.add_marker(pytest.mark.timeout(NETNS_TIMEOUT_SECONDS))
            boosted += 1
    return boosted
