"""F1 smoke suite: the netns harness itself must work before anyone builds
matrix rows on top of it. Tier: `-m netns` (root, lab runner only)."""

import pytest

from tests.acceptance.fixtures import f_netns

pytestmark = [pytest.mark.netns, pytest.mark.acceptance(id="F1-SELFTEST")]


def test_connectivity_via_mid(netns_testbed):
    assert netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP), \
        "baseline client->srv path must be up before partitioning"


def test_partition_and_repair(netns_testbed):
    assert netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP)
    netns_testbed.partition("c2s")
    try:
        assert not netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP,
                                      count=2, timeout=2), \
            "nft DROP did not partition the client->srv path"
    finally:
        netns_testbed.repair()
    assert netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP), \
        "path must recover after removing nft rules"


def test_partition_reverse(netns_testbed):
    netns_testbed.partition("s2c")
    try:
        assert not netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP,
                                      count=2, timeout=2)
    finally:
        netns_testbed.repair()
    assert netns_testbed.ping(f_netns.CLIENT, f_netns.SRV_IP)
