"""Acceptance-tier conftest: marker-gated loud skips + shared fixtures.

CI default (`-m "not netns and not container"`) never builds a netns and
never needs a container runtime. The gated tiers SKIP LOUDLY — the skip
reason itself is the board-visible status (e.g. BLOCKED-FX for F7).
"""

import os

import pytest

from tests.acceptance.fixtures import f_containers, f_netns

# computed once per session
_NETNS_OK, _NETNS_WHY = f_netns.netns_supported()
if os.geteuid() != 0 and _NETNS_OK:
    # rootless netns may still work via user namespaces; keep probe result
    pass


def pytest_collection_modifyitems(config, items):
    if not _NETNS_OK:
        why = pytest.mark.skip(
            reason="LOUD SKIP [netns tier]: " + _NETNS_WHY +
                   " — run as root on a lab runner (NEVER the Pi fleet / Hetzner host)")
        for item in items:
            if item.get_closest_marker("netns"):
                item.add_marker(why)
    if f_containers.probe_runtime() is None:
        why = pytest.mark.skip(
            reason="LOUD SKIP [container tier]: BLOCKED-FX — no podman/docker "
                   "runtime on this runner; F7 resolver images (debian-13-resolved / "
                   "debian-13-nm / debian-13-dhclient) are operator-run at L2 "
                   "until a runtime exists here (matrix 2/F7, R3 9.1)")
        for item in items:
            if item.get_closest_marker("container"):
                item.add_marker(why)


@pytest.fixture()
def tmp_store_dir(tmp_path):
    return str(tmp_path)


@pytest.fixture(scope="session")
def netns_testbed():
    if not _NETNS_OK:
        pytest.skip("LOUD SKIP [netns tier]: " + _NETNS_WHY)
    tb = f_netns.NetnsTestbed()
    tb.create()
    try:
        yield tb
    finally:
        tb.repair()
        tb.cleanup()


@pytest.fixture(autouse=True)
def _quiesce_lab_transports(request):
    """Deterministic teardown between netns rows (t_38500a03).

    A row that fails mid-body (strict-xfail rows run their bodies) may
    leak a lab ClientPath: daemon thread, wg0 interfaces and a UDP splice
    in qah-mid that keep touching whatever the next row builds. Sweep
    after every netns-tier row. Guarded import: the ladder facade is
    branch-optional for this red-first suite."""
    yield
    if request.node.get_closest_marker("netns") is None:
        return
    try:
        import client_path
    except ImportError:
        return
    quiesce = getattr(client_path, "quiesce_lab_transports", None)
    if quiesce is not None:
        quiesce()
