"""QA-L: P3 resolver-adapter acceptance (matrix §3.3, rows DNS-11..15) on
the three F7 resolver worlds (resolved / NM+resolved / dhclient).

Every row here is L1: it mutates real /etc resolver state, so it runs ONLY
inside an F7 container. On the CI runner (no podman/docker, probe verified
absent 2026-12-21) the whole module LOUD-SKIPS as BLOCKED-FX; the operator
procedure is RUNBOOK-qa-l-deployment-p3.md and the same assertions are
implemented below through tests/acceptance/fixtures/f7_runner.py.
NOTE: those bodies have never executed on this runner — on first L2 run
treat failures as "calibrate the harness vs the image", then as product
red. Red-first rows target P3 (t_58bbde0e).

Adapter contract asserted here (P3 must match; decision owned by QA-L):
  * /etc/shomescale/config.json may set "accept_dns": false — then the
    adapter applies NOTHING and any later revert leaves the host resolver
    state byte-identical (DNS-11).
  * The adapter addresses its OWN dnsmasq via its pidfile
    (/var/run/shomescale-dnsmasq.pid) and never signals dnsmasq processes
    it does not own (DNS-13; today's name-based sweep at
    client_dns.py:152 is the known RED — G5 tracks the removal).
  * Daemon start with the directory server unreachable leaves host
    resolver state byte-unchanged (DNS-14; today client_daemon.py:82
    applies DNS before connectivity is proven).
  * Rollback PRESERVES the current (e.g. DHCP-rewritten) resolver state
    when it detects the file changed underneath it, byte-compared; and a
    backup whose content is the adapter's own managed output (the
    Amazon-Linux-style self-reference loop class) must never be created
    or restored (DNS-15, R3 §4.3).
"""

import json
import time

import pytest

from tests.acceptance.fixtures import f_containers
from tests.acceptance.fixtures import f7_runner

RUNTIME = f_containers.probe_runtime(timeout=5)
needs_runtime = pytest.mark.skipif(
    RUNTIME is None,
    reason="BLOCKED-FX (matrix 2/F7): no container runtime on this runner; "
           "operator procedure: RUNBOOK-qa-l-deployment-p3.md")

IMAGES = list(f_containers.IMAGE_SPECS)

SERVER_CFG = json.dumps({
    "name": "qal-dns", "uuid": "qal-dns-uuid", "privkey": "x" * 43 + "=",
    "pubkey": "qalpub", "key_generation": 1, "internal_ip": "100.64.9.9",
    "server_host": "127.0.0.1", "server_port": 1,
})


def _world(image, name, accept_dns=None):
    w = f7_runner.World(image, name)
    w.start()
    w.exec("command -v dnsmasq || (apt-get update && "
           "apt-get install -y --no-install-recommends dnsmasq)",
           timeout=900)
    cfg = json.loads(SERVER_CFG)
    if accept_dns is not None:
        cfg["accept_dns"] = accept_dns
    w.exec("mkdir -p /etc/shomescale")
    w.write_file("/etc/shomescale/config.json", json.dumps(cfg))
    return w


def _adapter(w, fn):
    """Call the P3 adapter entry (today: client_dns.setup/clean_dns)."""
    return w.exec_rc(
        "cd /opt/shomescale && timeout 60 python3 -c "
        "\"import client_dns; client_dns.%s\" || true" % fn)


@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DNS-11")
@pytest.mark.parametrize("image", IMAGES)
def test_dns11_accept_dns_false_applies_nothing(image):
    """accept_dns=false => adapter applies nothing; rollback restores the
    pre-shomescale resolver state byte-identically (R3 §7 P2)."""
    w = _world(image, "qal-dns11", accept_dns=False)
    try:
        pre = w.sha256("/etc/resolv.conf")
        assert pre, "world has no /etc/resolv.conf"
        _adapter(w, "setup_dns('100.64.0.100')")
        assert w.sha256("/etc/resolv.conf") == pre, \
            "accept_dns=false: adapter mutated /etc/resolv.conf"
        assert w.read("/etc/dnsmasq.d/shomescale.conf") is None, \
            "accept_dns=false: adapter wrote its dnsmasq config anyway"
        _adapter(w, "clean_dns()")
        assert w.sha256("/etc/resolv.conf") == pre, \
            "rollback did not restore pre-shomescale bytes"
    finally:
        w.stop()


@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DNS-13")
@pytest.mark.parametrize("image", IMAGES)
def test_dns13_foreign_dnsmasq_pid_survives(image):
    """A foreign dnsmasq (own conf+pidfile, not ours) must survive a full
    adapter setup+clean cycle (P3: pidfile-scoped signalling only)."""
    w = _world(image, "qal-dns13")
    try:
        w.write_file("/foreign.conf", "port=15353\npid-file=/foreign.pid\n")
        w.exec("dnsmasq -C /foreign.conf")
        pid = w.read("/foreign.pid")
        assert pid and pid.isdigit(), "failed to seed foreign dnsmasq"
        _adapter(w, "setup_dns('100.64.0.100')")
        assert w.pid_alive(pid), \
            "adapter setup killed a FOREIGN dnsmasq (pid %s)" % pid
        _adapter(w, "clean_dns()")
        assert w.pid_alive(pid), \
            "adapter cleanup killed a FOREIGN dnsmasq (pid %s)" % pid
    finally:
        w.stop()


@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DNS-14")
@pytest.mark.parametrize("image", IMAGES)
def test_dns14_unreachable_server_noop(image):
    """Daemon start against an unreachable directory server (TEST-NET-3
    blackhole) must leave host resolver state byte-unchanged — DNS may
    only be applied once connectivity is proven (today RED:
    client_daemon.py:82 applies DNS before fetch_my_keys)."""
    w = _world(image, "qal-dns14")
    try:
        pre = w.sha256("/etc/resolv.conf")
        assert pre
        r = w.exec_rc(
            "cd /opt/shomescale && timeout 25 python3 client_daemon.py "
            "/etc/shomescale/config.json 203.0.113.7 || true", timeout=90)
        assert w.sha256("/etc/resolv.conf") == pre, \
            "resolver state changed although the server was unreachable: " \
            "rc=%s out=%s" % (r.returncode, (r.stdout or "")[-300:])
        alive = w.exec_rc("pgrep -x dnsmasq || true").stdout or ""
        assert not alive.strip(), \
            "adapter started dnsmasq although the server was unreachable"
    finally:
        w.stop()


@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DNS-15")
@pytest.mark.parametrize("image", IMAGES)
def test_dns15_dhcp_rewrite_preserve_and_no_self_reference(image):
    """(a) DHCP rewrite during a session: rollback preserves the CURRENT
    (rewritten) resolver state, byte-compared (preserve contract, R3 §4.3).
    (b) Amazon-Linux-style loop class: with no backup on disk and the
    resolver file already containing OUR managed output, a re-setup must
    not record that self-referential content as the restore point, and
    clean must not leave the host pointing at a dead 127.0.0.1."""
    w = _world(image, "qal-dns15")
    try:
        # (a) preserve contract under DHCP rewrite
        _adapter(w, "setup_dns('100.64.0.100')")
        w.exec("printf 'nameserver 192.0.2.53\\nsearch dhcp.example\\n' "
               "> /etc/resolv.conf")
        _adapter(w, "clean_dns()")
        cur = w.read("/etc/resolv.conf") or ""
        assert "nameserver 192.0.2.53" in cur, \
            "rollback clobbered the DHCP-rewritten state with a stale " \
            "backup (must preserve current state per contract)"

        # (b) self-reference loop class
        w.exec("rm -f /etc/resolv.conf.shomescale.bak")
        w.write_file("/etc/resolv.conf",
                     "# Managed by shomescale client\nnameserver 127.0.0.1\n")
        _adapter(w, "setup_dns('100.64.0.100')")
        bak = w.read("/etc/resolv.conf.shomescale.bak")
        if bak is not None:
            assert "Managed by shomescale" not in bak, \
                "adapter recorded its OWN managed output as the restore " \
                "point (Amazon-Linux loop class)"
        _adapter(w, "clean_dns()")
        final = w.read("/etc/resolv.conf") or ""
        assert "nameserver 127.0.0.1" not in final, \
            "final resolver state still points at a dead 127.0.0.1"
    finally:
        w.stop()
