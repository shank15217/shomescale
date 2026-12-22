"""F2 smoke suite: fake DNS world (loopback ephemeral; default tier)."""

import dns.message
import dns.query
import dns.rdatatype
import pytest

from tests.acceptance.fixtures.f_fake_dns import DecoyDnsmasq, FakeUpstream

pytestmark = pytest.mark.acceptance(id="F2-SELFTEST")

ZONE_A = {"node.mesh.test": {"A": "10.80.0.5"}}
ZONE_B = {"node.mesh.test": {"A": "10.99.9.9", "AAAA": "fd60::9"}}


def _ask_wire(port, name="node.mesh.test", rdtype="A"):
    """Raw round-trip: returns (wire_bytes, rcode, Message-or-None)."""
    q = dns.message.make_query(name, rdtype)
    r = dns.query.udp(q, "127.0.0.1", port=port, timeout=3)
    wire = r.to_wire() if not isinstance(r, bytes) else r
    rcode = int.from_bytes(wire[2:4], "big") & 0x0F
    try:
        msg = dns.message.from_wire(wire)
    except Exception:
        msg = None
    return wire, rcode, msg


def _ask(port, name="node.mesh.test", rdtype="A"):
    return _ask_wire(port, name, rdtype)[2]


def test_two_upstreams_differ():
    a, b = FakeUpstream(ZONE_A, "up-A"), FakeUpstream(ZONE_B, "up-B")
    a.start()
    b.start()
    try:
        ra, rb = _ask(a.port), _ask(b.port)
        aa = str(ra.answer[0][0]) if ra.answer else None
        ab = str(rb.answer[0][0]) if rb.answer else None
        assert aa == "10.80.0.5" and ab == "10.99.9.9", (aa, ab)
        # upstream B answers AAAA, A returns NXDOMAIN for it
        assert _ask(b.port, rdtype="AAAA").answer
        assert _ask_wire(a.port, rdtype="AAAA")[1] == dns.rcode.NXDOMAIN
    finally:
        a.stop()
        b.stop()


def test_decoy_dnsmasq_pid_survives_start_stop():
    d = FakeUpstream(ZONE_A, "up")
    decoy = DecoyDnsmasq()
    pid = decoy.start()
    try:
        assert decoy.alive()
        assert decoy.cmdline_argv0() == "dnsmasq", \
            "decoy must look like dnsmasq in /proc/PID/cmdline"
        # a fake-DNS world start/stop cycle must not disturb the decoy PID
        d.start()
        _ask(d.port)
        d.stop()
        assert decoy.alive() and decoy.pid == pid
    finally:
        decoy.stop()
    assert not decoy.alive(), "decoy must die on stop()"
