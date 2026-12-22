"""F3 smoke suite: fake STUN responder (loopback only; default tier)."""

import pytest

from tests.acceptance.fixtures import f_stun

pytestmark = pytest.mark.acceptance(id="F3-SELFTEST")


def test_eim_same_mapping_from_two_sources():
    r = f_stun.StunResponder(policy="eim")
    r.start()
    try:
        m1 = f_stun.query_mapping(r.port, src_port=0)
        m2 = f_stun.query_mapping(r.port, src_port=0)
        assert m1 == m2 == (r.ext_ip, r.fixed_port)
    finally:
        r.stop()


def test_edm_mapping_varies_with_destination():
    a = f_stun.StunResponder(policy="edm")
    b = f_stun.StunResponder(policy="edm")
    a.start()
    b.start()
    try:
        src = ("127.0.0.1", 0)
        ma = f_stun.query_mapping(a.port, src_port=src[1])
        mb = f_stun.query_mapping(b.port, src_port=src[1])
        assert ma[1] != mb[1], \
            "EDM must yield different mapped ports for different destinations"
        # but the SAME destination always yields the same mapping (determinism)
        assert ma == f_stun.query_mapping(a.port, src_port=src[1])
    finally:
        a.stop()
        b.stop()


def test_malformed_stun_ignored():
    import socket
    r = f_stun.StunResponder(policy="eim")
    r.start()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(1.0)
        s.sendto(b"\xde\xad\xbe\xef", ("127.0.0.1", r.port))
        s.sendto(f_stun.stun_binding_request()[:10], ("127.0.0.1", r.port))
        with pytest.raises(socket.timeout):
            s.recvfrom(2048)
        s.close()
    finally:
        r.stop()
