"""F8 smoke suite: throwaway CA + TLS vectors (openssl, tmpdir; default tier)."""

import pytest

from tests.acceptance.fixtures.f_tls import TlsWorld

pytestmark = pytest.mark.acceptance(id="F8-SELFTEST")


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    return TlsWorld(tmp_path_factory.mktemp("tls")).build()


def test_valid_chain_verifies(tls):
    assert tls.verify_ok("server1.crt", "ca1.crt")


def test_pin_mismatch_vector(tls):
    """Different CA -> valid chain to ITS OWN ca but pin-mismatch vs ca1."""
    assert tls.verify_ok("server2.crt", "ca2.crt")
    assert not tls.verify_ok("server2.crt", "ca1.crt"), \
        "cross-CA cert must NOT verify against the pinned CA"
    assert tls.spki_pin("server1.crt") != tls.spki_pin("server2.crt")


def test_expired_vector(tls):
    assert tls.is_expired("expired.crt"), "expired cert must read as expired"
    assert "2020" in tls.not_after("expired.crt")
    assert not tls.is_expired("server1.crt")
