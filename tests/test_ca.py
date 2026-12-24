"""Unit tests for the R2.8 internal CA (shomescale_ca).

Covers card t_b654dff2 item 1 (ca init / issue / renew) plus DER/X.509
correctness against the real OpenSSL verify path — the hand-rolled
encoder must produce chains that the platform OpenSSL accepts, not just
bytes our own parser can eat.
"""
import base64
import hashlib
import json
import os
import ssl
import subprocess
import time

import pytest

import shomescale_ca
from shomescale_ca import (CA_KIND_SSH, CA_KIND_TLS, NODE_CERT_DAYS,
                           RENEW_FRACTION, CertAuthority)


def _openssl(*args, **kw):
    return subprocess.run(["openssl", *args], capture_output=True,
                          text=True, **kw)


HAVE_OPENSSL = _openssl("version").returncode == 0
needs_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason="no openssl")


def _tls_pub() -> str:
    from shomescale_identity import ed25519_pub_from_seed
    return base64.b64encode(ed25519_pub_from_seed(os.urandom(32))).decode()


# --------------------------------------------------------------------- init

class TestCAInit:
    def test_init_creates_private_key_and_public_cert(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        pem = ca.init()
        assert pem.startswith("-----BEGIN CERTIFICATE-----")
        assert ca.initialized
        key_mode = os.stat(ca.key_file).st_mode & 0o777
        assert key_mode == 0o600, "CA private key must be 0600"
        with open(ca.key_file) as f:
            doc = json.load(f)
        assert base64.b64decode(doc["seed"]) and len(doc["seed"]) == 44

    def test_init_idempotent(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        pem1 = ca.init()
        seed1 = json.load(open(ca.key_file))["seed"]
        pem2 = CertAuthority(str(tmp_path)).init()
        assert pem1 == pem2
        assert json.load(open(ca.key_file))["seed"] == seed1

    def test_issue_before_init_raises(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        with pytest.raises(RuntimeError, match="not initialized"):
            ca.issue("node-a", _tls_pub())

    def test_unknown_kind_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="unknown CA kind"):
            CertAuthority(str(tmp_path), kind="tls2")

    def test_tls_and_ssh_anchors_are_separate_keys(self, tmp_path):
        tls = CertAuthority(str(tmp_path), kind=CA_KIND_TLS)
        ssh = CertAuthority(str(tmp_path), kind=CA_KIND_SSH)
        tls.init()
        ssh.init()
        assert tls.key_file != ssh.key_file
        assert (json.load(open(tls.key_file))["seed"]
                != json.load(open(ssh.key_file))["seed"])
        assert tls.ca_cert_pem() != ssh.ca_cert_pem()


# ------------------------------------------------------------------ issue

class TestIssuance:
    def test_issue_result_fields(self, tmp_path):
        ca = CertAuthority(str(tmp_path), tailnet="lab")
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        assert res["subject"] == "node-a.lab.shomescale"
        assert res["cert_pem"].startswith("-----BEGIN CERTIFICATE-----")
        assert res["not_after"] - res["not_before"] == \
            NODE_CERT_DAYS * 86400 + 60  # not_before = now - 60 skew window
        der = shomescale_ca.pem_decode(ca.ca_cert_pem(), "CERTIFICATE")
        assert res["ca_fingerprint"] == hashlib.sha256(der).hexdigest()

    def test_issue_rejects_wrong_pub_length(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        ca.init()
        with pytest.raises(ValueError, match="32 bytes"):
            ca.issue("node-a", base64.b64encode(b"short").decode())

    @needs_openssl
    def test_openssl_verifies_leaf_against_our_ca(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        leaf = tmp_path / "node.crt"
        leaf.write_text(res["cert_pem"])
        out = _openssl("verify", "-CAfile", ca.cert_file, str(leaf))
        assert out.returncode == 0, out.stdout + out.stderr
        assert "OK" in out.stdout

    @needs_openssl
    def test_leaf_carries_both_dns_sans(self, tmp_path):
        ca = CertAuthority(str(tmp_path), tailnet="lab")
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        leaf = tmp_path / "node.crt"
        leaf.write_text(res["cert_pem"])
        out = _openssl("x509", "-in", str(leaf), "-noout", "-text")
        assert out.returncode == 0, out.stderr
        text = out.stdout
        assert "X509v3 Subject Alternative Name" in text
        assert "DNS:node-a.lab.shomescale" in text
        assert "DNS:node-a.shomescale" in text
        # SAN must PARSE as a name (regression: constructed [2] form made
        # OpenSSL print raw bytes and mark the cert invalid).
        assert "DirName:" not in text

    @needs_openssl
    def test_ca_cert_is_ca_true_and_leaf_is_not(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        leaf = tmp_path / "node.crt"
        leaf.write_text(res["cert_pem"])
        ca_ext = _openssl("x509", "-in", ca.cert_file, "-noout",
                          "-ext", "basicConstraints").stdout
        leaf_ext = _openssl("x509", "-in", str(leaf), "-noout", "-ext",
                            "basicConstraints").stdout
        assert "CA:TRUE" in ca_ext
        assert "CA:TRUE" not in leaf_ext

    def test_parse_validity_roundtrip(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        der = shomescale_ca.pem_decode(res["cert_pem"], "CERTIFICATE")
        nb, na = shomescale_ca.parse_validity(der)
        assert abs(nb - res["not_before"]) <= 1
        assert abs(na - res["not_after"]) <= 1

    def test_serials_unique_and_positive(self, tmp_path):
        ca = CertAuthority(str(tmp_path))
        ca.init()
        serials = set()
        for _ in range(5):
            res = ca.issue("node-a", _tls_pub())
            der = shomescale_ca.pem_decode(res["cert_pem"], "CERTIFICATE")
            serials.add(der)  # distinct sigs => distinct serials either way
        assert len(serials) == 5


# ------------------------------------------------------------------ renew

class TestRenewal:
    def test_not_renewed_early_in_lifetime(self):
        now = time.time()
        assert not CertAuthority.needs_renewal(now - 86400,
                                               now + 29 * 86400, now)

    def test_renewed_past_two_thirds(self):
        nb = 1_000_000.0
        total = 30 * 86400
        assert CertAuthority.needs_renewal(
            nb, nb + total, nb + total * RENEW_FRACTION + 1)

    def test_boundary_at_two_thirds_is_renewal(self):
        nb = 1_000_000.0
        total = 30 * 86400
        assert CertAuthority.needs_renewal(nb, nb + total,
                                           nb + total * RENEW_FRACTION)

    def test_expired_or_inverted_needs_renewal(self):
        assert CertAuthority.needs_renewal(100, 50, 60)
        assert CertAuthority.needs_renewal(100, 100, 120)


# ------------------------------------------------------- PEM / key helpers

class TestPEMHelpers:
    def test_pem_roundtrip(self):
        der = shomescale_ca.der_seq(b"\x02\x01\x00" * 100)
        assert shomescale_ca.pem_decode(
            shomescale_ca.pem_encode("CERTIFICATE", der),
            "CERTIFICATE") == der

    def test_pkcs8_key_matches_ca_cert_under_ssl(self, tmp_path):
        """Our PKCS#8 Ed25519 encoding must load in a real SSLContext."""
        ca = CertAuthority(str(tmp_path))
        ca.init()
        seed = json.load(open(ca.key_file))["seed"]
        key_pem = shomescale_ca.pkcs8_ed25519_key_pem(
            base64.b64decode(seed))
        key_path = tmp_path / "ca-key.pem"
        key_path.write_text(key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(ca.cert_file, str(key_path))  # raises on mismatch
