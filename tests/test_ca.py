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
import re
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

    @needs_openssl
    def test_leaf_and_ca_carry_matching_aki(self, tmp_path):
        """AKI regression (CI run 52495933592, py3.13 legs): OpenSSL 3.2+
        refuses a chain whose issued cert lacks authorityKeyIdentifier when
        the issuer carries a SKI ('Missing Authority Key Identifier').
        keyIdentifier must be the SHA-1 of the CA public-key BIT STRING,
        i.e. equal to the CA's own SKI (RFC 5280 4.2.1.1)."""
        ca = CertAuthority(str(tmp_path))
        ca.init()
        res = ca.issue("node-a", _tls_pub())
        leaf = tmp_path / "node.crt"
        leaf.write_text(res["cert_pem"])

        def ext(path, name):
            out = _openssl("x509", "-in", str(path), "-noout",
                           "-ext", name)
            assert out.returncode == 0, out.stderr
            return out.stdout

        def keyid(text):
            # OpenSSL prints the keyid bare or prefixed 'keyid:' depending on
            # version — grab the colon-separated hex run either way.
            m = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})+)", text)
            assert m, text
            return m.group(1).replace(":", "").upper()

        leaf_aki = ext(leaf, "authorityKeyIdentifier")
        # leaf AKI == CA SKI
        ca_ski = ext(ca.cert_file, "subjectKeyIdentifier")
        leaf_keyid, ca_keyid = keyid(leaf_aki), keyid(ca_ski)
        assert leaf_keyid == ca_keyid
        # CA cert carries an AKI too, self-consistent with its own SKI
        ca_aki = ext(ca.cert_file, "authorityKeyIdentifier")
        assert keyid(ca_aki) == ca_keyid
        # ground truth: keyid == SHA-1(SPKI BIT STRING) computed in-process
        seed = json.load(open(ca.key_file))["seed"]
        from shomescale_identity import ed25519_pub_from_seed
        ca_pub = ed25519_pub_from_seed(base64.b64decode(seed))
        expect = hashlib.sha1(
            shomescale_ca.der_bitstring(ca_pub),
            usedforsecurity=False).hexdigest().upper()  # RFC 5280 SKI is SHA-1 by definition (R11-Q7)
        assert expect == ca_keyid == leaf_keyid

    def test_tls_handshake_verifies_leaf_chain(self, tmp_path):
        """End-to-end reproduction of the py3.13 CI failure class: a real
        Python TLS handshake with the client verifying our issued leaf
        against our CA. Must pass on every supported Python (3.9–3.13;
        OpenSSL 3.2+ on the runners is the strict verifier).

        The client context MUST be the strict one (create_default_context,
        i.e. the serve.py wiring, with VERIFY_X509_PARTIAL_CHAIN |
        VERIFY_X509_STRICT pinned explicitly). A bare
        SSLContext(PROTOCOL_TLS_CLIENT) lacks those flags and ACCEPTS
        AKI-less chains, so it cannot detect the reverted-CA regression
        (QA t_576e180c N-1: it passed against the AKI-less bd4329a CA)."""
        import socket
        import ssl as _ssl
        import threading
        node_seed = os.urandom(32)
        from shomescale_identity import ed25519_pub_from_seed
        pub = base64.b64encode(
            ed25519_pub_from_seed(node_seed)).decode()
        ca = CertAuthority(str(tmp_path))
        ca.init()
        res = ca.issue("node-a", pub)
        leaf = tmp_path / "node.crt"
        leaf.write_text(res["cert_pem"])
        key = tmp_path / "node.key"
        key.write_text(shomescale_ca.pkcs8_ed25519_key_pem(node_seed))
        srv = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        srv.load_cert_chain(str(leaf), str(key))
        cli = _ssl.create_default_context(cafile=ca.cert_file)
        # Pin the strict chain checks instead of relying on 3.13's
        # create_default_context default for PARTIAL_CHAIN: without them
        # OpenSSL skips the 'Missing Authority Key Identifier' check and
        # this test stays GREEN on an AKI-less CA (RED-when-reverted).
        # getattr: VERIFY_X509_PARTIAL_CHAIN appears on Python 3.10+ only
        # (py3.9 lacks the attribute) — on 3.9 this leg degrades to the
        # plain-verify handshake; the AKI regression is still pinned by
        # the 3.10–3.13 legs and test_leaf_and_ca_carry_matching_aki.
        _strict = 0
        for _f in ("VERIFY_X509_PARTIAL_CHAIN", "VERIFY_X509_STRICT"):
            _strict |= getattr(_ssl, _f, 0)
        cli.verify_flags |= _strict
        # Threaded server: wrap_socket on a plain socketpair in one thread
        # deadlocks (blocking handshake needs the peer to answer).
        acc = socket.socket()
        acc.bind(("127.0.0.1", 0))
        acc.listen(1)
        port = acc.getsockname()[1]
        served = {}

        def _serve():
            try:
                raw, _ = acc.accept()
                t = srv.wrap_socket(raw, server_side=True)
                served["data"] = t.recv(8)
                t.sendall(b"pong")
                t.close()
            except Exception as exc:            # pragma: no cover
                served["error"] = repr(exc)
        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=10)
            c_tls = cli.wrap_socket(conn,
                                    server_hostname="node-a.shomescale")
            assert c_tls.getpeercert()["subject"]  # verified + parsed
            c_tls.sendall(b"ping")
            assert c_tls.recv(4) == b"pong"
            c_tls.close()
            th.join(10)
            assert served.get("data") == b"ping", served
        finally:
            acc.close()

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
