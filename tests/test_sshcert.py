"""R5.1 Q1 unit tests: SSH CA, ssh policy, issuance path, KRL.

Covers the card's required matrix: issuance happy path with the FIXED
certificate profile asserted field-by-field, every deny shape (no rule /
principal / TTL over cap / skew / nonce replay / rate limit / dst outside
the rule), compile-time refusals (check_unavailable, over-ceiling maxTTL,
failing sshTests), and KRL lifecycle (id: and serial: revocation, monotonic
version, ssh-keygen -Q proving the KRL actually revokes what we published).

Everything runs on the production dispatch path (server._dispatch_peer /
_dispatch_admin); only the wg-keyproof auth gate is stubbed by passing the
authenticated ident dict directly — the device-key signature inside the
sshcert payload is verified for real, on every request.
"""
import base64
import json
import os
import shutil
import subprocess
import time

import pytest

import server as server_mod
import shomescale_audit as audit_mod
import shomescale_identity as ident
import shomescale_policy as policy
from shomescale_ca import SshCaAuthority, SshCaError
from shomescale_policy import PolicyRejected
from shomescale_store import PeersStore

needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None,
                                      reason="ssh-keygen not installed")

GRANTS_22 = [{"src": ["*"], "dst": ["*"], "ip": ["tcp:22"]}]
SSH_RULE = {"action": "accept", "src": ["laptop"], "dst": ["homehost"],
            "users": ["alice", "autogroup:nonroot"], "maxTTL": "15m"}


def policy_doc(grants=None, ssh=None, ssh_tests=None):
    doc = {"version": 3, "grants": GRANTS_22 if grants is None else grants}
    if ssh is not None:
        doc["ssh"] = ssh
    if ssh_tests is not None:
        doc["sshTests"] = ssh_tests
    return doc


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------

class Lab:
    """One coordinator (store + audit + sshcert issuer) + named devices."""

    def __init__(self, tmp_path, doc=None, write_policy=True):
        self.dir = str(tmp_path / "srv")
        os.makedirs(self.dir, exist_ok=True)
        self.peers_file = os.path.join(self.dir, "peers.json")
        self.acls_file = os.path.join(self.dir, "acls.json")
        if write_policy:
            with open(self.acls_file, "w") as f:
                json.dump(policy_doc(ssh=[dict(SSH_RULE)]) if doc is None
                          else doc, f)
        self.audit = audit_mod.AuditLog(
            audit_mod.audit_path_for(self.peers_file), require_valid=False)
        self.store = PeersStore(self.peers_file, acls_file=self.acls_file)
        self.devices = {}
        self._n = 10

    def enroll(self, name, tags=None):
        ip = "100.64.0.%d" % self._n
        self._n += 1
        state = os.path.join(self.dir, "node-" + name)
        os.makedirs(state, exist_ok=True)
        device_pub, device_seed = ident.load_or_create_device_key(state)
        _priv, node_pub = ident.load_or_create_node_key(state)
        msg, sig = ident.sign_enroll(device_seed, device_pub, node_pub, name)
        ok, resp = self.store.register_v2(name, device_pub, node_pub,
                                          "%s:51820" % ip,
                                          enroll_msg=msg, device_sig=sig,
                                          tags=tags)
        assert ok, resp
        self.devices[name] = {"uuid": resp["uuid"], "seed": device_seed,
                              "device_id": resp["uuid"], "name": name}
        return self.devices[name]

    def events(self, action=None):
        out = []
        path = self.audit.path
        if not os.path.exists(path):
            return out
        with open(path) as f:
            for line in f:
                ev = json.loads(line)
                if "action" not in ev:
                    continue  # defensive: foreign lines never join the count
                if action is None or ev["action"] == action:
                    out.append(ev)
        return out

    def sshcert(self, dev, dst, principal="alice", user_pub=None,
                want=None, nonce=None, ts=None, tamper=None):
        msg = {"device_id": dev["device_id"], "dst": dst,
               "user_pub": user_pub if user_pub is not None else USER_PUB,
               "principal": principal,
               "nonce": nonce or os.urandom(8).hex(),
               "ts": int(time.time()) if ts is None else ts}
        if want is not None:
            msg["want_ttl_s"] = want
        sig = ident.ed25519_sign(dev["seed"],
                                 ident.canonical_bytes("sshcert", msg))
        if tamper is not None:
            msg.update(tamper)  # sign FIRST, mutate after (sig must fail)
        req = {"action": "sshcert", "sshcert": msg, "device_sig": sig}
        ident_ctx = {"uuid": dev["uuid"], "grace": False}
        return server_mod._dispatch_peer("sshcert", req, ident_ctx,
                                         ("100.64.0.9", 1234), self.store,
                                         audit=self.audit)

    def get_krl(self, dev):
        return server_mod._dispatch_peer(
            "get_krl", {}, {"uuid": dev["uuid"], "grace": False},
            ("100.64.0.9", 1), self.store, audit=self.audit)

    def ssh_revoke(self, device=None, serial=None):
        req = {"device": device, "serial": serial}
        ctx = {}
        # merged _dispatch_admin signature: (action, req, store,
        # admin_rec=None, ctx=None) — ctx is the 5th parameter now
        # (R2.4 admin_rec took the 4th slot on the train side).
        resp = server_mod._dispatch_admin("ssh_revoke", req, self.store,
                                          None, ctx)
        # handle_client audits admin CONFIG actions after dispatch via
        # _audit_admin_action (actor = the admin-HMAC-verified record).
        server_mod._audit_admin_action(
            self.audit, "ssh_revoke", req, self.store,
            {"id": "test-admin"}, resp, ctx)
        return resp, ctx


@pytest.fixture()
def user_pub_key(tmp_path_factory):
    d = tmp_path_factory.mktemp("userkey")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", str(d / "u")], check=True,
                   stdin=subprocess.DEVNULL)
    with open(str(d / "u.pub")) as f:
        return f.read().strip()


USER_PUB = None  # set by autouse below so Lab.sshcert can default to it


@pytest.fixture(autouse=True)
def _bind_user_pub(user_pub_key):
    global USER_PUB
    USER_PUB = user_pub_key
    yield


# ---------------------------------------------------------------------------
# happy path + certificate profile
# ---------------------------------------------------------------------------

@needs_ssh_keygen
def test_issue_success_and_exact_cert_profile(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    resp = lab.sshcert(laptop, "homehost")
    assert resp["status"] == "ok", resp
    assert resp["cert"].startswith("ssh-ed25519-cert-v01@openssh.com ")
    assert resp["key_id"] == "dev_" + laptop["device_id"]
    assert resp["serial"] >= 1
    assert 299 <= resp["not_after"] - resp["not_before"] - 60 <= 301  # default 5 min (+60s backdate)
    assert len(resp["ca_pub"].strip().splitlines()) == 2  # active+standby
    assert isinstance(resp["audit_id"], int)

    cert_path = os.path.join(lab.dir, "issued-cert.pub")
    with open(cert_path, "w") as f:
        f.write(resp["cert"] + "\n")
    info = subprocess.run(["ssh-keygen", "-Lf", cert_path],
                          capture_output=True, text=True).stdout
    assert 'Key ID: "dev_%s"' % laptop["device_id"] in info
    assert "Serial: %d" % resp["serial"] in info
    assert "alice" in info.split("Principals:")[1].split("Critical")[0]
    assert "source-address 100.64.0.0/24" in info
    exts = info.split("Extensions:")[1]
    assert "permit-pty" in exts
    # -O clear first: NO forwarding/user-rc extensions may survive
    for forbidden in ("permit-agent-forwarding", "permit-port-forwarding",
                      "permit-X11-forwarding", "permit-user-rc"):
        assert forbidden not in info

    # exactly one ssh_cert_issued, its seq == the response's audit_id, and
    # the chain verifies.
    issued = lab.events("ssh_cert_issued")
    assert len(issued) == 1
    assert issued[0]["seq"] == resp["audit_id"]
    assert issued[0]["details"]["dst"] == "homehost"
    assert issued[0]["details"]["principal"] == "alice"
    assert not lab.events("ssh_cert_denied")
    ok = lab.audit.verify().ok
    assert ok

    # both serials monotonic across a second issuance
    resp2 = lab.sshcert(laptop, "homehost")
    assert resp2["status"] == "ok"
    assert resp2["serial"] == resp["serial"] + 1


@needs_ssh_keygen
def test_ssh_keygen_verifies_cert_against_ca_pub(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    resp = lab.sshcert(laptop, "homehost")
    ca = SshCaAuthority(lab.dir)
    assert resp["cert"].split()[1]  # cert blob parses
    line = resp["cert"].split()[0] + " " + resp["cert"].split()[1] + " t\n"
    p = os.path.join(lab.dir, "c.pub")
    with open(p, "w") as f:
        f.write(line)
    # ssh-keygen -Q against an empty-KRL is the load path; instead verify
    # the CA signature parses by printing the Signing CA line and matching
    # it against the ACTIVE CA public key fingerprint.
    info = subprocess.run(["ssh-keygen", "-Lf", p],
                          capture_output=True, text=True).stdout
    fp = subprocess.run(["ssh-keygen", "-lf", ca.active_key + ".pub"],
                        capture_output=True, text=True).stdout.split()[1]
    assert "Signing CA: ED25519 %s" % fp in info


# ---------------------------------------------------------------------------
# deny shapes — each: no cert + exactly ONE ssh_cert_denied
# ---------------------------------------------------------------------------

def _expect_deny(lab, resp, code, deny_events):
    assert resp["status"] == "error"
    assert resp["code"] == code, resp
    assert "cert" not in resp
    assert len(lab.events("ssh_cert_denied")) == deny_events
    assert not lab.events("ssh_cert_issued")


@needs_ssh_keygen
def test_deny_no_ssh_rule(tmp_path):
    lab = Lab(tmp_path, doc=policy_doc(ssh=[]))  # grants only, no ssh block
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    _expect_deny(lab, lab.sshcert(laptop, "homehost"), "policy_denied", 1)


@needs_ssh_keygen
def test_deny_dst_outside_rule(tmp_path):
    other = Lab(tmp_path, doc=policy_doc(ssh=[dict(SSH_RULE)]))
    laptop = other.enroll("laptop")
    other.enroll("homehost")
    other.enroll("otherhost")
    r = other.sshcert(laptop, "otherhost")
    _expect_deny(other, r, "policy_denied", 1)


@needs_ssh_keygen
def test_deny_unknown_dst(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    r = lab.sshcert(laptop, "ghost")
    _expect_deny(lab, r, "policy_denied", 1)


@needs_ssh_keygen
def test_deny_principal_not_permitted(tmp_path):
    lab = Lab(tmp_path, doc=policy_doc(
        ssh=[dict(SSH_RULE, users=["bob"])]))
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    _expect_deny(lab, lab.sshcert(laptop, "homehost", principal="alice"),
                 "principal_not_permitted", 1)


@needs_ssh_keygen
def test_deny_bad_principal_shape(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    _expect_deny(lab, lab.sshcert(laptop, "homehost", principal="Alice"),
                 "principal_not_permitted", 1)


@needs_ssh_keygen
def test_deny_network_grant_required(tmp_path):
    # ssh rule allows it, but the NETWORK grant is tcp:80-only: BOTH must
    # allow (card §3.4 step 3).
    lab = Lab(tmp_path, doc=policy_doc(
        grants=[{"src": ["*"], "dst": ["*"], "ip": ["tcp:80"]}],
        ssh=[dict(SSH_RULE)]))
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    _expect_deny(lab, lab.sshcert(laptop, "homehost"), "policy_denied", 1)


@needs_ssh_keygen
def test_deny_tampered_payload_breaks_signature(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    # move dst AFTER signing: dst rides inside the signature precisely so
    # destination shopping is impossible.
    r = lab.sshcert(laptop, "homehost", tamper={"dst": "otherhost"})
    _expect_deny(lab, r, "bad_signature", 1)


@needs_ssh_keygen
def test_deny_timestamp_skew(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    r = lab.sshcert(laptop, "homehost", ts=int(time.time()) - 120)
    _expect_deny(lab, r, "bad_timestamp", 1)


@needs_ssh_keygen
def test_nonce_replay_rejected(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    nonce = os.urandom(8).hex()
    first = lab.sshcert(laptop, "homehost", nonce=nonce)
    assert first["status"] == "ok"
    replay = lab.sshcert(laptop, "homehost", nonce=nonce)
    assert replay["status"] == "error"
    assert replay["code"] == "nonce_replay"
    assert len(lab.events("ssh_cert_issued")) == 1
    assert len(lab.events("ssh_cert_denied")) == 1


@needs_ssh_keygen
def test_rate_limit_10_per_minute_per_device(tmp_path):
    lab = Lab(tmp_path, doc=policy_doc(ssh=[dict(SSH_RULE, src=["*"])]))
    laptop = lab.enroll("laptop")
    peer = lab.enroll("peer2")
    lab.enroll("homehost")
    ok_count = 0
    for _ in range(10):
        if lab.sshcert(laptop, "homehost")["status"] == "ok":
            ok_count += 1
    assert ok_count == 10
    r = lab.sshcert(laptop, "homehost")
    assert r["code"] == "rate_limited"
    # the limit is PER DEVICE: a different device is unaffected
    assert lab.sshcert(peer, "homehost")["status"] == "ok"


@needs_ssh_keygen
def test_deny_unknown_device_identity(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    peer = lab.enroll("peer2")
    lab.enroll("homehost")
    # peer2 authenticates but carries laptop's signed message
    msg = {"device_id": laptop["device_id"], "dst": "homehost",
           "user_pub": USER_PUB, "principal": "alice",
           "nonce": os.urandom(8).hex(), "ts": int(time.time())}
    sig = ident.ed25519_sign(laptop["seed"],
                             ident.canonical_bytes("sshcert", msg))
    req = {"action": "sshcert", "sshcert": msg, "device_sig": sig}
    r = server_mod._dispatch_peer("sshcert", req,
                                  {"uuid": peer["uuid"], "grace": False},
                                  ("100.64.0.9", 1), lab.store,
                                  audit=lab.audit)
    assert r["code"] == "unknown_device"


# ---------------------------------------------------------------------------
# TTL semantics
# ---------------------------------------------------------------------------

@needs_ssh_keygen
def test_ttl_refuse_over_cap_accept_at_cap(tmp_path):
    lab = Lab(tmp_path)  # rule maxTTL 15m
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    r = lab.sshcert(laptop, "homehost", want=901)
    _expect_deny(lab, r, "ttl_exceeds_max", 1)
    ok = lab.sshcert(laptop, "homehost", want=900)
    assert ok["status"] == "ok"
    assert 899 <= ok["not_after"] - ok["not_before"] - 60 <= 901


@needs_ssh_keygen
def test_default_ttl_clamps_to_tight_cap(tmp_path):
    lab = Lab(tmp_path, doc=policy_doc(ssh=[dict(SSH_RULE, maxTTL="60s")]))
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    ok = lab.sshcert(laptop, "homehost")  # no want_ttl -> default 300 clamps
    assert ok["status"] == "ok"
    assert 59 <= ok["not_after"] - ok["not_before"] - 60 <= 61


# ---------------------------------------------------------------------------
# compile-time refusals
# ---------------------------------------------------------------------------

def _compile(tmp_path, doc, match):
    p = tmp_path / "pol.json"
    p.write_text(json.dumps(doc))
    with pytest.raises(PolicyRejected) as rec:
        policy.compile_policy(str(p))
    assert match in str(rec.value)


def test_check_action_refused_at_compile(tmp_path):
    _compile(tmp_path, policy_doc(
        ssh=[dict(SSH_RULE, action="check")]), "check_unavailable")


def test_unknown_action_refused(tmp_path):
    _compile(tmp_path, policy_doc(ssh=[dict(SSH_RULE, action="maybe")]),
             "unknown action")


@pytest.mark.parametrize("bad_ttl", ["120m", "3601", "abc", "0", "-5m",
                                     "1d", True])
def test_max_ttl_parse_and_ceiling(tmp_path, bad_ttl):
    _compile(tmp_path, policy_doc(ssh=[dict(SSH_RULE, maxTTL=bad_ttl)]),
             "maxTTL")


@pytest.mark.parametrize("good,secs", [("900", 900), ("45s", 45),
                                       ("15m", 900), ("1h", 3600),
                                       (900, 900), ("60", 60),
                                       ("3600", 3600)])
def test_max_ttl_valid_forms(tmp_path, good, secs):
    p = tmp_path / "pol.json"
    p.write_text(json.dumps(policy_doc(ssh=[dict(SSH_RULE,
                                                 maxTTL=good)])))
    eng = policy.compile_policy(str(p))
    assert eng.ssh_rules[0].max_ttl == secs


def test_unknown_ssh_field_refused(tmp_path):
    _compile(tmp_path, policy_doc(ssh=[dict(SSH_RULE, banner="x")]),
             "unknown ssh rule field")


def test_bad_ssh_principal_refused(tmp_path):
    _compile(tmp_path, policy_doc(ssh=[dict(SSH_RULE,
                                            users=["tag:prod"])]),
             "unsupported ssh principal")


def test_ssh_tests_enforced_at_compile(tmp_path):
    good = policy_doc(ssh=[dict(SSH_RULE)], ssh_tests=[
        {"src": "laptop", "dst": "homehost", "users": ["alice"]},
        {"src": "homehost", "dst": "laptop", "users": ["alice"],
         "deny": True},
    ])
    p = tmp_path / "ok.json"
    p.write_text(json.dumps(good))
    policy.compile_policy(str(p))  # must NOT raise

    bad = policy_doc(ssh=[dict(SSH_RULE)], ssh_tests=[
        {"src": "homehost", "dst": "laptop", "users": ["alice"]},
    ])  # expects allow, policy denies -> reject the file
    p2 = tmp_path / "bad.json"
    p2.write_text(json.dumps(bad))
    with pytest.raises(PolicyRejected) as rec:
        policy.compile_policy(str(p2))
    assert "sshTests" in str(rec.value)


def test_evaluate_ssh_unit_semantics(tmp_path):
    p = str(tmp_path / "ssh_eval_policy.json")
    with open(p, "w") as f:
        json.dump(policy_doc(ssh=[
            {"action": "accept", "src": ["laptop"], "dst": ["homehost"],
             "users": ["root", "autogroup:nonroot"], "maxTTL": "30m"},
        ]), f)
    eng = policy.compile_policy(p)
    assert eng.evaluate_ssh("laptop", "homehost", "alice")
    assert eng.evaluate_ssh("laptop", "homehost", "root")
    # denylist: autogroup:nonroot can never mint for system accounts
    d = eng.evaluate_ssh("laptop", "homehost", "sys")
    assert not d and d.reason == policy.REFUSAL_SSH_PRINCIPAL
    d = eng.evaluate_ssh("other", "homehost", "alice")
    assert not d and d.reason == policy.REFUSAL_SSH_NO_RULE
    d = eng.evaluate_ssh("laptop", "homehost", "alice", want_ttl_s=1801)
    assert not d and d.reason == policy.REFUSAL_SSH_TTL
    # allow detail carries the cap
    ok = eng.evaluate_ssh("laptop", "homehost", "alice")
    assert ok.detail == "max_ttl=1800"


# ---------------------------------------------------------------------------
# KRL lifecycle
# ---------------------------------------------------------------------------

@needs_ssh_keygen
def _q(krl_path, target_path):
    return subprocess.run(["ssh-keygen", "-Q", "-f", krl_path, target_path],
                          capture_output=True, text=True)


@needs_ssh_keygen
def test_get_krl_empty_and_unsigned_and_monotonic(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    got = lab.get_krl(laptop)
    assert got["status"] == "ok"
    assert got["version"] == 1
    blob = base64.b64decode(got["krl"])
    kpath = os.path.join(lab.dir, "rev.krl")
    with open(kpath, "wb") as f:
        f.write(blob)
    cert_path = os.path.join(lab.dir, "cert.pub")
    resp = lab.sshcert(laptop, "homehost")
    assert resp["status"] == "ok"
    with open(cert_path, "w") as f:
        f.write(resp["cert"] + "\n")
    # empty KRL loads and revokes nothing (hosts ship a RevokedKeys file
    # from day one; a MISSING file would disable publickey auth entirely)
    q = _q(kpath, cert_path)
    assert q.returncode == 0 and "REVOKED" not in q.stdout, q.stdout + q.stderr

    # revoke the DEVICE -> the just-minted cert is REVOKED (key-id binding)
    r, ctx = lab.ssh_revoke(device=laptop["device_id"])
    assert r["status"] == "ok" and r["changed"] is True
    assert r["krl_version"] == 2 and ctx["krl_version"] == 2
    got2 = lab.get_krl(laptop)
    assert got2["version"] == 2
    with open(kpath, "wb") as f:
        f.write(base64.b64decode(got2["krl"]))
    q = _q(kpath, cert_path)
    assert q.returncode == 1 and "REVOKED" in q.stdout

    # idempotent: re-revoking the same id does NOT bump the version
    r2, _ = lab.ssh_revoke(device=laptop["device_id"])
    assert r2["changed"] is False and r2["krl_version"] == 2

    # KRL is UNSIGNED (OpenSSH >= 9.4 refuses signed KRLs): -Q loaded it
    # fine above; also assert -Q keeps working after a serial revocation.
    resp2 = lab.sshcert(laptop, "homehost")
    assert resp2["status"] == "error" and resp2["code"] == "rate_limited" or \
        resp2["status"] == "ok"
    r3, _ = lab.ssh_revoke(serial=resp["serial"])
    assert r3["status"] == "ok" and r3["krl_version"] == 3
    got3 = lab.get_krl(laptop)
    assert got3["version"] == 3
    with open(kpath, "wb") as f:
        f.write(base64.b64decode(got3["krl"]))
    q = _q(kpath, cert_path)
    assert q.returncode == 1 and "REVOKED" in q.stdout


@needs_ssh_keygen
def test_ssh_revoke_unknown_device_publishes_nothing(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    r, _ctx = lab.ssh_revoke(device="NOSUCHDEVICE")
    assert r["status"] == "error" and r["code"] == "unknown_device"
    assert lab.get_krl(laptop)["version"] == 1  # nothing published
    # R2.7: failed CONFIG calls DO emit (evidence of intent) — one event,
    # carrying the error, and no krl_version because nothing was published.
    pub = lab.events("ssh_krl_published")
    assert len(pub) == 1
    assert pub[0]["details"]["ok"] is False
    assert pub[0]["details"]["error"] == "unknown_device"
    assert pub[0]["details"].get("krl_version") is None


@needs_ssh_keygen
def test_ssh_revoke_audit_event(tmp_path):
    lab = Lab(tmp_path)
    laptop = lab.enroll("laptop")
    lab.enroll("homehost")
    r, _ctx = lab.ssh_revoke(device=laptop["device_id"])
    assert r["status"] == "ok"
    pub = lab.events("ssh_krl_published")
    assert len(pub) == 1
    assert pub[0]["target"] == {"type": "krl", "id": "default"}
    assert pub[0]["details"]["krl_version"] == r["krl_version"]
    assert pub[0]["details"]["device"] == laptop["device_id"]
    ok = lab.audit.verify().ok
    assert ok


# ---------------------------------------------------------------------------
# SSH CA authority direct
# ---------------------------------------------------------------------------

@needs_ssh_keygen
def test_ssh_ca_two_keys_serials_and_user_pub_validation(tmp_path):
    ca = SshCaAuthority(str(tmp_path / "ca"))
    assert not ca.initialized
    out = ca.init()
    assert out["active_pub"].startswith("ssh-ed25519 ")
    assert out["standby_pub"].startswith("ssh-ed25519 ")
    assert out["active_pub"] != out["standby_pub"]
    assert ca.initialized
    ca.init()  # idempotent: same keys
    assert ca.pub_lines() == [out["active_pub"], out["standby_pub"]]
    assert oct(os.stat(ca.active_key).st_mode & 0o777) == "0o600"

    # serials: monotonic, never 0, survive re-open (flock'd file state)
    s1 = ca._next_serial()
    s2 = ca._next_serial()
    assert s2 == s1 + 1 and s1 >= 1
    ca2 = SshCaAuthority(ca.base_dir)
    assert ca2._next_serial() == s2 + 1

    with pytest.raises(SshCaError):
        ca.validate_user_pub("ssh-rsa AAAA nope")
    with pytest.raises(SshCaError):
        # a CERT line must never be re-signed (no cert chaining)
        ca.validate_user_pub("ssh-ed25519-cert-v01@openssh.com AAAA")

    r = ca.sign_user_cert("DEVABC", "alice", out["active_pub"], 60)
    assert r["key_id"] == "dev_DEVABC" and r["serial"] == s2 + 2
