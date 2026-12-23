"""R5.1 Q2 acceptance: REAL sshd, two instances, ephemeral ports, inside a
network namespace whose loopback carries a mesh address (100.64.0.90/32).

Why the netns: the certificate profile pins `source-address
100.64.0.0/24` (R5 D3) — sshd REFUSES the cert from any other source. A
loopback-only fixture would be testing a watered-down profile; running
daemons and clients in a netns addressed from the mesh CIDR means the
PRODUCTION profile is what authenticates. Bonus: the out-of-CIDR rejection
becomes directly testable (connect via 127.0.0.1).

The R5 card's L1 fixture asked for "two containers with real sshd"; this
lab host has no container runtime, so the same property is proven with two
independent sshd *instances* (own config, host key, port, log) in one
netns — real OpenSSH 10.x binaries, no mocks on the auth path. Divergence
is noted in the handoff.

Instance A runs the EXACT production artefacts: shomescale_sshhost.install()
writes the CA dir, the empty-valid KRL and 60-shomescale-ssh.conf under a
tmp root; sshd -t gates; SIGHUP reload (never restart) applies changes —
including a KRL push mid-test.
Instance B is the control: same CA, EMPTY KRL — so a rejection observed
only on A after a revoke is provably the KRL, not time/luck.

Required negative matrix (card ACCEPTANCE):
  1. unknown CA rejected           (attacker-CA cert, valid otherwise)
  2. expired cert rejected         (past validity window, real CA)
  3. principal outside the file    (principals file without the name)
  4. KRL'd key_id rejected         (id:dev_... via whole-file replace +
                                    reload)
plus the source-address pin (bonus negative) and the positive controls
that make each rejection meaningful.
"""
import base64
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import pytest

import shomescale_sshhost as sshhost
from tests.test_sshcert_host import SshCertLab  # noqa: F401

SSHD = ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd")
        else shutil.which("sshd"))
SSH = shutil.which("ssh")
IP_BIN = shutil.which("ip")

MESH_IP = "100.64.0.90"
NS = "shomeq%04d" % (os.getpid() % 10000)
USER = "shq%04d" % (os.getpid() % 10000)

pytestmark = pytest.mark.skipif(
    SSHD is None or SSH is None or IP_BIN is None or os.geteuid() != 0
    or shutil.which("useradd") is None or shutil.which("userdel") is None
    or not os.path.isdir("/run/sshd"),
    reason="real-sshd fixture needs root, ip, sshd, ssh and useradd")


def in_ns(argv):
    return [IP_BIN, "netns", "exec", NS] + list(argv)


# ---------------------------------------------------------------------------
# fixture plumbing
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def netns():
    # NOTE: no -f: this box's iproute2 treats -f as the NAME
    # ("Cannot remove namespace file /run/netns/-f") and leaks the netns.
    subprocess.run(["ip", "netns", "del", NS], capture_output=True,
                   timeout=30)
    # sweep netns orphaned by SIGTERMed runs (their finally never ran):
    # only this fixture's own name shape, nothing else matches on the box
    listing = subprocess.run(["ip", "netns", "list"], capture_output=True,
                             text=True, timeout=30).stdout
    for line in listing.splitlines():
        parts = line.split()
        if (parts and parts[0].startswith("shomeq")
                and parts[0][6:].isdigit()):
            subprocess.run(["ip", "netns", "del", parts[0]],
                           capture_output=True, timeout=30)
    p = subprocess.run(["ip", "netns", "add", NS], capture_output=True,
                       timeout=30)
    if p.returncode != 0:
        pytest.skip("netns creation refused: %s"
                    % p.stderr.decode(errors="replace").strip())
    try:
        subprocess.run(["ip", "-n", NS, "addr", "add", MESH_IP + "/32",
                        "dev", "lo"], check=True, capture_output=True,
                       timeout=30)
        subprocess.run(["ip", "-n", NS, "link", "set", "lo", "up"],
                       check=True, capture_output=True, timeout=30)
        yield NS
    finally:
        subprocess.run(["ip", "netns", "del", NS],
                       capture_output=True, timeout=30)


@pytest.fixture(scope="module")
def sshd_user():
    subprocess.run(["userdel", "-r", "-f", USER], capture_output=True,
                   timeout=60)  # pre-clean leftovers from crashed runs
    # -p '*': unusable password but NOT the '!' sshd reads as "account is
    # locked" (UsePAM=no still checks the shadow field).
    subprocess.run(["useradd", "-m", "-N", "-s", "/bin/sh", "-p", "*",
                    USER],
                   capture_output=True, check=True, timeout=60)
    yield USER
    subprocess.run(["userdel", "-r", "-f", USER], capture_output=True,
                   timeout=60)


@pytest.fixture(scope="module")
def lab_mod(tmp_path_factory):
    lab = SshCertLab(str(tmp_path_factory.mktemp("sshd-coord")))
    lab.enroll("laptop")
    lab.enroll("homehost")
    yield lab
    lab.stop()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class SshdInstance:
    """One real sshd (-D, own config/hostkey/log) inside the netns,
    reachable at MESH_IP:<ephemeral> and on loopback (for the
    source-address negative)."""

    def __init__(self, tmp_dir, name, include_fragment=None, ca_bundle=None,
                 krl=None, principals_dir=None):
        self.dir = tmp_dir
        os.makedirs(tmp_dir, exist_ok=True)
        self.port = _free_port()
        self.hostkey = os.path.join(tmp_dir, "host_ed25519")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", self.hostkey], check=True, timeout=60)
        lines = ["Port %d" % self.port,
                 "ListenAddress %s" % MESH_IP,
                 "ListenAddress 127.0.0.1",
                 "HostKey %s" % self.hostkey,
                 "PidFile %s" % os.path.join(tmp_dir, "sshd.pid"),
                 "UsePAM no",
                 "PermitRootLogin no",
                 "PasswordAuthentication no",
                 "KbdInteractiveAuthentication no",
                 "PubkeyAuthentication yes",
                 "StrictModes yes",
                 "LogLevel %s" % os.environ.get("SHOMEQ_LOGLEVEL",
                                                "VERBOSE")]
        if include_fragment:
            # production shape: the managed drop-in arrives via Include
            lines.append("Include %s" % include_fragment)
        else:
            # EMPIRICAL (OpenSSH 10.2p1, sshd -T + auth debug logs):
            # TrustedUserCAKeys takes ONE un-expanded path — a literal
            # glob ENOENTs in user_cert_trusted_ca and every cert is
            # refused while sshd -t stays happy. Two args are rejected;
            # two lines are last-wins. Production names ONE bundle file.
            lines += ["TrustedUserCAKeys %s" % ca_bundle,
                      "AuthorizedPrincipalsFile %s/%%u" % principals_dir,
                      "RevokedKeys %s" % krl]
        self.cfg = os.path.join(tmp_dir, "sshd_config")
        with open(self.cfg, "w") as f:
            f.write("\n".join(lines) + "\n")
        # Validate the generated config BEFORE starting (fail fast).
        sshhost.validate_sshd(config=self.cfg)
        self.log = os.path.join(tmp_dir, "sshd.log")
        self.proc = subprocess.Popen(
            in_ns([SSHD, "-D", "-e", "-f", self.cfg, "-E", self.log]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._wait_up()

    def _wait_up(self, deadline=15.0):
        probe = ("import socket;socket.create_connection(('%s', %d), 0.5)"
                 % (MESH_IP, self.port))
        end = time.time() + deadline
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("sshd died: %s" %
                                   open(self.log).read()[-2000:])
            p = subprocess.run(in_ns([sys.executable, "-c", probe]),
                               capture_output=True, timeout=10)
            if p.returncode == 0:
                return
            time.sleep(0.25)
        raise RuntimeError("sshd did not come up: %s" %
                           open(self.log).read()[-2000:])

    def sighup_reload(self):
        """sshd's own reload semantics: SIGHUP re-reads the config; live
        sessions survive; a restart is never performed. (`ip netns exec`
        exec's into sshd, so proc.pid IS the sshd master.)"""
        assert self.proc.poll() is None
        os.kill(self.proc.pid, signal.SIGHUP)
        self._wait_up()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def ssh_login(port, identity, cert, user, dest=MESH_IP):
    """Real ssh client inside the netns, certificate auth,
    non-interactive. Returns (returncode, stderr)."""
    cmd = in_ns([SSH, "-F", "/dev/null",
                 "-o", "CertificateFile=%s" % cert,
                 "-o", "IdentityFile=%s" % identity,
                 "-o", "IdentitiesOnly=yes",
                 "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "GlobalKnownHostsFile=/dev/null",
                 "-o", "PreferredAuthentications=publickey",
                 "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=10",
                 "-p", str(port), "%s@%s" % (user, dest), "exit 0"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                          stdin=subprocess.DEVNULL)
    return proc.returncode, proc.stderr


# ---------------------------------------------------------------------------
# lab: coordinator + installed host-A + control host-B (module scope)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def sshd_lab(netns, lab_mod, sshd_user):
    lab = lab_mod
    # NOT tmp_path_factory: pytest's tmp lives under TMPDIR = /root/... and
    # /root is 0700. sshd reads AuthorizedPrincipalsFile after
    # temporarily_use_uid(user), so the whole path must be traversable by
    # the test user AND sshd's StrictModes secure-path check must pass on
    # every component (root-owned, not world-writable): /root/... fails
    # traversal (0700), /tmp fails the write-bit check — only a base like
    # production /etc (/opt here) works (empirical, OpenSSH 10.2p1:
    # "bad ownership or modes for directory /tmp" -> principals ignored
    # -> "Certificate does not contain an authorized principal").
    tmp = tempfile.mkdtemp(prefix="shomeq-lab-", dir="/opt")
    os.chmod(tmp, 0o755)   # mkdtemp() gives 0700: blocks principals read

    # host A: install() writes the production fragment under root A; the
    # sshd instance Include-s the drop-in path BEFORE it exists (install
    # lands it + SIGHUP applies it — exactly the operator flow).
    root_a = os.path.join(tmp, "hostA")
    os.makedirs(os.path.join(root_a, "etc/ssh/sshd_config.d"))
    paths_a = sshhost.host_paths(root_a)
    inst_a = SshdInstance(os.path.join(tmp, "daemonA"), "A",
                          include_fragment=os.path.join(
                              paths_a["sshd_dropin_dir"], "*.conf"))

    # host B: control — same two CA keys, EMPTY KRL, own principals dir.
    root_b = os.path.join(tmp, "hostB")
    material0 = sshhost.fetch_ssh_material(
        "127.0.0.1", lab.port, lab.peer_auth(lab.devices["laptop"]))
    ca_b = os.path.join(root_b, "ca")
    princ_b = os.path.join(root_b, "principals")
    krl_b = os.path.join(root_b, "revoked.krl")
    for d in (ca_b, princ_b):
        os.makedirs(d)
    for i, line in enumerate(material0["ca_lines"]):
        with open(os.path.join(ca_b, "ca_ssh_%s.pub"
                               % ("active" if i == 0 else "standby")),
                  "w") as f:
            f.write(line + "\n")
    with open(krl_b, "wb") as f:
        f.write(material0["krl"])
    with open(os.path.join(ca_b, "trusted_cas.pub"), "w") as f:
        f.write("\n".join(material0["ca_lines"]) + "\n")
    inst_b = SshdInstance(os.path.join(tmp, "daemonB"), "B",
                          ca_bundle=os.path.join(ca_b, "trusted_cas.pub"),
                          krl=krl_b, principals_dir=princ_b)

    def install_a():
        material = sshhost.fetch_ssh_material("127.0.0.1", lab.port,
                                              lab.peer_auth(
                                                  lab.devices["laptop"]))
        return sshhost.install(
            material, root=root_a,
            validate=lambda: sshhost.validate_sshd(config=inst_a.cfg),
            reload=lambda: (inst_a.sighup_reload(), "test-sighup")[-1])

    install_a()   # every test starts from an enrolled host A
    yield {"lab": lab, "root_a": root_a, "paths_a": paths_a, "A": inst_a,
           "B": inst_b, "princ_b": princ_b, "tmp": tmp,
           "install_a": install_a}
    inst_a.stop()
    inst_b.stop()
    if not os.environ.get("SHOMEQ_KEEP"):
        shutil.rmtree(tmp, ignore_errors=True)


def _a_log(sshd_lab):
    return open(sshd_lab["A"].log).read()


@pytest.fixture()
def principal_ok(sshd_lab, sshd_user):
    """principals file for USER allows USER on BOTH hosts."""
    pa = os.path.join(sshd_lab["paths_a"]["principals_dir"], sshd_user)
    pb = os.path.join(sshd_lab["princ_b"], sshd_user)
    for p in (pa, pb):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(sshd_user + "\n")
    yield
    for p in (pa, pb):
        if os.path.exists(p):
            os.unlink(p)


_ISSUE_N = [0]


def _issue(sshd_lab, principal):
    """Mint a real cert via the wire and store key/cert files on disk."""
    lab = sshd_lab["lab"]
    _ISSUE_N[0] += 1
    d = os.path.join(sshd_lab["tmp"],
                     "cli-%s-%d" % (principal, _ISSUE_N[0]))
    os.makedirs(d, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", os.path.join(d, "id")], check=True, timeout=60)
    with open(os.path.join(d, "id.pub")) as f:
        user_pub = f.read().strip()
    resp = lab.sshcert(lab.devices["laptop"], "homehost",
                       principal=principal, user_pub=user_pub)
    assert resp["status"] == "ok", resp
    cert = os.path.join(d, "cert.pub")
    with open(cert, "w") as f:
        f.write(resp["cert"].rstrip() + "\n")
    return {"identity": os.path.join(d, "id"), "cert": cert,
            "serial": resp["serial"], "resp": resp}


# ---------------------------------------------------------------------------
# positive control: the INSTALLED production fragment authenticates a cert
# ---------------------------------------------------------------------------

def test_installed_fragment_authenticates_certificate(sshd_lab, sshd_user,
                                                      principal_ok):
    """install() wrote CA + empty KRL + drop-in; sshd -t passed; SIGHUP
    reload applied WITHOUT restarting the daemon; login succeeds from a
    MESH source address through the installed fragment."""
    pid_before = sshd_lab["A"].proc.pid
    cert = _issue(sshd_lab, sshd_user)
    rc, err = ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                        sshd_user)
    assert rc == 0, err
    assert sshd_lab["A"].proc.pid == pid_before   # reload, NOT restart
    log = _a_log(sshd_lab)
    assert "Accepted publickey for %s from %s" % (sshd_user, MESH_IP) in log


def test_source_address_pin_rejects_non_mesh_login(sshd_lab, sshd_user,
                                                   principal_ok):
    """Same valid cert, but sshd sees a 127.0.0.1 source: the cert's
    source-address critical option (100.64.0.0/24, R5 D3) refuses it."""
    cert = _issue(sshd_lab, sshd_user)
    assert ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                     sshd_user)[0] == 0            # mesh source: in
    rc, err = ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                        sshd_user, dest="127.0.0.1")
    assert rc != 0 and "Permission denied" in err
    assert "source address" in _a_log(sshd_lab).lower()


# ---------------------------------------------------------------------------
# NEGATIVE 1: unknown CA
# ---------------------------------------------------------------------------

def test_unknown_ca_rejected(sshd_lab, sshd_user, principal_ok):
    cert_ok = _issue(sshd_lab, sshd_user)
    rc, err = ssh_login(sshd_lab["A"].port, cert_ok["identity"],
                        cert_ok["cert"], sshd_user)
    assert rc == 0, err                       # positive control

    # attacker CA signs the SAME user key + principal, valid window now
    d = os.path.join(sshd_lab["tmp"], "evil-ca")
    os.makedirs(d, exist_ok=True)
    evil = os.path.join(d, "ca")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", evil], check=True, timeout=60)
    subprocess.run(["ssh-keygen", "-q", "-s", evil,
                    "-I", "dev_forged", "-n", sshd_user,
                    "-V", "-5m:+5m", "-z", "4242",
                    cert_ok["identity"] + ".pub"], check=True, timeout=60)
    # ssh-keygen signs <key>.pub -> <key>-cert.pub (suffix swap, not append)
    evil_cert_out = cert_ok["identity"] + "-cert.pub"
    assert os.path.exists(evil_cert_out)
    rc3, err3 = ssh_login(sshd_lab["A"].port, cert_ok["identity"],
                          evil_cert_out, sshd_user)
    assert rc3 != 0 and "Permission denied" in err3
    # The unknown-CA reason line is debug2 in OpenSSH 10.2p1; at the
    # production-equivalent VERBOSE level the proof is the generic
    # rejection naming the forged cert's ID + serial + signing CA.
    assert "ID dev_forged (serial 4242)" in _a_log(sshd_lab)


# ---------------------------------------------------------------------------
# NEGATIVE 2: expired certificate (real CA, past validity window)
# ---------------------------------------------------------------------------

def test_expired_cert_rejected(sshd_lab, sshd_user, principal_ok):
    lab = sshd_lab["lab"]
    ca_key = os.path.join(lab.dir, "ca_ssh_active")
    assert os.path.exists(ca_key)
    d = os.path.join(sshd_lab["tmp"], "expired")
    os.makedirs(d, exist_ok=True)
    ident_p = os.path.join(d, "id")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", ident_p], check=True, timeout=60)
    subprocess.run(["ssh-keygen", "-q", "-s", ca_key,
                    "-I", "dev_expired_probe", "-n", sshd_user,
                    "-V", "-2h:-1h", "-z", "999", ident_p + ".pub"],
                   check=True, timeout=60)
    rc, err = ssh_login(sshd_lab["A"].port, ident_p, ident_p + "-cert.pub",
                        sshd_user)
    assert rc != 0 and "Permission denied" in err
    assert "expired" in _a_log(sshd_lab).lower()
    # and a FRESH cert from the same CA still works on the same daemon —
    # what got rejected was the window, not the CA or the key
    fresh = _issue(sshd_lab, sshd_user)
    rc2, err2 = ssh_login(sshd_lab["A"].port, fresh["identity"],
                          fresh["cert"], sshd_user)
    assert rc2 == 0, err2


# ---------------------------------------------------------------------------
# NEGATIVE 3: principal outside the AuthorizedPrincipalsFile
# ---------------------------------------------------------------------------

def test_principal_outside_principals_file_rejected(sshd_lab, sshd_user):
    pa = os.path.join(sshd_lab["paths_a"]["principals_dir"], sshd_user)
    os.makedirs(os.path.dirname(pa), exist_ok=True)
    # cert is perfectly valid; the host file does NOT allow this principal
    with open(pa, "w") as f:
        f.write("someone-else\n")
    cert = _issue(sshd_lab, sshd_user)
    rc, err = ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                        sshd_user)
    assert rc != 0 and "Permission denied" in err
    # second gate lifted -> the SAME cert now authenticates
    with open(pa, "w") as f:
        f.write(sshd_user + "\n")
    rc2, err2 = ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                          sshd_user)
    assert rc2 == 0, err2


# ---------------------------------------------------------------------------
# NEGATIVE 4: KRL'd key_id — whole-file replace + reload, control host B
# ---------------------------------------------------------------------------

def test_krl_key_id_rejected_after_push_and_reload(sshd_lab, sshd_user,
                                                   principal_ok):
    lab = sshd_lab["lab"]
    cert = _issue(sshd_lab, sshd_user)
    # works on BOTH hosts before revocation
    assert ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                     sshd_user)[0] == 0
    assert ssh_login(sshd_lab["B"].port, cert["identity"], cert["cert"],
                     sshd_user)[0] == 0

    # admin revokes the DEVICE (key_id id:dev_... kills the whole history)
    dev = lab.devices["laptop"]
    r = lab.admin_req({"action": "ssh_revoke", "device": dev["device_id"],
                       "serial": None})
    assert r["status"] == "ok" and r["changed"] is True, r
    new = lab.get_krl(dev)
    assert new["status"] == "ok" and new["version"] >= 2

    # push: atomic whole-file replace onto host A, then RELOAD (never
    # restart) — the exact mechanism the host-side KRL update uses
    krl_bytes = base64.b64decode(new["krl"])
    krl_path = os.path.join(sshd_lab["paths_a"]["ssh_ca_dir"],
                            "revoked.krl")
    tmp = krl_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(krl_bytes)
    os.chmod(tmp, 0o644)
    os.replace(tmp, krl_path)
    sshd_lab["A"].sighup_reload()

    rc, err = ssh_login(sshd_lab["A"].port, cert["identity"], cert["cert"],
                        sshd_user)
    assert rc != 0 and "Permission denied" in err
    assert "revoked" in _a_log(sshd_lab).lower()
    # control B (same CA, stale-empty KRL) STILL accepts the very same
    # still-unexpired cert -> the rejection is provably the KRL push
    rc_b, err_b = ssh_login(sshd_lab["B"].port, cert["identity"],
                            cert["cert"], sshd_user)
    assert rc_b == 0, err_b


# ---------------------------------------------------------------------------
# audit chain across the whole session (issuances + every deny shape)
# ---------------------------------------------------------------------------

def test_audit_chain_sound_after_full_session(sshd_lab, sshd_user):
    lab = sshd_lab["lab"]
    dev = lab.devices["laptop"]
    before_issued = len(lab.events("ssh_cert_issued"))
    before_denied = len(lab.events("ssh_cert_denied"))
    assert lab.sshcert(dev, "homehost", principal=sshd_user)["status"] \
        == "ok"
    # deny shapes: replay, over-cap TTL, disallowed principal
    import shomescale_identity as ident
    import time as _t
    dup = {"device_id": dev["device_id"], "dst": "homehost",
           "user_pub": lab.default_user_pub(),
           "principal": sshd_user, "nonce": "deadbeefdeadbeef",
           "ts": int(_t.time())}
    req = {"action": "sshcert", "sshcert": dup,
           "device_sig": ident.ed25519_sign(
               dev["seed"], ident.canonical_bytes("sshcert", dup))}
    r1 = lab.req(dev, req)
    r2 = lab.req(dev, req)
    assert r1["status"] == "ok" and r2.get("code") == "nonce_replay"
    assert "cert" not in r2
    r3 = lab.sshcert(dev, "homehost", principal=sshd_user, want=99 * 60)
    assert r3.get("code") == "ttl_exceeds_max" and "cert" not in r3
    r4 = lab.sshcert(dev, "homehost", principal="root")
    assert r4.get("code") == "principal_not_permitted" and "cert" not in r4

    assert len(lab.events("ssh_cert_issued")) == before_issued + 2
    assert len(lab.events("ssh_cert_denied")) == before_denied + 3
    v = lab.audit.verify()
    assert v.ok, v.problems
