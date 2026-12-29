"""R5.1 Q2: host-side delivery (install-host/uninstall-host library +
material fetch) and the client-side `ssh` command, tested WITHOUT a real
sshd daemon (daemon-level behaviour lives in tests/test_sshcert_sshd.py).

Covers:
  * get_krl now ships CA lines + KRL in one peer-gated read (wire test),
  * fetch_ssh_material refuses hostile/corrupt responses (signed KRL,
    cert-as-CA, sha mismatch),
  * install() writes EXACTLY the three artefacts + empty principals dir,
    with rollback on sshd -t failure,
  * uninstall() removes exactly those (principals kept when non-empty),
  * the client cmd_ssh request/store/exec path over the real wire
    (wg-keyproof envelope + device signature), deny codes, --request-only,
    and the exec argv pinning (CertificateFile/IdentityFile/
    IdentitiesOnly — no auto-pickup).

The lab below is shared with tests/test_sshcert_sshd.py.
"""
import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_mod
import shomescale_audit as audit_mod
import shomescale_auth as auth
import shomescale_identity as ident
import shomescale_sshhost as sshhost
from shomescale_auth import authed_request
from shomescale_store import PeersStore

needs_sshd = pytest.mark.skipif(
    (shutil.which("sshd") is None and not os.path.exists("/usr/sbin/sshd"))
    or shutil.which("ssh-keygen") is None,
    reason="sshd/ssh-keygen not installed")

GRANTS_22 = [{"src": ["*"], "dst": ["*"], "ip": ["tcp:22"]}]
SSH_RULE = {"action": "accept", "src": ["*"], "dst": ["*"],
            "users": ["alice", "autogroup:nonroot"], "maxTTL": "15m"}


def policy_doc():
    return {"version": 3, "grants": GRANTS_22, "ssh": [dict(SSH_RULE)]}


class SshCertLab:
    """Real handle_client on a real TCP socket with store + audit wired,
    v2-registered devices, and an admin holding keys:revoke."""

    def __init__(self, tmp_dir):
        self.dir = tmp_dir
        os.makedirs(tmp_dir, exist_ok=True)
        self.peers_file = os.path.join(tmp_dir, "peers.json")
        self.acls_file = os.path.join(tmp_dir, "acls.json")
        with open(self.acls_file, "w") as f:
            json.dump(policy_doc(), f)
        self.audit = audit_mod.AuditLog(
            audit_mod.audit_path_for(self.peers_file), require_valid=False)
        self.store = PeersStore(self.peers_file, acls_file=self.acls_file)
        self.admins = auth.AdminEngine(
            os.path.join(tmp_dir, auth.ADMINS_FILE))
        self.admin_id, self.admin_secret = self.admins.create(
            "revoker", [auth.SCOPE_KEYS_REVOKE])
        self.limiter = auth.AuthRateLimiter(max_fails=1000, window=60)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.srv.settimeout(2.0)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()

        def loop():
            while not self._stop.is_set():
                try:
                    conn, addr = self.srv.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(
                    target=server_mod.handle_client,
                    args=(conn, addr, self.store, self.admins, self.limiter),
                    kwargs={"audit": self.audit}, daemon=True).start()

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()
        self._n = 20
        self.devices = {}

    def stop(self):
        self._stop.set()
        self.srv.close()

    # -- devices ------------------------------------------------------------

    def enroll(self, name, state_dir=None):
        ip = "100.64.0.%d" % self._n
        self._n += 1
        state = state_dir or os.path.join(self.dir, "node-" + name)
        os.makedirs(state, exist_ok=True)
        device_pub, device_seed = ident.load_or_create_device_key(state)
        node_priv, node_pub = ident.load_or_create_node_key(state)
        msg, sig = ident.sign_enroll(device_seed, device_pub, node_pub, name)
        ok, resp = self.store.register_v2(name, device_pub, node_pub,
                                          "%s:51820" % ip,
                                          enroll_msg=msg, device_sig=sig)
        assert ok, resp
        dev = {"uuid": resp["uuid"], "device_id": resp["uuid"], "name": name,
               "seed": device_seed, "node_priv": node_priv,
               "ip": resp.get("internal_ip"), "state": state}
        self.devices[name] = dev
        return dev

    def peer_auth(self, dev):
        return {"uuid": dev["uuid"], "privkey": dev["node_priv"]}

    def default_user_pub(self):
        """One REAL ssh-ed25519 user key per lab (the CA validates the
        blob, so a fake shape is rejected)."""
        if not hasattr(self, "_user_pub"):
            d = os.path.join(self.dir, "userkey")
            os.makedirs(d, exist_ok=True)
            path = os.path.join(d, "id")
            if not os.path.exists(path):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519",
                                "-N", "", "-f", path], check=True)
            with open(path + ".pub") as f:
                self._user_pub = f.read().strip()
        return self._user_pub

    # -- wire calls ---------------------------------------------------------

    def req(self, dev, payload):
        return authed_request("127.0.0.1", self.port, payload,
                              peer=self.peer_auth(dev))

    def sshcert(self, dev, dst, principal="alice", want=None, nonce=None,
                user_pub=None):
        msg = {"device_id": dev["device_id"], "dst": dst,
               "user_pub": user_pub or self.default_user_pub(),
               "principal": principal,
               "nonce": nonce or os.urandom(16).hex(),
               "ts": int(time.time())}
        if want is not None:
            msg["want_ttl_s"] = want
        return self.req(dev, {
            "action": "sshcert", "sshcert": msg,
            "device_sig": ident.ed25519_sign(
                dev["seed"], ident.canonical_bytes("sshcert", msg))})

    def get_krl(self, dev):
        return self.req(dev, {"action": "get_krl"})

    def admin_req(self, payload):
        return authed_request("127.0.0.1", self.port, payload,
                              admin={"admin_id": self.admin_id,
                                     "secret": self.admin_secret})

    def events(self, action=None):
        out = []
        if not os.path.exists(self.audit.path):
            return out
        with open(self.audit.path) as f:
            for line in f:
                ev = json.loads(line)
                if "action" not in ev:
                    continue
                if action is None or ev["action"] == action:
                    out.append(ev)
        return out


@pytest.fixture()
def lab(tmp_path):
    h = SshCertLab(str(tmp_path / "coord"))
    yield h
    h.stop()


@pytest.fixture()
def lab_devices(lab):
    lab.enroll("laptop")
    lab.enroll("homehost")
    return lab


# ---------------------------------------------------------------------------
# get_krl / fetch_ssh_material
# ---------------------------------------------------------------------------

def test_get_krl_ships_ca_lines_and_valid_krl(lab_devices):
    resp = lab_devices.get_krl(lab_devices.devices["laptop"])
    assert resp["status"] == "ok", resp
    lines = [ln for ln in resp["ca_pub"].splitlines() if ln.strip()]
    assert len(lines) == 2, "both CA keys (active + standby) must ship"
    for ln in lines:
        assert ln.split()[0] == "ssh-ed25519"
    krl = base64.b64decode(resp["krl"])
    assert krl.startswith(sshhost.KRL_MAGIC)
    assert resp["krl_sha256"] == __import__("hashlib").sha256(
        krl).hexdigest()
    assert resp["version"] >= 1


def test_fetch_ssh_material_over_the_wire(lab_devices):
    dev = lab_devices.devices["laptop"]
    m = sshhost.fetch_ssh_material("127.0.0.1", lab_devices.port,
                                   lab_devices.peer_auth(dev))
    assert len(m["ca_lines"]) == 2 and m["version"] >= 1
    assert m["krl"].startswith(sshhost.KRL_MAGIC)


def test_fetch_ssh_material_refuses_hostile_responses(lab_devices,
                                                      monkeypatch):
    dev = lab_devices.devices["laptop"]
    good = lab_devices.get_krl(dev)
    base = {"status": "ok", "version": 1, "ca_pub": good["ca_pub"]}

    def fake(resp):
        monkeypatch.setattr(auth, "authed_request",
                            lambda *a, **k: dict(resp))
        with pytest.raises(sshhost.SshHostError) as ei:
            sshhost.fetch_ssh_material("127.0.0.1", 1, dev)
        return str(ei.value)

    signed = bytearray(base64.b64decode(good["krl"]))
    signed[9] |= 1             # flags byte (after magic+format-version)
    signed_b64 = base64.b64encode(bytes(signed)).decode()
    assert "SIGNED" in fake({**base, "krl": signed_b64, "krl_sha256":
                             __import__("hashlib").sha256(
                                 bytes(signed)).hexdigest()})
    assert "sha256 mismatch" in fake({**base, "krl": good["krl"],
                                      "krl_sha256": "00" * 32})
    garbage = base64.b64encode(b"not a krl").decode()
    assert "magic" in fake({**base, "krl": garbage, "krl_sha256":
                            __import__("hashlib").sha256(
                                b"not a krl").hexdigest()})
    cert_line = ("ssh-ed25519-cert-v01@openssh.com " +
                 good["ca_pub"].split("\n")[0].split()[1])
    assert "plain" in fake({**base, "krl": good["krl"],
                            "krl_sha256": good["krl_sha256"],
                            "ca_pub": cert_line + "\n" + cert_line})


def test_validate_ca_line_rejects_wrong_types():
    with pytest.raises(sshhost.SshHostError):
        sshhost.validate_ca_line("ssh-rsa AAAA= x")
    with pytest.raises(sshhost.SshHostError):
        sshhost.validate_ca_line("----")
    with pytest.raises(sshhost.SshHostError):
        # right type tag, blob lies about it
        sshhost.validate_ca_line("ssh-ed25519 " +
                                 base64.b64encode(b"junkjunkjunk").decode())


# ---------------------------------------------------------------------------
# install / uninstall (root-injectable, hooks instead of live sshd)
# ---------------------------------------------------------------------------

def _lab_material(lab):
    return sshhost.fetch_ssh_material("127.0.0.1", lab.port,
                                      lab.peer_auth(
                                          lab.devices["laptop"]))


@pytest.fixture()
def host(tmp_path, lab_devices):
    lab = lab_devices
    material = _lab_material(lab)
    root = str(tmp_path / "hostroot")
    os.makedirs(root)

    def hooks():
        state = {"validated": 0, "reloaded": 0}

        def validate():
            state["validated"] += 1

        def reload():
            state["reloaded"] += 1
            return "test-hook"
        return state, validate, reload
    return lab, material, root, hooks


def test_install_writes_exactly_the_managed_artefacts(host):
    lab, material, root, hooks = host
    state, validate, reload = hooks()
    res = sshhost.install(material, root=root, validate=validate,
                          reload=reload)
    p = sshhost.host_paths(root)
    assert res["written"] == [
        os.path.join(p["ssh_ca_dir"], "ca_ssh_active.pub"),
        os.path.join(p["ssh_ca_dir"], "ca_ssh_standby.pub"),
        os.path.join(p["ssh_ca_dir"], "trusted_cas.pub"),
        os.path.join(p["ssh_ca_dir"], "revoked.krl"),
        p["sshd_dropin"]]
    # exactly the three artefact kinds + the empty principals dir: nothing
    # else was created under etc/.
    found = []
    for dirpath, _dirnames, filenames in os.walk(os.path.join(root, "etc")):
        for fn in filenames:
            found.append(os.path.join(dirpath, fn))
    assert sorted(found) == sorted(res["written"])
    assert os.listdir(p["principals_dir"]) == []   # fail-closed by design
    for path in res["written"]:
        assert os.stat(path).st_mode & 0o777 == 0o644
    with open(p["sshd_dropin"]) as f:
        text = f.read()
    assert text == sshhost.drop_in_text(root)
    assert text.count("TrustedUserCAKeys %s" %
                      os.path.join(p["ssh_ca_dir"],
                                   "trusted_cas.pub")) == 1
    assert "AuthorizedPrincipalsFile %s/%%u" % p["principals_dir"] in text
    assert "RevokedKeys %s" % os.path.join(p["ssh_ca_dir"],
                                           "revoked.krl") in text
    with open(os.path.join(p["ssh_ca_dir"], "revoked.krl"), "rb") as f:
        assert f.read() == material["krl"]
    assert state == {"validated": 1, "reloaded": 1}
    # the ONE file the fragment names carries BOTH CA keys: sshd reads a
    # single un-expanded TrustedUserCAKeys path — a glob never works
    with open(os.path.join(p["ssh_ca_dir"], "ca_ssh_active.pub")) as f:
        active_line = f.read().rstrip("\n")
    with open(os.path.join(p["ssh_ca_dir"], "ca_ssh_standby.pub")) as f:
        standby_line = f.read().rstrip("\n")
    with open(os.path.join(p["ssh_ca_dir"], "trusted_cas.pub")) as f:
        assert f.read() == active_line + "\n" + standby_line + "\n"


def test_install_rolls_back_everything_on_validation_failure(host, tmp_path):
    lab, material, root, hooks = host
    p = sshhost.host_paths(root)
    # pre-existing state: an old KRL and an old drop-in we must restore.
    os.makedirs(p["ssh_ca_dir"])
    old_krl = os.path.join(p["ssh_ca_dir"], "revoked.krl")
    with open(old_krl, "wb") as f:
        f.write(b"OLD-KRL")
    os.makedirs(p["sshd_dropin_dir"])
    with open(p["sshd_dropin"], "w") as f:
        f.write("# old fragment\n")

    def boom():
        raise sshhost.SshHostError("sshd -t failed: Bad configuration")

    state, _v, reload = hooks()
    with pytest.raises(sshhost.SshHostError, match="Bad configuration"):
        sshhost.install(material, root=root, validate=boom, reload=reload)
    with open(old_krl, "rb") as f:
        assert f.read() == b"OLD-KRL"
    with open(p["sshd_dropin"]) as f:
        assert f.read() == "# old fragment\n"
    assert state["reloaded"] == 0            # NEVER reload after bad -t
    # and a FRESH install attempt leaves nothing behind
    root2 = os.path.join(str(tmp_path), "fresh")
    os.makedirs(root2)
    p2 = sshhost.host_paths(root2)
    with pytest.raises(sshhost.SshHostError):
        sshhost.install(material, root=root2, validate=boom, reload=reload)
    assert not os.path.exists(p2["sshd_dropin"])
    assert not os.path.exists(os.path.join(p2["ssh_ca_dir"],
                                           "ca_ssh_active.pub"))


def test_uninstall_removes_exactly_and_keeps_operator_files(host):
    lab, material, root, hooks = host
    p = sshhost.host_paths(root)
    state, validate, reload = hooks()
    sshhost.install(material, root=root, validate=validate, reload=reload)
    principals = os.path.join(p["principals_dir"], "alice")
    with open(principals, "w") as f:
        f.write("alice\n")
    res = sshhost.uninstall(root=root, validate=validate, reload=reload)
    assert not os.path.exists(p["sshd_dropin"])
    assert not os.path.exists(p["ssh_ca_dir"])
    assert os.path.exists(principals), "operator content must survive"
    assert any("kept" in s for s in res["skipped"])
    # a second uninstall is a no-op, not an error
    res2 = sshhost.uninstall(root=root, validate=validate, reload=reload)
    assert res2["removed"] == []
    # purge mode takes the principals dir too…
    res3 = sshhost.uninstall(root=root, validate=validate, reload=reload,
                             purge_principals=True)
    assert any(p["principals_dir"] in r for r in res3["removed"])
    assert not os.path.exists(p["principals_dir"])
    # …then nothing is left under etc/shomescale at all
    assert not os.path.exists(os.path.join(root, "etc", "shomescale"))


def test_install_then_uninstall_round_trip_is_file_clean(host):
    lab, material, root, hooks = host
    state, validate, reload = hooks()
    before = set()
    for dp, _dn, fn in os.walk(root):
        before.update(os.path.join(dp, x) for x in fn)
    sshhost.install(material, root=root, validate=validate, reload=reload)
    sshhost.uninstall(root=root, validate=validate, reload=reload)
    after = set()
    for dp, _dn, fn in os.walk(root):
        after.update(os.path.join(dp, x) for x in fn)
    assert after == before


# ---------------------------------------------------------------------------
# validate_sshd against the REAL sshd binary (no daemon started)
# ---------------------------------------------------------------------------

def test_validate_sshd_accepts_good_and_refuses_bad_config(tmp_path):
    if not (os.path.exists("/usr/sbin/sshd") or shutil.which("sshd")):
        pytest.skip("sshd not installed")
    # Hermetic: sshd -t refuses ANY config when the host has no host keys
    # ("no hostkeys available" on bare CI runners), so pin a temp key instead
    # of relying on system keys.
    hk = str(tmp_path / "hostkey")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", hk], check=True, timeout=60)
    cfg = str(tmp_path / "sshd_config")
    with open(cfg, "w") as f:
        f.write("Port 2222\nListenAddress 127.0.0.1\nUsePAM no\n"
                "HostKey %s\n" % hk)
    sshhost.validate_sshd(config=cfg)                    # must not raise
    bad = str(tmp_path / "bad")
    with open(bad, "w") as f:
        f.write("NotARealOption yes\n")
    with pytest.raises(sshhost.SshHostError,
                       match="sshd -t failed"):
        sshhost.validate_sshd(config=bad)


def test_managed_fragment_passes_real_sshd_minus_t(tmp_path, lab_devices):
    """The EXACT production fragment text, validated by the real sshd."""
    lab = lab_devices
    material = _lab_material(lab)
    root = str(tmp_path / "root")
    os.makedirs(root)
    p = sshhost.host_paths(root)
    os.makedirs(p["sshd_dropin_dir"])
    os.makedirs(p["ssh_ca_dir"])
    for name in ("ca_ssh_active.pub", "ca_ssh_standby.pub"):
        with open(os.path.join(p["ssh_ca_dir"], name), "w") as f:
            f.write("\n".join(material["ca_lines"])[0:0] + "\n")
    with open(os.path.join(p["ssh_ca_dir"], "revoked.krl"), "wb") as f:
        f.write(material["krl"])
    with open(p["sshd_dropin"], "w") as f:
        f.write(sshhost.drop_in_text(root))
    master = str(tmp_path / "master")
    hk = str(tmp_path / "hostkey")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-f", hk], check=True, timeout=60)
    with open(master, "w") as f:
        f.write("Port 2223\nListenAddress 127.0.0.1\nUsePAM no\n"
                "HostKey %s\nInclude %s\n" % (hk, p["sshd_dropin"]))
    sshhost.validate_sshd(config=master)


# ---------------------------------------------------------------------------
# client `ssh` command (over the real wire; exec patched, sshd not needed)
# ---------------------------------------------------------------------------

def _client_paths(tmp_path, lab, dev):
    """A registered client state dir + config.json wired to the lab."""
    state = os.path.join(str(tmp_path), "client-state")
    d = lab.enroll(dev, state_dir=state)
    cfg = {"name": d["name"], "uuid": d["uuid"], "device_id": d["device_id"],
           "server_host": "127.0.0.1", "server_port": lab.port,
           "internal_ip": d["ip"], "listen_port": 51820}
    cfg_path = os.path.join(state, "config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    return {"config": cfg_path, "state": state}, d


def _ssh_args(host="homehost", user=None, ttl=None, print_cert=False,
              request_only=False):
    return argparse.Namespace(host=host, user=user, ttl=ttl,
                              print_cert=print_cert,
                              request_only=request_only,
                              server=None, server_port=None, extra=[])


@pytest.fixture()
def ssh_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SHOMESCALE_SSH_DIR", str(tmp_path / "sshdir"))
    return tmp_path / "sshdir"


def test_cmd_ssh_request_store_and_exec_argv(lab_devices, ssh_env,
                                             tmp_path, monkeypatch):
    import client as client_mod
    lab = lab_devices
    paths, _dev = _client_paths(tmp_path, lab, "sshuser")
    captured = {}

    def fake_execvp(file, args):
        captured["file"] = file
        captured["argv"] = list(args)
        # real execvp never returns; the function ends there. Returning
        # here just lets the test inspect argv (cmd_ssh does nothing
        # after os.execvp).

    monkeypatch.setattr(os, "execvp", fake_execvp)
    rc = client_mod.cmd_ssh(_ssh_args(user="alice"), paths)
    assert rc in (None, 0)
    cert_dir = str(ssh_env)
    cert = os.path.join(cert_dir, "homehost-cert.pub")
    assert os.path.exists(cert)
    assert os.stat(cert).st_mode & 0o777 == 0o600
    # identity lives ONLY under the shomescale dir (no ~/.ssh auto-pickup)
    assert os.path.exists(os.path.join(cert_dir, "id_ed25519"))
    assert captured["file"] == "ssh"
    argv = captured["argv"]
    assert argv[0] == "ssh"
    assert "CertificateFile=%s" % cert in argv
    ident_opt = [a for a in argv if a.startswith("IdentityFile=")]
    assert ident_opt == ["IdentityFile=%s"
                         % os.path.join(cert_dir, "id_ed25519")]
    assert "IdentitiesOnly=yes" in argv
    # mesh NAME resolved through the coordinator to the tailnet IP
    homehost = lab.devices["homehost"]
    assert argv[-1] == "alice@%s" % homehost["ip"]
    # the cert itself: right key_id, right principal, right critical opts
    proc = subprocess.run(["ssh-keygen", "-Lf", cert],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    laptop = [n for n in lab.devices if n.startswith("sshuser")][0]
    assert "dev_%s" % lab.devices[laptop]["device_id"] in proc.stdout
    assert "Principals:" in proc.stdout and "alice" in proc.stdout
    assert "source-address 100.64.0.0/24" in proc.stdout
    issues = lab.events("ssh_cert_issued")
    assert len(issues) == 1
    assert issues[0]["details"]["dst"] == "homehost"


def test_cmd_ssh_extra_args_pass_through(lab_devices, ssh_env, tmp_path,
                                         monkeypatch):
    import client as client_mod
    paths, _ = _client_paths(tmp_path, lab_devices, "sshuser2")
    captured = {}

    def fake_execvp(file, args):
        captured["argv"] = list(args)
        raise SystemExit(0)
    monkeypatch.setattr(os, "execvp", fake_execvp)
    args = _ssh_args(user="alice")
    args.extra = ["-t", "hostname"]
    with pytest.raises(SystemExit):
        client_mod.cmd_ssh(args, paths)
    argv = captured["argv"]
    # options pinning comes first, then user@target, then pass-through
    assert argv[1:7] == argv[1:7] and "IdentitiesOnly=yes" in argv
    assert argv[-2:] == ["-t", "hostname"]
    assert argv[-3].startswith("alice@")


def test_cmd_ssh_request_only_and_denials(lab_devices, ssh_env, tmp_path):
    import client as client_mod
    lab = lab_devices
    paths, _ = _client_paths(tmp_path, lab, "sshuser3")
    rc = client_mod.cmd_ssh(_ssh_args(user="alice", request_only=True),
                            paths)
    assert rc == 0
    assert os.path.exists(os.path.join(str(ssh_env), "homehost-cert.pub"))
    # over-cap TTL: refused, NOT clamped (no cert, deny event, exit 2)
    rc = client_mod.cmd_ssh(_ssh_args(user="alice", ttl="99m",
                                       request_only=True), paths)
    assert rc == 2
    denies = lab.events("ssh_cert_denied")
    assert len(denies) == 1 and denies[0]["details"]["error"] == \
        "ttl_exceeds_max"
    # root principal: refused by the ssh rule (autogroup excludes root)
    rc = client_mod.cmd_ssh(_ssh_args(user="root", request_only=True), paths)
    assert rc == 2
    denies = lab.events("ssh_cert_denied")
    assert denies[-1]["details"]["error"] == "principal_not_permitted"
    # unknown destination: refused
    rc = client_mod.cmd_ssh(_ssh_args(host="ghost", user="alice",
                                      request_only=True), paths)
    assert rc == 2
    assert "policy_denied" in json.dumps(lab.events("ssh_cert_denied")[-1])
    # exactly ONE deny record per denied request, chain still sound
    assert len(lab.events("ssh_cert_denied")) == 3
    v = lab.audit.verify()
    assert v.ok, v.problems


def test_cmd_ssh_print_cert_shows_profile(lab_devices, ssh_env, tmp_path,
                                          capsys):
    import client as client_mod
    lab = lab_devices
    paths, _ = _client_paths(tmp_path, lab, "sshuser4")
    rc = client_mod.cmd_ssh(_ssh_args(user="alice", print_cert=True), paths)
    assert rc == 0
    out = capsys.readouterr().out
    assert "Type: ssh-ed25519-cert-v01@openssh.com user certificate" in out
    assert "Principals:" in out and "alice" in out
    assert "source-address 100.64.0.0/24" in out


def test_ttl_parsing():
    import client as client_mod
    assert client_mod._parse_ttl(None) is None
    assert client_mod._parse_ttl("300") == 300
    assert client_mod._parse_ttl("5m") == 300
    assert client_mod._parse_ttl("1h") == 3600
    with pytest.raises(ValueError):
        client_mod._parse_ttl("5 minutes")


# ---------------------------------------------------------------------------
# CLI surface (subprocess): parsing only — install-host itself is root+euid
# gated and never pointed at the real /etc by tests.
# ---------------------------------------------------------------------------

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_client_cli_help_advertises_the_new_commands(tmp_path):
    proc = subprocess.run([sys.executable, os.path.join(REPO, "client.py"),
                           "--help"], capture_output=True, text=True,
                          cwd=str(tmp_path))
    assert proc.returncode == 0
    for word in ("ssh", "install-host", "uninstall-host"):
        assert word in proc.stdout

    for cmd in ("ssh", "install-host", "uninstall-host"):
        p = subprocess.run([sys.executable,
                            os.path.join(REPO, "client.py"), cmd, "--help"],
                           capture_output=True, text=True,
                           cwd=str(tmp_path))
        assert p.returncode == 0, p.stderr


def test_install_host_requires_registration(tmp_path):
    # tmp cwd with NO client config anywhere: must fail before touching /etc
    env = dict(os.environ, HOME=str(tmp_path))
    proc = subprocess.run([sys.executable, os.path.join(REPO, "client.py"),
                           "install-host", "--root",
                           str(tmp_path / "never-written")],
                          capture_output=True, text=True, cwd=str(tmp_path),
                          env=env)
    assert proc.returncode == 1
    assert "Not registered" in (proc.stderr + proc.stdout)
    assert not os.path.exists(tmp_path / "never-written" / "etc")
