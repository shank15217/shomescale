"""P9 acceptance: packaging, service lifecycle, upgrade, restore.

Covers the card's executable L1 lines that do not need a container/TPM
lab (see docs/PACKAGING.md for the container + swtpm matrix that stays
aspirational on this runner):

* DEP-01 class fault injection: 100x SIGKILL mid-write -> parseable state
  or clean fallback to a rotated backup.
* rotating backups <= 5 generations; recover-from-backup.
* --encrypt-state refusal without TPM 2.0 (non-zero, actionable, state
  untouched).
* --ephemeral: memory-only identity, nothing on disk.
* state export schema: no private key material without --with-key.
* state import with a live duplicate uuid: rotate + audit, never a clone;
  rotate-then-adopt keeps the pre-import state in the backup chain.
* update: --dry-run changes nothing; interrupted update restores the
  snapshot and the previous version still runs; downgrade guard refuses
  targets that cannot run `update`.
* G7 static gate over the three QA-L DEP write sites.
* uninstall-dns: resolver revert invoked first, idempotent, never fatal.
* deb build (dpkg-deb available on this runner).
"""

import inspect
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tarfile
import time

import pytest

import client as client_mod
import shomescale_lifecycle as life
import shomescale_state as st

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """State dir + install root sandboxed per test; ephemeral off."""
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("SHOMESCALE_STATE_DIR", str(state))
    monkeypatch.setenv("SHOMESCALE_INSTALL_ROOT", str(tmp_path / "opt"))
    monkeypatch.setenv("SHOMESCALE_UPDATE_DIR", str(tmp_path / "dist"))
    monkeypatch.delenv("SHOMESCALE_ALLOW_DOWNGRADE", raising=False)
    st.set_ephemeral(False)
    yield {"state": state}
    st.set_ephemeral(False)


def sp():
    return st.state_path()


# ---------------------------------------------------------------------------
# atomic writes + rotation + fallback
# ---------------------------------------------------------------------------

class TestAtomicWrites:
    def test_write_read_roundtrip_and_mode(self):
        st.write_json_atomic(sp(), {"a": 1})
        assert st.read_json(sp()) == {"a": 1}
        assert (os.stat(sp()).st_mode & 0o777) == 0o600

    def test_rotation_keeps_at_most_five_backups(self):
        for i in range(8):
            st.write_json_atomic(sp(), {"gen": i})
        assert st.read_json(sp())["gen"] == 7
        backups = st.backup_paths(sp())
        assert len(backups) == st.MAX_BACKUPS == 5
        # newest backup is the previous generation
        with open(backups[0]) as f:
            assert json.load(f)["gen"] == 6

    def test_corrupt_live_falls_back_to_backup(self):
        st.write_json_atomic(sp(), {"gen": "older"})
        st.write_json_atomic(sp(), {"gen": "good"})
        with open(sp(), "w") as f:      # test fixture damage, not prod path
            f.write('{"gen": "torn')
        obj, recovered = st.read_json_with_fallback(sp())
        assert obj == {"gen": "older"}      # .bak1 = generation before live
        assert recovered and recovered.endswith(".bak1")

    def test_no_tmp_litter_after_success(self):
        st.write_json_atomic(sp(), {"x": 1})
        leftovers = [n for n in os.listdir(st.state_dir())
                     if n.startswith(".tmp-")]
        assert leftovers == []

    @pytest.mark.parametrize("iteration", range(100))
    def test_kill9_mid_write_never_leaves_unparseable_world(
            self, iteration, tmp_path):
        """DEP-01: SIGKILL during a state write -> parseable state OR a
        clean fallback into the rotated backup chain. 100 iterations.

        A baseline identity is on disk first (like a real enrolment), so
        the host always has an authoritative generation to fall back to.
        """
        st.write_json_atomic(sp(), {"iter": -1, "uuid": "baseline"})
        victim = tmp_path / "victim.py"
        victim.write_text(
            "import sys, os\n"
            f"sys.path.insert(0, {REPO!r})\n"
            "import shomescale_state as st\n"
            f"st.write_json_atomic(sys.argv[1], "
            "{ 'iter': %d, 'payload': 'x' * 65536})\n" % iteration
        )
        proc = subprocess.Popen([sys.executable, str(victim), sp()],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        # kill at a random point inside the write window
        time.sleep(random.uniform(0.0005, 0.02))
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)

        # The live file must never exist in a torn-but-adopted state:
        # either it parses, or fallback finds an intact generation.
        obj, recovered = st.read_json_with_fallback(sp())
        assert obj is not None, "no parseable state or backup after SIGKILL"
        assert obj["iter"] in (-1, iteration)
        if os.path.exists(sp()):
            try:
                with open(sp()) as f:
                    json.load(f)
                assert recovered is None
            except ValueError:
                assert recovered is not None
        # clean any tmp litter left by the victim so rotation still works
        for n in os.listdir(st.state_dir()):
            if n.startswith(".tmp-"):
                os.remove(os.path.join(st.state_dir(), n))

    def test_daemon_and_cli_writers_use_the_atomic_engine(self):
        """G7 static gate over the QA-L DEP-01 sites (incl. the train's
        client_daemon._save_config, added after P9 branched)."""
        import client_daemon
        src = (inspect.getsource(client_mod._save_config)
               + inspect.getsource(client_daemon._save_config)
               + inspect.getsource(client_daemon._persist_config)
               + inspect.getsource(client_daemon.handle_revocation)
               + inspect.getsource(client_daemon.run))
        assert 'open(config_file, "w")' not in src
        assert 'open(path, "w")' not in src
        assert "write_json_atomic" in src


# ---------------------------------------------------------------------------
# ephemeral + TPM refusal
# ---------------------------------------------------------------------------

class TestEphemeralAndTpm:
    def test_ephemeral_writes_never_touch_disk(self):
        st.set_ephemeral(True)
        try:
            st.write_json_atomic(sp(), {"uuid": "ghost"})
            assert not os.path.exists(sp())
            assert st.read_json(sp()) == {"uuid": "ghost"}
        finally:
            st.set_ephemeral(False)
        assert not os.path.exists(sp())

    def test_encrypt_state_refuses_without_tpm_and_touches_nothing(self,
                                                                   monkeypatch):
        monkeypatch.setattr(st, "tpm_available", lambda: False)
        st.write_json_atomic(sp(), {"uuid": "keepme"})
        before = open(sp()).read()
        with pytest.raises(st.TpmSealError) as ei:
            st.assert_encrypt_state_allowed(True)
        msg = str(ei.value).lower()
        assert "tpm" in msg and ("tpm2-tools" in msg or "install" in msg)
        with pytest.raises(st.TpmSealError):
            st.write_state(sp(), {"uuid": "replace-me"}, encrypt=True)
        assert open(sp()).read() == before          # state not corrupted
        assert not os.path.exists(sp() + ".enc")

    def test_cli_register_encrypt_state_exits_nonzero(self, tmp_path,
                                                      monkeypatch):
        monkeypatch.setattr(st, "tpm_available", lambda: False)
        argv = ["shomescale", "register", "--server", "127.0.0.1",
                "--name", "n", "--encrypt-state"]
        monkeypatch.setattr(sys, "argv", argv)
        with pytest.raises(SystemExit) as ei:
            client_mod.main()
        assert ei.value.code == 2
        # refusal happened BEFORE any state file was created
        assert not os.path.exists(sp())

    @pytest.mark.skipif(not st.tpm_available(),
                        reason="no TPM 2.0 + tpm2-tools on this runner; "
                               "swtpm cross-host unseal matrix is aspirational")
    def test_sealed_state_copied_between_hosts_fails_to_unseal(self):
        env = st.seal_state_bytes(b"identity")
        with pytest.raises(st.TpmSealError):
            # second "host" = same bytes, foreign TPM: cannot decrypt
            with open(sp() + ".enc", "w") as f:
                json.dump(env, f)
            st.unseal_state_bytes(json.load(open(sp() + ".enc")))


# ---------------------------------------------------------------------------
# export / import
# ---------------------------------------------------------------------------

LIVE = {"uuid": "u-1", "name": "alpha", "pubkey": "pub", "privkey": "PRIV",
        "admin_secret": "SEC", "internal_ip": "100.64.0.5"}


class TestExportImport:
    def _seed(self, cfg=LIVE):
        st.write_json_atomic(sp(), dict(cfg))
        return sp()

    def test_export_without_key_contains_no_private_material(self):
        self._seed()
        env = life.export_state(sp(), with_key=False)
        life.assert_no_private_material(env)
        blob = json.dumps(env)
        assert "PRIV" not in blob and "SEC" not in blob
        assert env["state"]["uuid"] == "u-1"

    def test_export_with_key_carries_the_private_key(self):
        self._seed()
        env = life.export_state(sp(), with_key=True)
        assert env["private"]["privkey"] == "PRIV"
        with pytest.raises(AssertionError):
            life.assert_no_private_material(env)

    def test_import_live_duplicate_rotates_and_audits(self):
        cfg = self._seed()
        # live daemon: pid file with OUR pid = "running" for detection
        with open(os.path.join(st.state_dir(), "client.pid"), "w") as f:
            f.write(str(os.getpid()))
        env = life.export_state(cfg, with_key=True)
        result = life.import_state(cfg, env, live_running=True)
        assert result["rotated_identity"] is True
        adopted = st.read_json(cfg)
        assert adopted["uuid"] != "u-1"           # never a silent clone
        assert adopted["privkey"] != "PRIV"       # fresh keypair
        events = [e["event"] for e in life.read_audit()]
        assert "identity_rotation_duplicate" in events
        # rotate-then-adopt: the PRE-import state survived in .bak1
        with open(cfg + ".bak1") as f:
            assert json.load(f)["uuid"] == "u-1"

    def test_import_offline_adopts_without_rotation(self):
        cfg = self._seed()
        env = life.export_state(cfg, with_key=True)
        result = life.import_state(cfg, env, live_running=False)
        assert result["rotated_identity"] is False
        assert st.read_json(cfg)["uuid"] == "u-1"

    def test_import_rejects_non_envelope(self):
        with pytest.raises(SystemExit):
            life.import_state(sp(), {"nope": True})


# ---------------------------------------------------------------------------
# wait
# ---------------------------------------------------------------------------

class TestWait:
    def test_wait_online_true_when_tunnel_comes_up(self, monkeypatch):
        st.write_json_atomic(sp(), {"uuid": "u", "name": "a"})
        import client_wireguard
        t0 = time.monotonic()
        monkeypatch.setattr(client_wireguard, "is_up",
                            lambda *a: time.monotonic() - t0 > 0.3)
        assert life.wait_online(timeout=2.0, interval=0.05,
                                config_path=sp()) is True

    def test_wait_times_out_not_registered(self, monkeypatch):
        import client_wireguard
        monkeypatch.setattr(client_wireguard, "is_up", lambda *a: True)
        assert life.wait_online(timeout=0.3, interval=0.05,
                                config_path=sp()) is False


# ---------------------------------------------------------------------------
# update
# ---------------------------------------------------------------------------

def make_artifact(dist: str, ver: str, marker: str = "v") -> str:
    os.makedirs(dist, exist_ok=True)
    name = f"shomescale-{ver}"
    src = os.path.join(dist, name)
    os.makedirs(src, exist_ok=True)
    with open(os.path.join(src, "shared.py"), "w") as f:
        f.write(f'VERSION = "{ver}"\n'
                f'UPDATE_MIN_VERSION = "{shared_min()}"\n')
    with open(os.path.join(src, "RELEASE"), "w") as f:
        f.write(marker)
    path = os.path.join(dist, f"{name}.tgz")
    with tarfile.open(path, "w:gz") as tf:
        tf.add(src, arcname=name)
    shutil.rmtree(src)
    return path


def shared_min() -> str:
    import shared
    return shared.UPDATE_MIN_VERSION


def seed_install(ver: str) -> None:
    root = life.install_root()
    d = os.path.join(root, f"shomescale-{ver}")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "RELEASE"), "w") as f:
        f.write(f"active-{ver}")
    os.symlink(d, os.path.join(root, "active"))


class TestUpdate:
    def test_dry_run_changes_nothing(self):
        seed_install("0.1.0")
        art = make_artifact(os.environ["SHOMESCALE_UPDATE_DIR"], "0.2.0")
        st.write_json_atomic(sp(), {"uuid": "u-1"})
        before_state = open(sp()).read()
        before_root = sorted(os.listdir(life.install_root()))
        rc = life.run_update(artifact=art, dry_run=True)
        assert rc == 0
        assert open(sp()).read() == before_state
        assert sorted(os.listdir(life.install_root())) == before_root
        assert life.active_version() == "0.1.0"
        assert not os.path.exists(life.marker_path()) or \
            life._marker_load()["status"] != "running"

    def test_applied_update_flips_active_and_snapshots(self):
        seed_install("0.1.0")
        art = make_artifact(os.environ["SHOMESCALE_UPDATE_DIR"], "0.2.0")
        st.write_json_atomic(sp(), {"uuid": "u-1"})
        assert life.run_update(artifact=art, assume_yes=True) == 0
        assert life.active_version() == "0.2.0"
        assert open(os.path.join(life.install_root(), "active",
                                 "RELEASE")).read() == "v"
        marker = life._marker_load()
        assert marker["status"] == "ok"
        snap = marker["snapshot"]
        with open(os.path.join(snap, "state.json")) as f:
            assert json.load(f)["uuid"] == "u-1"

    def test_interrupted_update_restores_previous_running_version(self,
                                                                  tmp_path):
        seed_install("0.1.0")
        art = make_artifact(os.environ["SHOMESCALE_UPDATE_DIR"], "0.2.0")
        st.write_json_atomic(sp(), {"uuid": "pre-update-identity"})
        env = {**os.environ,
               "SHOMESCALE_UPDATE_HOOK": "pause-after-swap",
               "PYTHONPATH": REPO}
        victim = tmp_path / "upd.py"
        victim.write_text(
            "import sys\n"
            f"sys.path.insert(0, {REPO!r})\n"
            "import shomescale_lifecycle as life\n"
            f"life.run_update(artifact={art!r}, assume_yes=True)\n"
        )
        proc = subprocess.Popen([sys.executable, str(victim)],
                                stdout=subprocess.PIPE, env=env, text=True)
        line = proc.stdout.readline()        # wait for post-swap hook
        assert "hook:paused" in line
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        # mid-crash: marker says running (interrupted update on record)
        assert life._marker_load()["status"] == "running"

        # next update invocation recovers first
        rc = life.run_update(recover=True)
        assert rc == 0
        assert life.active_version() == "0.1.0"
        rel = open(os.path.join(life.install_root(), "active",
                                "RELEASE")).read()
        assert rel == "active-0.1.0"           # previous version runs again
        assert not os.path.isdir(os.path.join(life.install_root(),
                                              "shomescale-0.2.0"))
        with open(sp()) as f:
            assert json.load(f)["uuid"] == "pre-update-identity"
        assert life._marker_load()["status"] in ("recovered", "ok")

    def test_downgrade_guard_refuses_target_without_update_capability(self):
        seed_install("0.2.0")
        dist = os.environ["SHOMESCALE_UPDATE_DIR"]
        # a pre-P9 release: version below UPDATE_MIN_VERSION and no marker
        src = os.path.join(dist, "shomescale-0.0.9")
        os.makedirs(src, exist_ok=True)
        with open(os.path.join(src, "shared.py"), "w") as f:
            f.write('VERSION = "0.0.9"\n')     # no UPDATE_MIN_VERSION
        art = os.path.join(dist, "shomescale-0.0.9.tgz")
        with tarfile.open(art, "w:gz") as tf:
            tf.add(src, arcname="shomescale-0.0.9")
        assert life.run_update(artifact=art, assume_yes=True) == 3
        assert life.active_version() == "0.2.0"

    def test_downgrade_guard_blocks_plain_downgrade_allows_override(self):
        seed_install("0.2.0")
        art = make_artifact(os.environ["SHOMESCALE_UPDATE_DIR"], "0.1.0")
        assert life.run_update(artifact=art, assume_yes=True) == 3
        os.environ["SHOMESCALE_ALLOW_DOWNGRADE"] = "1"
        try:
            assert life.run_update(artifact=art, assume_yes=True) == 0
        finally:
            os.environ.pop("SHOMESCALE_ALLOW_DOWNGRADE", None)


# ---------------------------------------------------------------------------
# uninstall-dns + deb build
# ---------------------------------------------------------------------------

class TestUninstallAndDeb:
    def test_uninstall_calls_dns_revert_first_and_never_fails(self,
                                                              monkeypatch):
        import client_dns
        calls = []
        monkeypatch.setattr(client_dns, "clean_dns",
                            lambda: calls.append("revert"))
        assert life.uninstall_dns() == 0
        assert calls == ["revert"]
        monkeypatch.setattr(client_dns, "clean_dns",
                            lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        assert life.uninstall_dns() == 0        # must not block a purge

    @pytest.mark.skipif(shutil.which("dpkg-deb") is None,
                        reason="dpkg-deb not available")
    def test_deb_builds_and_contains_units_and_scripts(self, tmp_path):
        out = tmp_path / "dist"
        r = subprocess.run(["bash", os.path.join(REPO, "packaging",
                                                 "build_packages.sh"),
                            str(out)],
                           capture_output=True, text=True, cwd=REPO)
        assert r.returncode == 0, r.stderr
        debs = list(out.glob("shomescale_*_all.deb"))
        assert debs, r.stdout
        listing = subprocess.run(["dpkg-deb", "--contents", str(debs[0])],
                                 capture_output=True, text=True).stdout
        for want in ("./usr/bin/shomescale", "./usr/bin/shomescaled",
                     "./usr/lib/systemd/system/shomescaled.service",
                     "./usr/lib/systemd/system/shomescale-online.target",
                     "./usr/lib/shomescale/shomescale_state.py",
                     "./etc/default/shomescaled"):
            assert want in listing, f"{want} missing from deb"
        info = subprocess.run(["dpkg-deb", "--info", str(debs[0])],
                              capture_output=True, text=True)
        assert info.returncode == 0
        # prerm must exist and run the DNS revert (worst-failure guard)
        ctrl_dir = tmp_path / "ctrl"
        r2 = subprocess.run(["dpkg-deb", "-e", str(debs[0]), str(ctrl_dir)],
                            capture_output=True, text=True)
        assert r2.returncode == 0, r2.stderr
        prerm = (ctrl_dir / "prerm").read_text()
        assert "uninstall-dns" in prerm
