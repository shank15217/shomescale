"""QA-L: deployment / state / upgrade lifecycle acceptance (matrix §3.10,
rows DEP-01..09). Red-first for P9 (gate G7); card t_e286f68a.

Rows flip PASS only via CI once P9 lands the features; xfail markers are
strict so an implementation that fixes a row turns CI red until QA removes
the marker (matrix §0 red-first rule).

Tiers on the CI runner (no container runtime; F7 probe loud-skips):
  * DEP-01  chaos        — 100x SIGKILL into the REAL writer, runs here.
  * DEP-04a L0           — --encrypt-state refusal on a TPM-less runner
                           (runner verified TPM-less 2026-12-21: no
                           /dev/tpm*, no swtpm).
  * DEP-05/07/08/09 L0   — CLI/store/version/metrics contracts, run here.
  * DEP-02/03/04b/06     — container tier, LOUD-SKIP BLOCKED-FX; the
                           operator-executable procedure is
                           RUNBOOK-qa-l-deployment-p3.md (same assertions).

Contract decisions owned by QA-L (P9/P7 implementers: match these — see
card comment on t_e286f68a):
  * Atomic state writes: the live state file is replaced only via
    os.replace; rotated backups are files named {state}.bak* next to the
    state file, keeping at most 5 generations.
  * CLI: `client.py state export|import --config PATH --out/--in PATH
    [--with-key]`; `client.py status --json --config PATH`;
    `client.py metrics print`; `client.py register ... --encrypt-state`.
  * TCP actions: `get_version` -> {status:ok, version, build};
    `state_import` on a uuid that matches a live node performs
    rotate-then-adopt + audit event and NEVER yields two live peers with
    the same uuid; `get_status` gains key `duplicate_identities` (list).
  * metrics: strict Prometheus text; counter `shomescale_drops_total`
    carries labels path and reason; reason taxonomy is CLOSED:
    acl|multicast|fragment|too_short|unknown_protocol|error (R3 §4.10).
  * Data-plane hook for the paired drop test: module `client_datapath`
    with handle_packet(data: bytes) -> "dropped:<reason>" | "forwarded",
    metrics_snapshot() -> dict {f'shomescale_drops_total|path|reason':
    int, ...}, and test_packet(kind) -> bytes for kind in the taxonomy
    plus "good" (representative injectable packets). The `error` reason
    is an internal path with no injectable packet; its taxonomy
    membership is asserted from the metrics text only.
"""

import glob
import inspect
import json
import multiprocessing
import os
import re
import shutil
import signal
import subprocess
import sys
import time

import pytest

from tests.acceptance.fixtures import f_containers, f_faults

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                         "..", ".."))
CLIENT = os.path.join(REPO_ROOT, "client.py")

RUNTIME = f_containers.probe_runtime(timeout=5)
needs_runtime = pytest.mark.skipif(
    RUNTIME is None,
    reason="BLOCKED-FX (matrix 2/F7): no container runtime on this runner; "
           "operator procedure: RUNBOOK-qa-l-deployment-p3.md")

TAXONOMY = ("acl", "multicast", "fragment", "too_short",
            "unknown_protocol", "error")


def _cli(*args, timeout=90):
    return subprocess.run([sys.executable, CLIENT, *args],
                          capture_output=True, text=True,
                          timeout=timeout, cwd=REPO_ROOT)


def _tpm_present():
    return os.path.exists("/dev/tpm0") or shutil.which("swtpm") is not None


# ---------------------------------------------------------------------------
# DEP-01 / G7 — fault injection into the real state writer (chaos, F6)
# ---------------------------------------------------------------------------

SAVE_PAYLOAD = {
    "name": "kill-test", "uuid": "u" * 24, "privkey": "a" * 44,
    "peers": [{"pubkey": "p%03d" % i, "ip": "100.64.%d.%d"
               % (i // 250, i % 250)} for i in range(400)],
}
SEED_DOC = {"name": "kill-test", "gen": "pre-crash"}


def _child_paced_save(path, payload):
    """Slow-disk fault injection: real client._save_config runs, but the
    underlying write stream is paced so a mid-write SIGKILL can land."""
    import time as _time
    import json as _json
    import client

    def paced_dump(obj, fp, **kw):
        s = _json.dumps(obj, **kw)
        for off in range(0, len(s), 512):
            fp.write(s[off:off + 512])
            fp.flush()
            _time.sleep(0.0005)

    _json.dump = paced_dump          # client looks this up at call time
    client._save_config(path, payload)
    os._exit(0)


def _kill_during_save(path, payload, blob_len, kill_frac=0.5, deadline=10.0):
    """Seed `path` with a valid state, run the real writer, SIGKILL once the
    live file grows past kill_frac of the new blob (F6 torn_write loop
    pattern from fixtures/f_faults.py)."""
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "w") as f:
        json.dump(SEED_DOC, f)
    kill_at = max(1, int(blob_len * kill_frac))
    p = multiprocessing.Process(target=_child_paced_save,
                                args=(path, payload), daemon=True)
    t0 = time.monotonic()
    killed = False
    p.start()
    while p.is_alive():
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        if size >= kill_at:
            os.kill(p.pid, signal.SIGKILL)
            killed = True
            break
        if time.monotonic() - t0 > deadline:
            p.terminate()
            raise TimeoutError("paced writer exceeded %.0fs" % deadline)
        time.sleep(0.0005)
    p.join(timeout=2)
    return killed


@pytest.mark.chaos
@pytest.mark.acceptance(id="DEP-01")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-01/G7 RED: state writes are non-atomic on main — "
    "client.py _save_config open(path,'w') + json.dump straight to the live "
    "path, client_daemon.py:94-96 inline duplicate; a mid-write SIGKILL "
    "leaves unparseable state with no rotated backup to fall back to"))
def test_dep01_100x_sigkill_mid_state_write(tmp_path):
    import client

    # F6 harness self-check: the kill machinery really produces torn files.
    torn_path = str(tmp_path / "torn.bin")
    facts = f_faults.torn_write(torn_path, b"x" * 40000, kill_at=20000)
    assert facts["killed"] and 0 < facts["written_at_kill"] < facts["full_len"], \
        "F6 torn_write harness broken — fault injection would be meaningless"

    blob_len = len(json.dumps(SAVE_PAYLOAD, indent=2))
    path = str(tmp_path / "config.json")
    kills = violations = 0
    for _ in range(100):
        if not _kill_during_save(path, SAVE_PAYLOAD, blob_len):
            continue
        kills += 1
        try:
            loaded = client._load_config(path)
            parsed_ok = isinstance(loaded, dict)
        except Exception:
            parsed_ok = False
        backups = glob.glob(path + ".bak*")
        if not parsed_ok and not backups:
            violations += 1

    assert kills >= 30, \
        "fault injection ineffective: only %d/100 kills landed mid-write" % kills
    assert violations == 0, \
        ("%d/%d mid-write kills left the live state file unparseable with "
         "no fallback — os.replace atomicity contract violated"
         % (violations, kills))


@pytest.mark.acceptance(id="DEP-01")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-01/G7 gate RED: no os.replace on live state paths "
    "(client.py _save_config; client_daemon.py inline key-update write)"))
def test_dep01_g7_atomic_write_static_gate():
    import client
    src = inspect.getsource(client._save_config)
    assert "os.replace" in src, \
        "client._save_config must write a temp file then os.replace onto the " \
        "live path (G7)"
    daemon = open(os.path.join(REPO_ROOT, "client_daemon.py")).read()
    assert not re.search(r"open\(\s*config_file\s*,\s*[\"']w[\"']", daemon), \
        "client_daemon.py still writes state directly to the live path"


# ---------------------------------------------------------------------------
# DEP-02 / DEP-03 — container lifecycle (L1, F7; BLOCKED-FX without runtime)
# ---------------------------------------------------------------------------

@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DEP-02")
def test_dep02_install_start_wait_online_target():
    """install -> systemctl start shomescaled -> `shomescale wait` rc=0;
    shomescale-online.target reached. Measured duration is reported, upper
    bound 120 s (vendor 15 s is a reference-to-measure, matrix §0)."""
    from tests.acceptance.fixtures import f7_runner
    w = f7_runner.World("debian-13-resolved", "qal-dep02")
    w.start()
    try:
        t0 = time.monotonic()
        w.exec("systemctl start shomescaled")
        r = w.exec_rc("shomescale wait")
        elapsed = time.monotonic() - t0
        assert r.returncode == 0, "`shomescale wait` failed: %s" % r.stderr[-400:]
        print("DEP-02 measured bring-up: %.1fs" % elapsed)
        assert elapsed <= 120, "bring-up exceeded 120 s upper bound"
        r2 = w.exec_rc("systemctl is-active shomescale-online.target")
        assert "active" in (r2.stdout or "").strip(), \
            "shomescale-online.target not reached"
    finally:
        w.stop()


@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DEP-03")
def test_dep03_uninstall_restores_resolv_and_spares_foreign_dnsmasq():
    """Uninstall leaves /etc/resolv.conf byte-identical to pre-install AND
    a foreign dnsmasq-named process survives (resolver adapter must revert
    BEFORE file removal, R3 §7 P9)."""
    from tests.acceptance.fixtures import f7_runner
    w = f7_runner.World("debian-13-resolved", "qal-dep03")
    w.start()
    try:
        pre = w.sha256("/etc/resolv.conf")
        assert pre, "no resolv.conf in world"
        r = w.exec_rc(
            "bash -c 'exec -a dnsmasq sleep 600' </dev/null >/dev/null 2>&1 & "
            "echo $!")
        decoy = (r.stdout or "").strip()
        assert decoy.isdigit(), "could not seed foreign dnsmasq-argv decoy"
        w.exec("systemctl start shomescaled")
        w.exec_rc("shomescale wait", timeout=150)
        w.exec("systemctl stop shomescaled", check=False)
        w.exec("shomescale uninstall")
        post = w.sha256("/etc/resolv.conf")
        assert post == pre, \
            "uninstall changed /etc/resolv.conf bytes (%s != %s)" % (post, pre)
        assert w.pid_alive(decoy), \
            "uninstall killed the foreign dnsmasq process (adapter must " \
            "address its own dnsmasq by pidfile only)"
    finally:
        w.stop()


# ---------------------------------------------------------------------------
# DEP-04 — encrypted-state refusal without a TPM
# ---------------------------------------------------------------------------

@pytest.mark.skipif(_tpm_present(),
                    reason="runner exposes a TPM; DEP-04 no-TPM premise "
                           "not met here")
@pytest.mark.acceptance(id="DEP-04")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-04 RED: --encrypt-state is not a recognized option (P9); contract: "
    "no TPM => non-zero exit BEFORE network I/O, actionable tpm wording, "
    "state untouched. Runner verified TPM-less 2026-12-21"))
def test_dep04a_encrypt_state_refused_without_tpm(tmp_path):
    cfg = tmp_path / "config.json"
    r = _cli("register", "--encrypt-state",
             "--server", "127.0.0.1", "--server-port", "1",
             "--name", "tpmtest")
    assert r.returncode != 0, "--encrypt-state must fail without a TPM"
    assert re.search(r"\btpm\b", (r.stderr + r.stdout), re.I), \
        ("refusal message must name the TPM and be actionable "
         "(found neither); got: %s" % (r.stderr or r.stdout)[:300])
    assert not cfg.exists(), "state file was created despite refusal"


@pytest.mark.container
@pytest.mark.skipif(RUNTIME is None or shutil.which("swtpm") is None,
                    reason="BLOCKED-FX: swtpm two-container cross-host "
                           "unseal probe needs a runtime AND swtpm "
                           "(both verified absent on runner 2026-12-21); "
                           "operator procedure: RUNBOOK §DEP-04")
@pytest.mark.acceptance(id="DEP-04")
def test_dep04b_swtpm_cross_host_unseal_refusal():
    """L2 operator probe (runbook §DEP-04): two containers, each with its
    own emulated TPM via swtpm chardev; a state blob sealed under host A's
    TPM MUST refuse to unseal on host B (non-zero exit, sealed blob
    untouched). Kept as a loud skip on runners without swtpm — never faked."""
    pytest.fail("swtpm + runtime became available but this probe body is "
                "operator-run per RUNBOOK §DEP-04; implement it here before "
                "claiming DEP-04b green")


# ---------------------------------------------------------------------------
# DEP-05 — state export schema + rotate-then-adopt import + duplicate flag
# ---------------------------------------------------------------------------

SEED_CLIENT_CONFIG = {
    "name": "node-a", "uuid": "uuid-node-a",
    "privkey": "TESTPRIVKEY-DO-NOT-LEAK", "pubkey": "PUBKEY-A",
    "key_generation": 3, "internal_ip": "100.64.0.5",
}
TEST_KEY_VALUE = SEED_CLIENT_CONFIG["privkey"]


def _walk_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _walk_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_keys(v)


@pytest.mark.acceptance(id="DEP-05")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-05 RED: `state export` does not exist on main (P9); contract: "
    "export JSON without --with-key must contain NO key-material field at "
    "any depth; with --with-key the privkey must be present"))
def test_dep05a_state_export_key_hygiene(tmp_path):
    cfg, out = tmp_path / "config.json", tmp_path / "export.json"
    cfg.write_text(json.dumps(SEED_CLIENT_CONFIG))
    r = _cli("state", "export", "--config", str(cfg), "--out", str(out))
    assert r.returncode == 0, "export failed: %s" % r.stderr[:300]
    leaked = {k for k in _walk_keys(json.loads(out.read_text()))
              if k.lower() in ("privkey", "private_key", "privatekey")}
    assert not leaked, "export without --with-key leaked key field(s): %s" % leaked
    assert TEST_KEY_VALUE not in out.read_text(), "raw key value leaked"

    out2 = tmp_path / "export2.json"
    r2 = _cli("state", "export", "--config", str(cfg), "--out", str(out2),
              "--with-key")
    assert r2.returncode == 0, "export --with-key failed: %s" % r2.stderr[:300]
    assert TEST_KEY_VALUE in out2.read_text(), \
        "--with-key must actually include the private key"


@pytest.mark.acceptance(id="DEP-05")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-05 RED: no state_import path on main (P9); contract: importing a "
    "document whose uuid matches a LIVE node performs rotate-then-adopt + "
    "audit event, never a silent clone; get_status.duplicate_identities "
    "stays empty and is always present as a key"))
def test_dep05b_import_live_uuid_rotates_then_adopt_never_clones(tmp_path):
    import socket
    from tests.acceptance.fixtures import f_store
    from tests.test_integration import start_server
    from shomescale_protocol import send_json, recv_json

    store = f_store.build_store(tmp_path)
    srv, port, thread = start_server(store)

    def call(req):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            send_json(s, req)
            return recv_json(s)
        finally:
            s.close()

    try:
        reg = call({"action": "register", "name": "uuid-node-a",
                    "pubkey": "", "port": 51820})
        assert reg["status"] == "ok", reg
        uuid = reg["uuid"]

        imp = call({"action": "state_import",
                    "state": {"schema_version": 1,
                              "config": {"uuid": uuid, "name": "uuid-node-a",
                                         "pubkey": "IMPORTED-PUB",
                                         "key_generation": 99}}})
        assert imp.get("status") == "ok", \
            "state_import of a live uuid must be accepted via " \
            "rotate-then-adopt, not rejected/cloned: %s" % imp
        assert imp.get("rotated") is True, "import must report rotation"
        assert imp.get("audit"), "import must emit an audit event id"

        peers = call({"action": "get_peers", "pubkey": reg["pubkey"]})
        matching = [p for p in peers.get("peers", [])
                    if p.get("uuid") == uuid]
        assert len(matching) == 1, \
            "live-uuid import must never create duplicate uuid entries " \
            "(found %d)" % len(matching)
        status = call({"action": "get_status"})
        assert "duplicate_identities" in status, \
            "get_status must expose duplicate_identities (R3 §4.13)"
        assert status["duplicate_identities"] == [], \
            "rotate-then-adopt left flagged duplicates: %s" % \
            status["duplicate_identities"]
    finally:
        srv.close()
        thread.join(timeout=5)


# ---------------------------------------------------------------------------
# DEP-06 — update lifecycle (L1, F7; BLOCKED-FX without runtime)
# ---------------------------------------------------------------------------

@pytest.mark.container
@needs_runtime
@pytest.mark.acceptance(id="DEP-06")
def test_dep06_update_dryrun_noop_interrupt_restore_downgrade_guard():
    """L2 (runbook §DEP-06): (1) `update --dry-run` mutates nothing
    (binaries + state hashes identical, old version still active);
    (2) SIGKILL mid-update restores the snapshot and the OLD version
    still runs; (3) downgrade to a build without the `update` subcommand
    is refused with a non-zero exit."""
    from tests.acceptance.fixtures import f7_runner
    w = f7_runner.World("debian-13-resolved", "qal-dep06")
    w.start()
    try:
        before = w.exec_rc("shomescale version --hash || true").stdout
        pre_state = w.sha256("/var/lib/shomescale/state.json")
        r = w.exec("shomescale update --dry-run")
        assert r.returncode == 0
        assert w.exec_rc("shomescale version --hash || true").stdout == before, \
            "update --dry-run mutated the install"
        assert w.sha256("/var/lib/shomescale/state.json") == pre_state, \
            "update --dry-run touched state"

        # interrupted update: kill the updater mid-flight
        w.exec("shomescale update --to-file /opt/new.shomescale "
               "</dev/null >/dev/null 2>&1 & sleep 2; "
               "for p in $(pgrep -f 'shomescale update'); do kill -9 $p; done",
               check=False)
        r = w.exec_rc("shomescale version")
        assert r.returncode == 0, "old version must still run post-interrupt"
        assert w.sha256("/var/lib/shomescale/state.json") == pre_state, \
            "interrupted update failed to restore state snapshot"

        # downgrade guard: a target that cannot run `update`
        r = w.exec_rc("shomescale update --to /opt/legacy-no-update --force; "
                      "echo rc=$?")
        out = r.stdout or ""
        assert ("rc=0" not in out) or re.search(r"refus|downgrade", out, re.I), \
            "downgrade guard must refuse versions that cannot run update"
    finally:
        w.stop()


# ---------------------------------------------------------------------------
# DEP-07 — version surface
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="DEP-07")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-07 RED: no version endpoint on main (P7/P9); contract: "
    "`status --json` emits JSON with a version field and TCP action "
    "get_version returns matching version+build (R3 §4.12 — answers "
    "'which version is that Pi on')"))
def test_dep07_version_endpoint(tmp_path):
    import socket
    from tests.acceptance.fixtures import f_store
    from tests.test_integration import start_server
    from shomescale_protocol import send_json, recv_json

    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps(SEED_CLIENT_CONFIG))
    r = _cli("status", "--json", "--config", str(cfg))
    assert r.returncode == 0, "`status --json` missing: %s" % r.stderr[:200]
    doc = json.loads(r.stdout)
    assert "version" in doc and doc["version"], "status --json lacks version"

    store = f_store.build_store(tmp_path)
    srv, port, thread = start_server(store)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            send_json(s, {"action": "get_version"})
            resp = recv_json(s)
        finally:
            s.close()
    finally:
        srv.close()
        thread.join(timeout=5)
    assert resp.get("status") == "ok", "get_version not served: %s" % resp
    assert resp.get("version") == doc["version"], \
        "client status --json and server get_version disagree on version"
    assert resp.get("build"), "get_version must include a build identifier"


# ---------------------------------------------------------------------------
# DEP-08 — metrics text + taxonomy + paired drops
# ---------------------------------------------------------------------------

STRICT_LINE = re.compile(
    r'^(?:# (?:HELP|TYPE) .+'
    r"|[a-zA-Z_:][a-zA-Z0-9_:]*"
    r'(?:\{[a-zA-Z_][a-zA-Z0-9_]*="[^"\\]*"'
    r'(?:,[a-zA-Z_][a-zA-Z0-9_]*="[^"\\]*")*\})?'
    r" -?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?(?: \d+)?)$")


@pytest.mark.acceptance(id="DEP-08")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-08 RED: no metrics surface on main (P7); contract: "
    "`metrics print` strict-Prometheus text, closed reason taxonomy, "
    "paired positive/negative drops via client_datapath (R3 §4.10)"))
def test_dep08_metrics_text_taxonomy_and_paired_drops():
    r = _cli("metrics", "print")
    assert r.returncode == 0, "`metrics print` missing: %s" % r.stderr[:200]
    for line in r.stdout.splitlines():
        if not line.strip():
            continue
        assert STRICT_LINE.match(line), "non-Prometheus line: %r" % line
    drops = re.findall(r"shomescale_drops_total\{([^}]*)\}\s+\S+", r.stdout)
    assert drops, "shomescale_drops_total missing from metrics"
    for labels in drops:
        assert "path=" in labels and "reason=" in labels, \
            "drops must carry path AND reason labels: %s" % labels
    reasons = set(re.findall(
        r'shomescale_drops_total\{[^}]*reason="([^"]+)"', r.stdout))
    assert reasons <= set(TAXONOMY), \
        "reason values outside the closed taxonomy: %s" % (reasons - set(TAXONOMY))

    # paired positive/negative drop test (contract: client_datapath)
    import client_datapath
    for reason in sorted(r for r in TAXONOMY if r != "error"):
        pkt = client_datapath.test_packet(reason)
        s0 = client_datapath.metrics_snapshot()
        verdict = client_datapath.handle_packet(pkt)
        s1 = client_datapath.metrics_snapshot()
        assert verdict == "dropped:%s" % reason, \
            "packet for %s got %r" % (reason, verdict)
        delta = sum(v - s0[k] for k, v in s1.items()
                    if "|%s" % reason in k or k.endswith("|%s" % reason))
        assert delta == 1, \
            "drop of %s did not bump exactly its reason counter (+%d)" \
            % (reason, delta)
    s0 = client_datapath.metrics_snapshot()
    assert client_datapath.handle_packet(
        client_datapath.test_packet("good")) == "forwarded"
    assert client_datapath.metrics_snapshot() == s0, \
        "a forwarded packet must not move any drop counter"


# ---------------------------------------------------------------------------
# DEP-09 — state backup rotation (L0, F6-adjacent)
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="DEP-09")
@pytest.mark.xfail(strict=True, reason=(
    "DEP-09 RED: no state backup rotation on main (P9); contract: "
    "{state}.bak* files next to the state file, <= 5 generations, older "
    "generations parse and are restorable (R3 §4.13)"))
def test_dep09_backup_rotation_keeps_generations(tmp_path):
    import client
    path = str(tmp_path / "config.json")
    for gen in range(1, 4):
        client._save_config(path, {"name": "rot", "gen": gen})
    backups = sorted(glob.glob(path + ".bak*"))
    assert backups, "no rotated state backups were kept at all"
    assert len(backups) <= 5, "rotation must be bounded (<= 5 generations)"
    gens = []
    for b in backups:
        with open(b) as f:
            gens.append(json.load(f).get("gen"))
    assert 1 in gens or 2 in gens, \
        "restore-and-diff impossible: older generations not recoverable %s" % gens
