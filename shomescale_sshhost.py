"""shomescale_sshhost — R5.1 Q2 host-side SSH delivery: install / uninstall.

Runs ON THE TARGET HOST (not the coordinator). Pulls the public material a
host needs to verify short-lived user certificates — the two SSH CA public
keys and the current unsigned KRL — from the coordinator's peer-gated
``get_krl`` read, then writes exactly three things (R5 card §Host
enrolment):

  <root>/etc/shomescale/ssh-ca/ca_ssh_active.pub    (and ca_ssh_standby.pub
      + trusted_cas.pub — the ONE file sshd reads: OpenSSH 10.2p1's
      TrustedUserCAKeys takes a single UN-EXPANDED path (a glob reaches
      auth() literally -> ENOENT -> every cert refused; `sshd -t` parses
      globs happily and CANNOT catch it), two space-separated args are
      rejected and two lines are last-wins (verified with sshd -T and the
      user_cert_trusted_ca debug log on the target box). The bundle is
      therefore both per-CA public lines in one file.
  <root>/etc/shomescale/ssh-ca/revoked.krl          (always present; an
      EMPTY-but-valid KRL must ship — a missing RevokedKeys file disables
      publickey auth for every user on the host)
  <root>/etc/ssh/sshd_config.d/60-shomescale-ssh.conf
      TrustedUserCAKeys <root>/etc/shomescale/ssh-ca/trusted_cas.pub
      AuthorizedPrincipalsFile <root>/etc/shomescale/ssh-principals/%u
      RevokedKeys <root>/etc/shomescale/ssh-ca/revoked.krl

The principals directory is created EMPTY on purpose: with no principals
file for a user, sshd grants certificate logins to NOBODY (second-gate
fail-closed, R5 D4). The operator adds the Unix names themselves.

Apply policy: ``sshd -t`` MUST pass before anything is reloaded; on a
validation failure every written file is rolled back to its prior content.
Applying uses reload ONLY (systemctl reload, else SIGHUP to the sshd
master) — never a restart: a restart would drop every live SSH session on
the box, and on a headless Pi that is how you lock yourself out.

``uninstall`` removes exactly the artefacts ``install`` wrote (and the
principals dir only when it is empty — operator content is never eaten).
The documented one-command rollback for the ten-Pi fleet (L2, operator
run) is ``rm <root>/etc/ssh/sshd_config.d/60-shomescale-ssh.conf`` +
reload; uninstall is the tidy version of exactly that.

The ``root`` prefix keeps every path injectable so the real-sshd fixture
can install into a tmp root and validate with the real ``sshd -t`` without
ever touching this machine's live /etc/ssh.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import shutil
import signal
import subprocess
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional

import shared

logger = logging.getLogger("shomescale.sshhost")

SSHD_DROPIN_NAME = "60-shomescale-ssh.conf"
CA_BUNDLE_BASENAME = "trusted_cas.pub"
KRL_MAGIC = b"SSHKRL\n\0"
CA_KEY_TYPES = ("ssh-ed25519",)  # R5 D1: Ed25519 only

# KRL rollback guard: an installed KRL older than the file we are replacing
# is fine (normal update); the coordinator is the single writer and its
# version is monotonic, so hosts apply the file whole-replace (R5 card).


class SshHostError(RuntimeError):
    pass


def host_paths(root: str = "/") -> Dict[str, str]:
    r = os.path.abspath(root)
    return {
        "root": r,
        "ssh_ca_dir": os.path.join(r, "etc/shomescale/ssh-ca"),
        "principals_dir": os.path.join(r, "etc/shomescale/ssh-principals"),
        "sshd_dropin_dir": os.path.join(r, "etc/ssh/sshd_config.d"),
        "sshd_dropin": os.path.join(r, "etc/ssh/sshd_config.d",
                                    SSHD_DROPIN_NAME),
    }


def drop_in_text(root: str = "/") -> str:
    """The exact managed sshd fragment. Single source of truth: install
    writes this, the sshd fixture validates THIS text — the test therefore
    proves the production artefact, not a copy of it."""
    p = host_paths(root)
    ca_bundle = os.path.join(p["ssh_ca_dir"], CA_BUNDLE_BASENAME)
    return (
        "# shomescale R5.1 — managed by `client.py install-host`.\n"
        "# Remove this file (or run uninstall-host) + reload sshd to\n"
        "# roll back. Certificate expiry does NOT terminate established\n"
        "# sessions; see docs/adr/ADR-0014-ssh-certificates.md.\n"
        "TrustedUserCAKeys %s\n"
        "AuthorizedPrincipalsFile %s/%%u\n"
        "RevokedKeys %s\n"
        % (ca_bundle, p["principals_dir"], os.path.join(p["ssh_ca_dir"],
                                                      "revoked.krl")))


# ---------------------------------------------------------------------------
# material validation (never trust the wire, even from our own coordinator)
# ---------------------------------------------------------------------------

def validate_ca_line(line: str) -> str:
    """Accept a plain ed25519 PUBLIC key line (optionally commented).
    Rejects certificates (``*-cert-v01@openssh.com`` — chaining certs
    through TrustedUserCAKeys is exactly what we do not want) and every
    non-ed25519 type (R5 D1)."""
    parts = (line or "").split()
    if len(parts) < 2 or parts[0] not in CA_KEY_TYPES:
        raise SshHostError("CA material: expected a plain %s public key "
                           "line, got %r" % ("/".join(CA_KEY_TYPES),
                                             (line or "")[:60]))
    if "cert" in parts[0]:
        raise SshHostError("CA material: certificate line refused")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception:
        raise SshHostError("CA material: public key blob is not "
                       "valid base64") from None
    want = parts[0].encode()
    if blob[:4] != b"\x00\x00\x00" + bytes([len(want)]) \
            or blob[4:4 + len(want)] != want:
        raise SshHostError("CA material: blob does not decode as %s"
                           % parts[0])
    return " ".join(parts[:2]) + (" " + " ".join(parts[2:])
                                  if len(parts) > 2 else "")


def validate_krl_bytes(krl: bytes) -> None:
    """The shipped file must be a real SSHKRL (magic-prefixed) and must NOT
    be signed: OpenSSH >= 9.4 refuses signed KRLs outright, so a signed
    file here means somebody broke the build side (R5: NEVER sign)."""
    if not krl or not krl.startswith(KRL_MAGIC):
        raise SshHostError("KRL: missing SSHKRL magic — refusing to install "
                           "a file sshd will not read")
    # KRL wire: magic(8) || format-version(1) || flags(1) — flags bit0 =
    # signed.
    flags = krl[9] if len(krl) > 9 else 0
    if flags & 1:
        raise SshHostError("KRL: file is SIGNED — OpenSSH >= 9.4 refuses "
                           "signed KRLs (publickey auth would die host-wide)")


def fetch_ssh_material(server_host: str, server_port: int, peer: Dict[str, str],
                       timeout: int = 10) -> Dict[str, Any]:
    """get_krl over the authenticated peer envelope: CA pub lines + KRL in
    one read (public material; the peer gate keeps it off anonymous
    sockets, mirroring get_ca)."""
    from shomescale_auth import authed_request
    resp = authed_request(server_host, server_port, {"action": "get_krl"},
                          peer=peer, timeout=timeout)
    if resp.get("status") != "ok":
        raise SshHostError("get_krl failed: %s"
                           % resp.get("msg") or resp.get("code"))
    ca_lines = [ln.strip() for ln in (resp.get("ca_pub") or "").splitlines()
                if ln.strip()]
    if len(ca_lines) != 2:
        raise SshHostError("expected TWO CA keys (active + standby "
                           "rotation overlap), got %d" % len(ca_lines))
    ca_lines = [validate_ca_line(ln) for ln in ca_lines]
    try:
        krl = base64.b64decode(resp.get("krl") or "", validate=True)
    except Exception:
        raise SshHostError("KRL is not valid base64 on the "
                           "wire") from None
    if resp.get("krl_sha256"):
        got = hashlib.sha256(krl).hexdigest()
        if got != resp["krl_sha256"]:
            raise SshHostError("KRL sha256 mismatch (transit corruption?)")
    validate_krl_bytes(krl)
    return {"ca_lines": ca_lines, "krl": krl,
            "version": int(resp.get("version") or 0)}


# ---------------------------------------------------------------------------
# atomic file helpers with full prior-state journaling (rollback)
# ---------------------------------------------------------------------------

def _atomic_write(path: str, data: bytes, mode: int,
                  journal: List[tuple]) -> None:
    """tmp + fsync + replace, recording the prior state for rollback.
    Journal entries: (path, prior_bytes|None, prior_mode|None,
    was_file|was_dir|absent)."""
    prior: Optional[bytes] = None
    existed = "file"
    if os.path.isdir(path):
        existed = "dir"
    elif os.path.exists(path):
        with open(path, "rb") as f:
            prior = f.read()
    else:
        existed = "absent"
    journal.append((path, prior, existed,
                    os.stat(path).st_mode if prior is not None else None))
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".shome-tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _rollback(journal: List[tuple]) -> None:
    for path, prior, existed, mode in reversed(journal):
        try:
            if existed == "absent":
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                elif os.path.exists(path):
                    os.unlink(path)
            elif existed == "dir":
                continue  # pre-existing dir: never deleted, never rewritten
            else:
                assert prior is not None
                _atomic_write_norecord(path, prior,
                                       mode & 0o7777 if mode else 0o644)
        except OSError:
            logger.critical("sshhost rollback FAILED for %s — the host is "
                            "in a half-installed state; run uninstall-host",
                            path, exc_info=True)


def _atomic_write_norecord(path: str, data: bytes, mode: int) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".shome-tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# install / uninstall
# ---------------------------------------------------------------------------

def install(material: Dict[str, Any], root: str = "/",
            validate: Optional[Callable[[], None]] = None,
            reload: Optional[Callable[[], str]] = None,
            ) -> Dict[str, Any]:
    """Write CA + KRL + drop-in under ``root``, validate, reload.

    Hooks (tests / exotic hosts): ``validate()`` raises SshHostError on a
    bad config (default: real ``sshd -t``); ``reload()`` returns a string
    naming the mechanism used (default: systemctl reload / SIGHUP — NEVER
    restart). On validation failure everything written is rolled back; on
    reload failure files stay staged and the error names what to do.
    """
    p = host_paths(root)
    ca_lines = [validate_ca_line(ln) for ln in material["ca_lines"]]
    krl = material["krl"]
    validate_krl_bytes(krl)
    validate = validate or (lambda: validate_sshd())
    reload = reload or (lambda: reload_sshd(root))

    journal: List[tuple] = []
    written: List[str] = []
    try:
        for d in (p["ssh_ca_dir"], p["principals_dir"],
                  p["sshd_dropin_dir"]):
            if not os.path.isdir(d):
                journal.append((d, None, "absent", None))
                os.makedirs(d, mode=0o755, exist_ok=True)
        # Per-CA files for operators (index 0 = active; standby is
        # trusted from day one, signs nothing until a rotation) PLUS the
        # combined bundle — sshd's TrustedUserCAKeys reads exactly ONE
        # un-expanded path, so the bundle is what the fragment names.
        for i, line in enumerate(ca_lines):
            name = "ca_ssh_%s.pub" % ("active" if i == 0 else "standby")
            path = os.path.join(p["ssh_ca_dir"], name)
            _atomic_write(path, (line + "\n").encode(), 0o644, journal)
            written.append(path)
        bundle = os.path.join(p["ssh_ca_dir"], CA_BUNDLE_BASENAME)
        _atomic_write(bundle, ("\n".join(ca_lines) + "\n").encode(),
                      0o644, journal)
        written.append(bundle)
        krl_path = os.path.join(p["ssh_ca_dir"], "revoked.krl")
        _atomic_write(krl_path, krl, 0o644, journal)
        written.append(krl_path)
        _atomic_write(p["sshd_dropin"], drop_in_text(root).encode(),
                      0o644, journal)
        written.append(p["sshd_dropin"])
        try:
            validate()
        except SshHostError:
            _rollback(journal)
            raise
        mechanism = reload()
    except Exception:
        if journal:  # anything still un-rolled-back means we failed after
            pass     # validate (files intentionally staged) or mid-write
        raise
    logger.info("sshhost: installed %d artefacts under %s (KRL material %s, "
                "applied via %s)", len(written), p["root"],
                "v%s" % material.get("version"), mechanism)
    return {"written": written, "krl_version": material.get("version"),
            "applied_via": mechanism, "principals_dir": p["principals_dir"]}


def uninstall(root: str = "/", validate: Optional[Callable[[], None]] = None,
              reload: Optional[Callable[[], str]] = None,
              purge_principals: bool = False,
              ) -> Dict[str, Any]:
    """Remove exactly the managed artefacts. The principals dir goes only
    when empty (or purge_principals): operator-authored principal files are
    never deleted silently. Idempotent: a missing artefact is not an error.
    """
    p = host_paths(root)
    validate = validate or (lambda: validate_sshd())
    reload = reload or (lambda: reload_sshd(root))
    removed: List[str] = []
    skipped: List[str] = []

    if os.path.exists(p["sshd_dropin"]):
        os.unlink(p["sshd_dropin"])
        removed.append(p["sshd_dropin"])
    if os.path.isdir(p["ssh_ca_dir"]):
        shutil.rmtree(p["ssh_ca_dir"])
        removed.append(p["ssh_ca_dir"])
    if os.path.isdir(p["principals_dir"]):
        names = os.listdir(p["principals_dir"])
        if not names or purge_principals:
            shutil.rmtree(p["principals_dir"])
            removed.append(p["principals_dir"])
        else:
            skipped.append("%s (not empty: %d principal file(s) kept)"
                           % (p["principals_dir"], len(names)))
    # prune our own parent dirs only when completely empty (they exist
    # because install created them; anything operator-added keeps them)
    for d in (os.path.dirname(p["principals_dir"]),):
        try:
            if os.path.isdir(d) and not os.listdir(d):
                os.rmdir(d)
                removed.append(d)
        except OSError:
            pass
    validate()  # after removal: proves the host's sshd config is sound
    mechanism = reload() if removed else "nothing-to-reload"
    logger.info("sshhost: uninstalled %d artefacts under %s (applied via %s)",
                len(removed), p["root"], mechanism)
    return {"removed": removed, "skipped": skipped, "applied_via": mechanism}


# ---------------------------------------------------------------------------
# real-sshd apply hooks (defaults)
# ---------------------------------------------------------------------------

def validate_sshd(config: Optional[str] = None) -> None:
    """`sshd -t` gate BEFORE any reload. config=None validates the live
    system config (which Includes sshd_config.d on modern OpenSSH); a
    fixture passes its own master config that Includes the drop-in."""
    cmd = ["/usr/sbin/sshd", "-t"]
    if not shutil.which(cmd[0]):
        cmd = ["sshd", "-t"]
    if not shutil.which(cmd[0]):
        raise SshHostError("sshd binary not found — cannot validate before "
                           "reload (installing blind is how you lock "
                           "yourself out)")
    if config:
        cmd += ["-f", config]
    proc = shared.run_tool(cmd, timeout=shared.TOOL_TIMEOUT_DEFAULT,
                           stdin=subprocess.DEVNULL,
                           capture_output=True, text=True)
    if proc.returncode != 0:
        raise SshHostError("sshd -t failed: %s"
                           % (proc.stderr.strip() or proc.stdout.strip()))


def sshd_master_pid(root: str = "/") -> Optional[int]:
    """systemd MainPID first, then <root>/run/sshd.pid. Never scans
    process lists by name — the reload target must be unambiguous."""
    if shutil.which("systemctl"):
        for unit in ("sshd", "ssh"):
            proc = shared.run_tool(
                ["systemctl", "show", unit, "-p", "MainPID", "--value"],
                timeout=shared.TOOL_TIMEOUT_QUICK,
                stdin=subprocess.DEVNULL, capture_output=True, text=True)
            if proc.returncode == 0:
                try:
                    pid = int(proc.stdout.strip())
                except ValueError:
                    continue
                if pid > 0:
                    return pid
    for cand in (os.path.join(root, "run/sshd.pid"), "/run/sshd.pid",
                 "/var/run/sshd.pid"):
        try:
            with open(cand) as f:
                pid = int(f.read().strip())
            if pid > 0:
                return pid
        except (OSError, ValueError):
            continue
    return None


def reload_sshd(root: str = "/") -> str:
    """Apply the new config WITHOUT restarting: systemd reload, else SIGHUP
    the master (sshd's own reload semantics — the listener re-reads the
    config, established sessions survive). A restart is never attempted;
    if no reload path exists, raise with the manual instruction."""
    if shutil.which("systemctl"):
        for unit in ("sshd", "ssh"):
            proc = shared.run_tool(["systemctl", "reload", unit],
                                   timeout=shared.TOOL_TIMEOUT_DEFAULT,
                                   stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True)
            if proc.returncode == 0:
                return "systemctl:%s" % unit
    pid = sshd_master_pid(root)
    if pid:
        try:
            os.kill(pid, signal.SIGHUP)
            return "sighup:%d" % pid
        except OSError:
            pass
    raise SshHostError(
        "no reload mechanism found (no systemctl, no sshd master pid). "
        "Files are staged; apply them yourself with `systemctl reload sshd` "
        "or SIGHUP to the sshd master — do NOT restart sshd.")


# ---------------------------------------------------------------------------
# CLI entry (client.py: install-host / uninstall-host)
# ---------------------------------------------------------------------------

_LOCK = threading.Lock()


def install_host_cli(server_host: str, server_port: int,
                     peer: Dict[str, str], root: str = "/",
                     no_reload: bool = False) -> Dict[str, Any]:
    if os.name != "posix" or os.geteuid() != 0:
        raise SshHostError("install-host must run as root (writes /etc)")
    material = fetch_ssh_material(server_host, server_port, peer)
    reload_hook: Optional[Callable[[], str]]
    reload_hook = (lambda: "skipped (--no-reload)") if no_reload else None
    return install(material, root=root, reload=reload_hook)


def uninstall_host_cli(root: str = "/", no_reload: bool = False,
                       purge_principals: bool = False) -> Dict[str, Any]:
    if os.name != "posix" or os.geteuid() != 0:
        raise SshHostError("uninstall-host must run as root (removes /etc)")
    reload_hook: Optional[Callable[[], str]]
    reload_hook = (lambda: "skipped (--no-reload)") if no_reload else None
    # After uninstalling OUR drop-in there is nothing of ours to validate
    # against; a broken SYSTEM config must still block a blind reload, so
    # keep the default `sshd -t` gate. A host without sshd at all gets a
    # clear error rather than a silent half-uninstall.
    return uninstall(root=root, reload=reload_hook,
                     purge_principals=purge_principals)


def print_result(res: Dict[str, Any], stream=None) -> None:
    import sys
    stream = stream or sys.stdout
    for key in ("written", "removed"):
        for path in res.get(key, []):
            print("  %s: %s" % (key[:-1], path), file=stream)
    for line in res.get("skipped", []):
        print("  kept: %s" % line, file=stream)
    print("  applied via: %s" % res.get("applied_via"), file=stream)
