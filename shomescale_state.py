#!/usr/bin/env python3
"""P9: crash-proof state persistence + state lifecycle (QA-L DEP-01 class).

Every live-state write goes through :func:`write_json_atomic`:
tmp file in the same directory -> fsync -> (rotate old file to ``.bak{N}``)
-> ``os.replace`` -> fsync the parent directory.  A ``kill -9`` at any point
leaves either the previous intact file or the new intact file, never a torn
one.  Rotating backups are ``{path}.bak1`` (most recent) .. ``.bak{MAX_BACKUPS}``.

Also provides:

* ``--ephemeral`` mode: identity lives only in this process' memory; all
  state writes are captured in an in-process store and nothing touches disk.
* TPM 2.0 seal helpers for ``--encrypt-state``.  Enabling the seal without a
  TPM 2.0 device **refuses** (non-zero, actionable message) and never touches
  the existing state file.
* export/import schema + duplicate-identity rotation support (imported side
  lives in the CLI; this module owns the durable primitives).
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
from typing import Any

import shared

MAX_BACKUPS = 5

#: Production state directory (systemd ``StateDirectory=shomescale``).
#: Tests and dev checkouts override via env; dev default stays next to the
#: sources so the existing sandbox test worlds keep working.
STATE_DIR_ENV = "SHOMESCALE_STATE_DIR"
PROD_STATE_DIR = "/var/lib/shomescale"


def state_dir() -> str:
    return os.environ.get(STATE_DIR_ENV) or PROD_STATE_DIR


def state_path() -> str:
    return os.path.join(state_dir(), "state.json")


# ---------------------------------------------------------------------------
# Ephemeral mode (memory-only identity)
# ---------------------------------------------------------------------------

_ephemeral_store: dict[str, object] = {}
_ephemeral = False


def set_ephemeral(on: bool) -> None:
    global _ephemeral
    _ephemeral = bool(on)


def is_ephemeral() -> bool:
    return _ephemeral


# ---------------------------------------------------------------------------
# Atomic write / rotation / fallback read
# ---------------------------------------------------------------------------

def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def backup_paths(path: str) -> list[str]:
    """Existing backups, most-recent first: .bak1 .. .bakN."""
    out = []
    for i in range(1, MAX_BACKUPS + 1):
        b = f"{path}.bak{i}"
        if os.path.exists(b):
            out.append(b)
    return out


def _rotate(path: str) -> None:
    """path->.bak1, .bak{i}->.bak{i+1}; anything beyond MAX_BACKUPS dies."""
    newest = f"{path}.bak{MAX_BACKUPS}"
    if os.path.exists(newest):
        os.remove(newest)
    for i in range(MAX_BACKUPS - 1, 0, -1):
        src = f"{path}.bak{i}"
        if os.path.exists(src):
            os.replace(src, f"{path}.bak{i + 1}")
    os.replace(path, f"{path}.bak1")


def write_json_atomic(path: str, obj: object, rotate: bool = True,
                      mode: int = 0o600) -> None:
    """Durably write ``obj`` as JSON to ``path`` (os.replace success).

    Torn-write immune: the destination is only ever created/replaced by a
    single ``os.replace`` of a fully fsynced temp file, never opened ``"w"``.
    """
    if _ephemeral:
        _ephemeral_store[os.path.realpath(path)] = json.loads(json.dumps(obj))
        return
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, 0o700, exist_ok=True)
    payload = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-" +
                               os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if rotate and os.path.exists(path):
            _rotate(path)
        os.replace(tmp, path)
        _fsync_dir(d)
    except BaseException:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise


def read_json(path: str) -> Any:
    """Strict read (raises on missing/corrupt)."""
    if _ephemeral:
        v = _ephemeral_store.get(os.path.realpath(path))
        if v is None:
            raise FileNotFoundError(path)
        return json.loads(json.dumps(v))
    with open(path) as f:
        return json.load(f)


def read_json_with_fallback(path: str) -> tuple[Any, str | None]:
    """Read ``path``; on parse failure fall back to the newest parseable backup.

    Returns ``(obj, recovered_from)``; ``(None, None)`` when nothing parses.
    Never rewrites the live file as a side effect — callers decide whether to
    adopt the recovered copy.
    """
    if _ephemeral:
        return read_json(path), None
    for candidate in (path, *backup_paths(path)):
        try:
            with open(candidate) as f:
                return json.load(f), (candidate if candidate != path else None)
        except (OSError, ValueError):
            continue
    return None, None


# ---------------------------------------------------------------------------
# TPM 2.0 seal (--encrypt-state)
# ---------------------------------------------------------------------------

class TpmSealError(RuntimeError):
    """Raised when state sealing is requested but cannot be honoured."""


_TPM_TOOLS = ("tpm2_createprimary", "tpm2_encryptdata", "tpm2_decryptdata")

SEAL_ENVELOPE_VERSION = 1


def tpm_available() -> bool:
    """True only with a TPM 2.0 device AND the tpm2-tools to talk to it."""
    if not (os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")):
        return False
    return all(shutil.which(t) for t in _TPM_TOOLS)


def assert_encrypt_state_allowed(enable: bool) -> None:
    """Gate for ``--encrypt-state``: refuse (never corrupt) without TPM 2.0."""
    if enable and not tpm_available():
        raise TpmSealError(
            "--encrypt-state refused: no usable TPM 2.0 found "
            "(need /dev/tpmrm0 or /dev/tpm0 and tpm2-tools providing "
            f"{' and '.join(_TPM_TOOLS)}). Install tpm2-tools "
            "(apt/dnf) or pass a device through (podman --device "
            "/dev/tpmrm0); state sealing is NOT silently downgraded to a "
            "software key. Start without --encrypt-state to keep "
            "plaintext-at-rest state.")


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    # R11-Q1: bounded via the shared policy (TPM/openssl calls are one-shot
    # leaf tools). Callers may still pass a longer timeout= for a known-slow
    # operation; the default kills a wedged tpm2-tools/openssl hang.
    kw.setdefault("timeout", shared.TOOL_TIMEOUT_CERT)
    return shared.run_tool(cmd, check=True, capture_output=True, **kw)


def seal_state_bytes(plaintext: bytes) -> dict:
    """Encrypt ``plaintext`` under a TPM-bound wrap key (tpm2-tools + openssl).

    Envelope is JSON-safe; the wrap key exists only encrypted by THIS TPM's
    endorsement/owner key, so an envelope copied to another machine (or
    another TPM) fails to decrypt.  Requires openssl for the bulk cipher.
    """
    assert_encrypt_state_allowed(True)
    if not shutil.which("openssl"):
        raise TpmSealError("--encrypt-state needs openssl on PATH")
    with tempfile.TemporaryDirectory() as td:
        key = os.path.join(td, "k")
        with open(key, "wb") as f:
            f.write(os.urandom(32))
        with open(os.path.join(td, "h"), "wb") as f:
            f.write(os.urandom(16))  # random salt; nonce material for openssl
        enc = os.path.join(td, "k.enc")
        _run(["tpm2_encryptdata", "-C", "e", "-g", "sha256",
              "-i", key, "-o", enc])
        data = os.path.join(td, "s")
        with open(data, "wb") as f:
            f.write(plaintext)
        cipher = os.path.join(td, "s.enc")
        _run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000",
              "-in", data, "-out", cipher, "-pass", f"file:{key}", "-S",
              os.path.join(td, "h")], env={**os.environ, "OPENSSL_CONF": os.devnull})
        return {
            "v": SEAL_ENVELOPE_VERSION,
            "kdf": "pbkdf2-sha256:100000",
            "cipher": "aes-256-cbc",
            "salt": base64.b64encode(open(os.path.join(td, "h"), "rb").read()).decode(),
            "wrap_key": base64.b64encode(open(enc, "rb").read()).decode(),
            "data": base64.b64encode(open(cipher, "rb").read()).decode(),
        }


def unseal_state_bytes(envelope: dict) -> bytes:
    """Inverse of :func:`seal_state_bytes`; raises TpmSealError off-TPM."""
    assert_encrypt_state_allowed(True)
    if not isinstance(envelope, dict) or envelope.get("v") != SEAL_ENVELOPE_VERSION:
        raise TpmSealError("state envelope is malformed or from an "
                           "incompatible version")
    try:
        with tempfile.TemporaryDirectory() as td:
            enc = os.path.join(td, "k.enc")
            with open(enc, "wb") as f:
                f.write(base64.b64decode(envelope["wrap_key"]))
            key = os.path.join(td, "k")
            _run(["tpm2_decryptdata", "-C", "e", "-g", "sha256",
                  "-i", enc, "-o", key])
            cipher = os.path.join(td, "s.enc")
            with open(cipher, "wb") as f:
                f.write(base64.b64decode(envelope["data"]))
            with open(os.path.join(td, "h"), "wb") as f:
                f.write(base64.b64decode(envelope["salt"]))
            out = _run(["openssl", "enc", "-aes-256-cbc", "-d", "-pbkdf2",
                        "-iter", "100000", "-in", cipher, "-pass", f"file:{key}",
                        "-S", os.path.join(td, "h")],
                       env={**os.environ, "OPENSSL_CONF": os.devnull})
            return out.stdout
    except subprocess.CalledProcessError as e:
        raise TpmSealError(
            "state unseal failed: this file was sealed by a different TPM "
            "(or the envelope is corrupt). Do not copy sealed state between "
            "hosts — use 'shomescale state export' + re-seal on the target.") from e


# ---------------------------------------------------------------------------
# Sealed-state file format used by the daemon when --encrypt-state is on
# ---------------------------------------------------------------------------

def write_state(path: str, obj: object, encrypt: bool = False) -> None:
    """Write live state, optionally as a TPM-sealed envelope file."""
    if encrypt:
        assert_encrypt_state_allowed(True)
        env = seal_state_bytes(json.dumps(obj, sort_keys=True).encode())
        # envelope itself is metadata-safe; still 0600 and atomic
        write_json_atomic(path + ".enc", env)
        # remove any plaintext left from a previous unencrypted run
        if os.path.exists(path) and not _ephemeral:
            os.remove(path)
        return
    write_json_atomic(path, obj)


def read_state(path: str) -> tuple[Any, str | None]:
    """Read live state (sealed or plain) with rotated-backup fallback."""
    if os.path.exists(path + ".enc") or _ephemeral and (path + ".enc") in _ephemeral_store:
        env, src = read_json_with_fallback(path + ".enc")
        if env is None:
            return None, None
        return json.loads(unseal_state_bytes(dict(env))), src
    return read_json_with_fallback(path)


# ---------------------------------------------------------------------------
# Version + update bookkeeping
# ---------------------------------------------------------------------------

def get_version() -> str:
    import shared
    return shared.VERSION


def update_marker_path() -> str:
    return os.path.join(state_dir(), "update.json")
