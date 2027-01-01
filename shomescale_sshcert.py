"""shomescale_sshcert — R5.1 short-lived SSH certificate issuance (server side).

A device asks the coordinator for a short-lived OpenSSH user certificate;
policy decides whether the cert is minted at all; the host's own sshd
verifies it against the installed CA public keys. Nothing here talks to
sshd — the coordinator is pure decision + signing (Q2 owns host install,
the client CLI and the real-sshd fixtures).

Request wire shape (peer action "sshcert", inside the R2.2 wg-keyproof
envelope so the NODE key authenticates the connection):

    {action: "sshcert",
     sshcert: {device_id, dst, user_pub, principal, nonce, ts,
               want_ttl_s?},          # the SIGNED payload (D3 type tag)
     device_sig: ed25519(canonical_bytes("sshcert", msg))}

"dst" rides INSIDE the signed payload (handoff refinement): §3.4 evaluates
src -> dst on both the network grant and the ssh rule, and an attacker who
could move dst outside the signature could shop for an open destination.

Order of operations (R5 card §3.4) — a deny at ANY step emits exactly ONE
ssh_cert_denied event and NO cert; the success path emits ssh_cert_issued
BEFORE signing so the chain evidences the decision even if ssh-keygen then
fails:

    authenticate (device sig, ±60s skew, 5-min nonce window, 10/min/device
    rate limit) -> resolve tags/device facts -> policy: network grant on
    tcp:22 AND the ssh rule (evaluate_ssh) -> TTL refuse-over-cap ->
    audit -> sign.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import subprocess
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import shared
import shomescale_audit as audit_mod
import shomescale_identity as ident
import shomescale_policy as policy
from shomescale_ca import (SSH_CERT_DEFAULT_TTL, SSH_MESH_CIDR, SshCaAuthority,
                           SshCaError)

logger = logging.getLogger("shomescale.sshcert")

SKEW_SECONDS = 60          # ts freshness window (R2.2 convention)
NONCE_TTL_SECONDS = 300    # replay window for the request nonce
NONCE_MIN_LEN = 8
NONCE_MAX_LEN = 128
RATE_LIMIT_COUNT = 10      # requests per RATE_LIMIT_WINDOW per device
RATE_LIMIT_WINDOW = 60.0

# Issuance-visible error codes (card §3.4 error list + auth-level codes).
E_BAD_REQUEST = "bad_request"
E_UNKNOWN_DEVICE = "unknown_device"
E_BAD_SIGNATURE = "bad_signature"
E_BAD_TIMESTAMP = "bad_timestamp"
E_NONCE_REPLAY = "nonce_replay"
E_RATE_LIMITED = "rate_limited"
E_POLICY_DENIED = "policy_denied"
E_PRINCIPAL = "principal_not_permitted"
E_TTL = "ttl_exceeds_max"
E_CA_FAILED = "ca_unavailable"


def _policy_context(store: Any) -> Tuple[Optional[int], Optional[str]]:
    acls = getattr(store, "acls", None)
    if acls is None:
        return None, None
    return (getattr(acls, "policy_version", None)
            or getattr(acls, "version", None),
            getattr(acls, "policy_hash", None))


def _emit(audit: Any, store: Any, action: str, actor: Any,
          target: Dict[str, str], details: Dict[str, Any]) -> Optional[int]:
    """Guarded append mirroring server._emit_audit (kept local: the server
    imports this module, never the reverse). Returns the audit event seq
    (the sshcert response's audit_id) or None on failure — an audit-write
    failure is CRITICAL but never changes the protocol outcome."""
    if audit is None:
        return None
    pv, ph = _policy_context(store)
    try:
        event = audit.append(action, actor, target=target, details=details,
                             policy_version=pv, policy_hash=ph)
        seq = event.get("seq")
        return int(seq) if seq is not None else None
    except Exception:
        logger.critical("AUDIT APPEND FAILED for %s — the ssh issuance "
                        "decision is missing from the chain", action,
                        exc_info=True)
        return None


class KrlManager:
    """Unsigned, monotonic-version KRL built from a text manifest.

    Manifest lines are OpenSSH KRL-spec directives (``id:dev_<device_id>``
    revokes a device's ENTIRE cert history — key_id is per-device by design;
    ``serial:<n>`` revokes one cert). Rebuild is
    ``ssh-keygen -k -f <tmp> -s <active CA .pub> <manifest>``:
    -s names the CA whose certs the serial/id entries address and does NOT
    sign the result — a signed KRL is refused by OpenSSH >= 9.4 and signing
    here is the documented don't. Version lives in ssh_krl_state.json and
    only ever increases; hosts apply the KRL as a whole-file atomic replace
    keyed on that version (push mechanics are Q2).
    """

    def __init__(self, state_dir: str, ca: SshCaAuthority):
        self.state_dir = state_dir
        self.ca = ca
        self.manifest_path = os.path.join(state_dir, "ssh_krl_manifest")
        self.krl_path = os.path.join(state_dir, "revoked.krl")
        self.state_file = os.path.join(state_dir, "ssh_krl_state.json")
        self.lock = threading.Lock()

    # -- state ------------------------------------------------------------

    def _read_version(self) -> int:
        try:
            with open(self.state_file) as f:
                return int(json.load(f).get("version", 0))
        except (OSError, ValueError):
            return 0

    def _write_version(self, version: int) -> None:
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"version": version}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.state_file)

    def _read_entries(self) -> List[str]:
        try:
            with open(self.manifest_path) as f:
                return sorted({ln.strip() for ln in f if ln.strip()
                               and not ln.startswith("#")})
        except OSError:
            return []

    def version(self) -> int:
        with self.lock:
            return self._read_version()

    # -- build --------------------------------------------------------------

    def _build(self) -> int:
        """Rebuild revoked.krl from the manifest (caller holds the lock).
        Atomic replace; version bumps exactly once per change."""
        if not self.ca.initialized:
            raise SshCaError("SSH CA not initialized; run `server ca "
                             "ssh-init` before publishing a KRL")
        version = max(self._read_version(), 0) + 1
        tmp_krl = self.krl_path + ".tmp"
        proc = shared.run_tool(
            ["ssh-keygen", "-k", "-f", tmp_krl,
             "-s", self.ca.active_key + ".pub", self.manifest_path],
            timeout=shared.TOOL_TIMEOUT_CERT,
            stdin=subprocess.DEVNULL, capture_output=True, text=True)
        if proc.returncode != 0:
            try:
                os.unlink(tmp_krl)
            except OSError:
                pass
            raise SshCaError("ssh-keygen KRL build failed: %s"
                             % proc.stderr.strip())
        os.chmod(tmp_krl, 0o644)  # public material shipped to every host
        os.replace(tmp_krl, self.krl_path)
        self._write_version(version)
        return version

    def ensure_built(self) -> int:
        """Idempotent first build (an EMPTY manifest yields a valid EMPTY
        KRL — shipping no RevokedKeys file would disable publickey auth
        for every user on the host, so hosts always get a file)."""
        with self.lock:
            if os.path.exists(self.krl_path) and self._read_version() > 0:
                return self._read_version()
            if not os.path.exists(self.manifest_path):
                with open(self.manifest_path, "w") as f:
                    f.write("# shomescale KRL manifest (one directive per "
                            "line: id:dev_<device_id> | serial:<n>)\n")
                os.chmod(self.manifest_path, 0o600)
            return self._build()

    def revoke(self, device_id: Optional[str] = None,
               serial: Optional[int] = None) -> Dict[str, Any]:
        """Add one directive and republish. Idempotent: re-revoking an
        already-listed id/serial does not bump the version."""
        if (device_id is None) == (serial is None):
            raise ValueError("exactly one of device_id / serial required")
        if serial is not None:
            if isinstance(serial, bool) or int(serial) <= 0:
                raise ValueError("serial must be a positive integer")
            entry = "serial:%d" % int(serial)
        else:
            assert device_id is not None
            if not device_id or any(c in device_id for c in ("\n", "\r", " ",
                                                             ":")):
                raise ValueError("device_id contains unsafe characters")
            entry = "id:dev_%s" % device_id
        with self.lock:
            entries = self._read_entries()
            changed = entry not in entries
            if changed:
                entries.append(entry)
                tmp = self.manifest_path + ".tmp"
                with open(tmp, "w") as f:
                    f.write("\n".join(sorted(set(entries))) + "\n")
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.manifest_path)
            version = self._build() if changed else self._read_version()
            if version <= 0:  # first touch with no prior change
                version = self._build()
            return {"version": version, "changed": changed,
                    "entries": len(entries)}


class SshCertIssuer:
    """The sshcert action: authenticate -> policy -> audit -> sign, plus
    the KRL sidecar (nonce/rate state is process-local by design: it is
    replay defence for one coordinator's uptime, not an audit record)."""

    def __init__(self, store: Any, ca: SshCaAuthority, state_dir: str,
                 audit: Any = None):
        self.store = store
        self.ca = ca
        self.state_dir = state_dir
        self.audit = audit
        self.krl = KrlManager(state_dir, ca)
        self._lock = threading.Lock()
        self._seen: Dict[str, Dict[str, float]] = {}   # device -> nonce -> expiry
        self._hits: Dict[str, Deque[float]] = {}

    # -- replay / rate state --------------------------------------------------

    def _check_nonce(self, device_id: str, nonce: str, now: float) -> bool:
        with self._lock:
            seen = self._seen.setdefault(device_id, {})
            cutoff = now - NONCE_TTL_SECONDS
            for k in [k for k, exp in seen.items() if exp <= cutoff]:
                del seen[k]
            if nonce in seen:
                return False
            seen[nonce] = now + NONCE_TTL_SECONDS
            return True

    def _rate_ok(self, device_id: str, now: float) -> bool:
        with self._lock:
            hits = self._hits.setdefault(device_id, deque())
            while hits and hits[0] <= now - RATE_LIMIT_WINDOW:
                hits.popleft()
            if len(hits) >= RATE_LIMIT_COUNT:
                return False
            hits.append(now)
            return True

    # -- the sshcert action ----------------------------------------------------

    def handle(self, actor_uuid: str, req: Dict[str, Any]) -> Dict[str, Any]:
        """One issuance request. ``actor_uuid`` is the AUTHENTICATED peer
        uuid from the wg-keyproof gate — never a client-claimed string."""
        now = time.time()
        msg = req.get("sshcert")
        if not isinstance(msg, dict):
            return self._deny(actor_uuid, E_BAD_REQUEST,
                              "sshcert payload object missing", {})
        device_id = str(msg.get("device_id", ""))
        dst = str(msg.get("dst", ""))
        principal = str(msg.get("principal", ""))
        user_pub = msg.get("user_pub")
        nonce = msg.get("nonce")
        ts = msg.get("ts")
        want_ttl = msg.get("want_ttl_s")
        facts = {"src": None, "dst": dst, "principal": principal,
                 "device_id": device_id}

        def deny(code: str, detail: str) -> Dict[str, Any]:
            return self._deny(actor_uuid, code, detail, facts)

        # -- authenticate ---------------------------------------------------
        if (not isinstance(user_pub, str) or not isinstance(nonce, str)
                or not NONCE_MIN_LEN <= len(nonce) <= NONCE_MAX_LEN):
            return deny(E_BAD_REQUEST,
                        "user_pub/nonce shape invalid (nonce %d..%d chars)"
                        % (NONCE_MIN_LEN, NONCE_MAX_LEN))
        if want_ttl is not None and (isinstance(want_ttl, bool)
                                     or not isinstance(want_ttl, int)
                                     or want_ttl <= 0):
            return deny(E_BAD_REQUEST, "want_ttl_s must be a positive "
                                       "integer number of seconds")
        if ts is None:
            return deny(E_BAD_REQUEST, "ts must be epoch seconds")
        try:
            ts_f = float(ts)
        except (TypeError, ValueError):
            return deny(E_BAD_REQUEST, "ts must be epoch seconds")
        if abs(now - ts_f) > SKEW_SECONDS:
            return deny(E_BAD_TIMESTAMP,
                        "request timestamp outside the ±%ds skew window"
                        % SKEW_SECONDS)

        rec = getattr(self.store, "devices", None)
        rec = rec.get_by_uid(actor_uuid) if rec is not None else None
        if not rec or not rec.get("device_pub"):
            return deny(E_UNKNOWN_DEVICE,
                        "authenticated peer has no signed device record")
        if device_id != rec.get("device_id"):
            return deny(E_UNKNOWN_DEVICE,
                        "device_id does not match the authenticated "
                        "identity's record")
        facts["src"] = rec.get("name")
        sig = req.get("device_sig")
        if not isinstance(sig, str) or not ident.ed25519_verify(
                rec["device_pub"], ident.canonical_bytes("sshcert", msg), sig):
            return deny(E_BAD_SIGNATURE,
                        "device signature does not cover this exact "
                        "sshcert request (incl. dst)")
        if not self._check_nonce(device_id, nonce, now):
            return deny(E_NONCE_REPLAY,
                        "nonce reused within the %d-minute replay window"
                        % (NONCE_TTL_SECONDS // 60))
        if not self._rate_ok(device_id, now):
            return deny(E_RATE_LIMITED,
                        "more than %d issuance requests in %ds for this "
                        "device" % (RATE_LIMIT_COUNT, int(RATE_LIMIT_WINDOW)))

        # -- policy: network grant AND ssh rule -------------------------------
        engine = getattr(self.store, "acls", None)
        if engine is None:
            return deny(E_POLICY_DENIED, "no policy configured (deny by "
                                         "default)")
        src = str(rec.get("name") or "")
        try:
            engine.set_devices(self.store.devices.all_records())
        except Exception:  # noqa: S110 reason="device refresh is best-effort; static ACL table still valid"
            pass  # device refresh is best-effort; static table still valid
        known = {d.get("name") for d in self.store.devices.all_records()}
        if dst not in known:
            return deny(E_POLICY_DENIED, "unknown destination %r" % dst)
        if not policy.is_valid_ssh_principal(principal):
            return deny(E_PRINCIPAL, "principal %r is not a valid Unix "
                                     "user name" % principal)
        net = engine.check(src, dst, 22, "tcp")
        if not net:
            return deny(E_POLICY_DENIED,
                        "network grant denies %s -> %s [tcp/22]: %s"
                        % (src, dst, net.reason))
        dec = engine.evaluate_ssh(src, dst, principal, want_ttl)
        if not dec:
            if dec.reason == policy.REFUSAL_SSH_PRINCIPAL:
                return deny(E_PRINCIPAL, dec.detail)
            if dec.reason == policy.REFUSAL_SSH_TTL:
                return deny(E_TTL, dec.detail)
            return deny(E_POLICY_DENIED, "ssh rule denies %s -> %s: %s"
                        % (src, dst, dec.reason))
        cap = policy.SSH_DEFAULT_MAX_TTL
        if dec.detail.startswith("max_ttl="):
            cap = int(dec.detail.split("=", 1)[1])
        # Explicit want_ttl was REFUSED if over-cap; a defaulted TTL clamps
        # DOWN to the cap (never silently up).
        ttl = min(int(want_ttl) if want_ttl is not None
                  else SSH_CERT_DEFAULT_TTL, cap)

        # -- sign material validation BEFORE the audit write --------------------
        try:
            self.ca.ensure_init()
            pub = SshCaAuthority.validate_user_pub(user_pub)
            key_id = "dev_%s" % device_id
            not_before = now - 60
            not_after = now + ttl
        except SshCaError as e:
            return deny(E_CA_FAILED, str(e))

        # -- audit BEFORE signing (card §3.4): the decision is on the chain
        # even if the signing subprocess then dies.
        audit_id = _emit(self.audit, self.store, "ssh_cert_issued",
                         audit_mod.Actor.peer(actor_uuid),
                         {"type": "ssh_cert", "id": key_id},
                         {"ok": True, "src": src, "dst": dst,
                          "principal": principal, "key_id": key_id,
                          "not_before": not_before, "not_after": not_after,
                          "ttl_s": ttl, "source_address": SSH_MESH_CIDR})
        try:
            out = self.ca.sign_user_cert(device_id, principal, pub, ttl,
                                         now=now)
        except SshCaError as e:
            logger.error("sshcert: ssh-keygen signing failed for %s -> %s: %s",
                         src, dst, e)
            return deny(E_CA_FAILED, "signing failed: %s" % e)

        logger.info("sshcert: minted %s for principal %s to %s (serial %d, "
                    "ttl %ds)", key_id, principal, dst, out["serial"], ttl)
        return {"status": "ok", "cert": out["cert"],
                "ca_pub": "\n".join(self.ca.pub_lines()),
                "key_id": out["key_id"], "serial": out["serial"],
                "not_before": out["not_before"],
                "not_after": out["not_after"],
                "policy_version": _policy_context(self.store)[0],
                "audit_id": audit_id}

    def _deny(self, actor_uuid: str, code: str, detail: str,
              facts: Dict[str, Any]) -> Dict[str, Any]:
        """Exactly ONE ssh_cert_denied event per denied request, no cert."""
        _emit(self.audit, self.store, "ssh_cert_denied",
              audit_mod.Actor.peer(actor_uuid),
              {"type": "ssh_cert", "id": str(facts.get("dst") or "unknown")},
              {"ok": False, "error": code, "reason": detail,
               **{k: v for k, v in facts.items() if v is not None}})
        logger.warning("sshcert denied for peer %s: %s (%s)",
                       actor_uuid[:8] if actor_uuid else "?", code, detail)
        return {"status": "error", "code": code, "msg": detail}

    # -- KRL side ---------------------------------------------------------------

    def get_krl(self) -> Dict[str, Any]:
        try:
            # Lazy root (same TOFU pattern as the TLS CA): hosts need KRL +
            # CA material from day one, `ca ssh-init` merely makes it early.
            self.ca.ensure_init()
            version = self.krl.ensure_built()
            with open(self.krl.krl_path, "rb") as f:
                blob = f.read()
        except (SshCaError, OSError) as e:
            return {"status": "error", "code": E_CA_FAILED, "msg": str(e)}
        return {"status": "ok", "version": version,
                "krl": base64.b64encode(blob).decode(),
                "krl_sha256": hashlib.sha256(blob).hexdigest(),
                # Q2 install-host needs BOTH halves of the host material
                # in one peer-gated read: the two CA public lines
                # (TrustedUserCAKeys) and the KRL. Public material, same
                # exposure as the sshcert response's ca_pub.
                "ca_pub": "\n".join(self.ca.pub_lines())}

    def ssh_revoke(self, device_id: Optional[str] = None,
                   serial: Optional[int] = None) -> Dict[str, Any]:
        """Admin revocation. --device names a device_id that must have a
        signed record (revoking an unknown id would silently no-op forever);
        --serial revokes one cert. Returns the new krl_version for the
        ssh_krl_published audit event."""
        if device_id:
            rec = getattr(self.store, "devices", None)
            if rec is None or rec.get(device_id) is None:
                return {"status": "error", "code": "unknown_device",
                        "msg": "no device record for device_id %r"
                               % device_id}
        try:
            self.ca.ensure_init()
            res = self.krl.revoke(device_id=device_id or None, serial=serial)
        except (ValueError, SshCaError) as e:
            return {"status": "error", "code": "bad_request", "msg": str(e)}
        logger.info("sshcert KRL: revoked %s (version %d, %d entries)",
                    "serial:%s" % serial if serial else "id:dev_%s" % device_id,
                    res["version"], res["entries"])
        return {"status": "ok", "krl_version": res["version"],
                "changed": res["changed"], "entries": res["entries"]}


# ---------------------------------------------------------------------------
# Server-side dispatch helpers (one issuer per coordinator state dir so the
# nonce/rate state survives across connections, like the CA cache).
# ---------------------------------------------------------------------------

_ISSUER_LOCK = threading.Lock()
_ISSUERS: Dict[str, SshCertIssuer] = {}


def issuer_for(store: Any, audit: Any = None) -> Optional[SshCertIssuer]:
    path = getattr(store, "peers_file", None) \
        or getattr(getattr(store, "keys", None), "store_file", None)
    if not path:
        return None
    base = os.path.dirname(os.path.abspath(path))
    with _ISSUER_LOCK:
        issuer = _ISSUERS.get(base)
        if issuer is None:
            issuer = SshCertIssuer(store, SshCaAuthority(base), base,
                                   audit=audit)
            _ISSUERS[base] = issuer
        if audit is not None:
            issuer.audit = audit
        return issuer


def _require(store: Any, audit: Any = None) -> Tuple[Optional[SshCertIssuer],
                                                     Optional[Dict[str, Any]]]:
    issuer = issuer_for(store, audit)
    if issuer is None:
        return None, {"status": "error", "code": E_CA_FAILED,
                      "msg": "no local state directory on this coordinator"}
    return issuer, None


def sshcert_dispatch(store: Any, ident_ctx: Dict[str, Any],
                     req: Dict[str, Any], audit: Any = None) -> Dict[str, Any]:
    issuer, err = _require(store, audit)
    if issuer is None:
        assert err is not None
        return err
    return issuer.handle(str(ident_ctx.get("uuid", "")), req)


def get_krl_dispatch(store: Any) -> Dict[str, Any]:
    issuer, err = _require(store)
    if issuer is None:
        assert err is not None
        return err
    return issuer.get_krl()


def ssh_revoke_dispatch(store: Any, req: Dict[str, Any],
                        ctx: Dict[str, Any]) -> Dict[str, Any]:
    issuer, err = _require(store)
    if issuer is None:
        assert err is not None
        return err
    res = issuer.ssh_revoke(device_id=req.get("device"),
                            serial=req.get("serial"))
    if res.get("status") == "ok":
        ctx["krl_version"] = res.get("krl_version")
        ctx["changed"] = res.get("changed")
    return res
