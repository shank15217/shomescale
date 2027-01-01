"""shomescale /api/v1: scoped, authenticated, audited control-plane API (P5).

One listener, two route groups (R4 decision): this module is the HTTP
route group of the SAME R2.1 TLS listener — a connection that negotiates
ALPN ``shomescale-api/1`` is served here; ``shomescale/2`` keeps the
coordination protocol. There is deliberately no second TLS listener and
no plaintext API path: the API is only ever reachable over the TLS gate
(acceptance G4).

Credential model (two types — enrollment/auth keys from R2.4 are a
THIRD type owned by that card; do not merge them):
  * API key      ``ssk_<keyid>_<secret>``  1-90 days, revocable, listed
                 while valid, SHA-256 at rest, revocation effective
                 immediately (single-process store, no cache).
  * OAuth token  ``sat1.<b64 payload>.<b64 sig>`` — client-credentials
                 grant, 1 h lifetime, Ed25519-signed by the R2.2
                 coordinator signing key (self-contained: stateless
                 verify; revoking the CLIENT stops new tokens at once,
                 in-flight tokens age out within <=1 h — documented).

Scopes: ``devices|dns|policy|logs|metrics : read|write`` plus the P6
``devices:keys`` scope — WITHOUT it no device view carries ``pubkey``
("peer pubkey out of the default payload", R4 §6 W5). The browser console
session holds every scope EXCEPT ``devices:keys``; operator API keys can
be issued with it when WireGuard key material is legitimately needed.
Decision (P5): token/webhook MANAGEMENT rides the ``policy`` scope
(credentials & integration config), webhook EVENT READ rides ``logs``.

Audit: every authorized mutating request writes EXACTLY ONE record into
the hash chain (shomescale_audit), enumerated from ROUTES — never a
hand-written list (G8). Webhook delivery carries X-Shomescale-Signature
(HMAC-SHA256 over "<ts>.<event-id>.<body>") and X-Shomescale-Event-Id.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import threading
import time
import urllib.request
from urllib.parse import parse_qs, urlsplit
from typing import Callable, Dict, List, Optional, Tuple

import shared

import shomescale_audit
from shared import atomic_write_json
from shomescale_identity import (SERVER_IDENTITY_FILE, ServerSigningKey,
                                 canonical_bytes)
from shomescale_policy import (PolicyRejected, compile_policy,
                               parse_policy_file as shomescale_policy_parse)
from shomescale_store_acls import AclEngine

logger = logging.getLogger("shomescale-api")

API_PREFIX = "/api/v1"
TOKENS_FILE = "api_tokens.json"
OAUTH_FILE = "oauth_clients.json"
WEBHOOKS_FILE = "webhooks.json"
DNSDOC_FILE = "dns.json"

API_KEY_PREFIX = "ssk_"
API_TOKEN_PREFIX = "sat1."  # noqa: S105 reason="public token format prefix, not a secret value"
TOKEN_SIGNATURE_TYPE = "apitoken"  # noqa: S105 reason="algorithm identifier in the token format, not a secret value"
OAUTH_TOKEN_TTL = 3600          # 1 h (card-fixed)
API_KEY_MIN_DAYS, API_KEY_MAX_DAYS = 1, 90

RESOURCES = ("devices", "dns", "policy", "logs", "metrics")
MODES = ("read", "write")
# P6: privileged extra scope for WireGuard public-key material. Deliberately
# NOT part of the resource x mode product so "read"/"write" listings can
# never grow into it by accident.
KEYS_SCOPE = "devices:keys"
ALL_SCOPES = frozenset(f"{r}:{m}" for r in RESOURCES for m in MODES) | {
    KEYS_SCOPE}

MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 1 * 1024 * 1024

# G4: the API route group exists ONLY behind the TLS gate.
TLS_REQUIRED = (403, {"error": "tls_required",
                      "msg": "the API is only served over the TLS listener "
                             "(ALPN shomescale-api/1)"})


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ApiError(Exception):
    def __init__(self, status: int, body: dict):
        self.status = status
        self.body = body
        super().__init__(json.dumps(body, sort_keys=True))


def _unauthorized(reason: str, msg: str) -> "ApiError":
    return ApiError(401, {"error": "unauthorized", "reason": reason,
                          "msg": msg})


def _forbidden_scope(scope: str) -> "ApiError":
    # The missing scope MUST be named (acceptance L1).
    return ApiError(403, {"error": "insufficient_scope",
                          "required_scope": scope,
                          "msg": f"token lacks required scope '{scope}'"})


def valid_scopes(scopes) -> bool:
    return bool(isinstance(scopes, list) and scopes
                and all(s in ALL_SCOPES for s in scopes))


def _mint_scopes_or_deny(requested, principal: dict, what: str) -> List[str]:
    """R8-P0B: a credential may only mint credentials it could already use.

    Without this containment, ANY policy:write token — or any console
    session — could mint a devices:keys credential (or any other scope)
    and escalate itself from policy management to private-key material.
    Well-formed-but-escalating requests are 403 insufficient_scope naming
    the missing scopes; malformed scope lists stay 400 bad_request.
    """
    if not valid_scopes(requested):
        raise ApiError(400, {"error": "bad_request",
                             "msg": f"scopes must be a non-empty subset "
                                    f"of {sorted(ALL_SCOPES)}"})
    principal_scopes = set(principal.get("scopes") or ())
    missing = sorted(set(requested) - principal_scopes)
    if missing:
        raise ApiError(403, {"error": "insufficient_scope",
                             "missing_scopes": missing,
                             "msg": f"cannot mint {what} with scopes the "
                                    f"caller does not itself hold: "
                                    f"{', '.join(missing)}"})
    return sorted(set(requested))


# ---------------------------------------------------------------------------
# Credential stores (SHA-256 at rest, atomic 0600 write-through)
# ---------------------------------------------------------------------------

def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class _JsonStore:
    """Small locked JSON file store with atomic writes (0600)."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.data: dict = {"items": []}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("items"), list):
                    self.data = d
            except (OSError, ValueError):
                logger.exception("credential store unreadable: %s", self.path)

    def _save_unlocked(self):
        # R11-Q4: single shared atomic writer. This used to be the worst of
        # the four implementations (O_TRUNC on a predictable ".tmp", no
        # fsync at all, chmod AFTER the rename) on the one file where an
        # empty result is worst: admin credentials.
        atomic_write_json(self.path, self.data, mode=0o600, fsync_dir=True,
                          indent=2, sort_keys=True)

    def _find_unlocked(self, item_id: str) -> Optional[dict]:
        for it in self.data["items"]:
            if it.get("id") == item_id:
                return it
        return None


class ApiKeyStore(_JsonStore):
    """Long-lived API keys (1-90 d). Revocation is immediate: the check
    path is an in-process dict hit, so a revoke takes effect on the very
    next request (<< 1 s acceptance)."""

    def create(self, name: str, scopes: List[str], days: int) -> Tuple[dict, str]:
        if not name or not isinstance(name, str):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "name is required"})
        if not valid_scopes(scopes):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": f"scopes must be a non-empty subset "
                                        f"of {sorted(ALL_SCOPES)}"})
        try:
            days = int(days)
        except (TypeError, ValueError):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "days must be an integer"}) from None
        if not API_KEY_MIN_DAYS <= days <= API_KEY_MAX_DAYS:
            raise ApiError(400, {"error": "bad_request",
                                 "msg": f"days must be between "
                                        f"{API_KEY_MIN_DAYS} and "
                                        f"{API_KEY_MAX_DAYS}"})
        key_id = "ak_" + secrets.token_hex(4)
        secret = API_KEY_PREFIX + key_id + "_" + secrets.token_urlsafe(32)
        now = time.time()
        rec = {"id": key_id, "name": name, "scopes": sorted(scopes),
               "created_at": round(now, 3),
               "expires_at": round(now + days * 86400, 3),
               "secret_hash": _hash_secret(secret),
               "key_hint": secret[:12] + "…",
               "revoked_at": None, "last_used_at": None}
        with self.lock:
            self.data["items"].append(rec)
            self._save_unlocked()
        return dict(rec), secret

    def check(self, key_id: str, secret: str) -> dict:
        """Return the live record or raise 401 naming the failure.

        AT REST is sha256 of the FULL bearer token (what a stolen DB lets
        an attacker replay is nothing — the check hashes exactly what the
        wire carries, reconstructed from the fixed token grammar)."""
        with self.lock:
            rec = self._find_unlocked(key_id)
        if rec is None:
            raise _unauthorized("unknown_key", "API key id not found")
        full_token = API_KEY_PREFIX + key_id + "_" + secret
        if not hmac.compare_digest(_hash_secret(full_token),
                                   str(rec.get("secret_hash", ""))):
            raise _unauthorized("bad_key", "API key secret does not match")
        if rec.get("revoked_at"):
            raise _unauthorized("revoked_key", "API key has been revoked")
        if time.time() >= float(rec.get("expires_at", 0)):
            raise _unauthorized("expired_key", "API key has expired")
        now = time.time()
        if now - float(rec.get("last_used_at") or 0) > 30:
            with self.lock:
                rec["last_used_at"] = round(now, 3)
                self._save_unlocked()
        return dict(rec)

    def parse_api_key(self, token: str) -> Tuple[str, str]:
        # ssk_ak_<hex8>_<secret body>; id embedded to route lookups.
        # (token_urlsafe may itself contain '_', so split with maxsplit.)
        if not token.startswith(API_KEY_PREFIX):
            raise _unauthorized("malformed_key", "bad API key format")
        rest = token[len(API_KEY_PREFIX):]
        parts = rest.split("_", 2)
        if len(parts) != 3 or parts[0] != "ak" or not parts[1] or not parts[2]:
            raise _unauthorized("malformed_key", "bad API key format")
        return "ak_" + parts[1], parts[2]

    def rotate(self, key_id: str, days: int) -> Tuple[dict, str]:
        """In-place rotation: same id/name/scopes, fresh secret and
        expiry window. The old secret dies with the save; 'revoke this
        token id' kills the rotated key too (identity is the id)."""
        with self.lock:
            rec = self._find_unlocked(key_id)
            if rec is None:
                raise ApiError(404, {"error": "not_found",
                                     "msg": "no such token"})
            if rec.get("revoked_at"):
                raise ApiError(409, {"error": "token_not_valid",
                                     "msg": "revoked tokens cannot be "
                                            "rotated"})
            secret = (API_KEY_PREFIX + key_id + "_" +
                      secrets.token_urlsafe(32))
            now = time.time()
            rec["secret_hash"] = _hash_secret(secret)
            rec["key_hint"] = secret[:12] + "…"
            rec["expires_at"] = round(now + int(days) * 86400, 3)
            rec["last_used_at"] = None
            self._save_unlocked()
        return dict(rec), secret

    def revoke(self, key_id: str) -> dict:
        with self.lock:
            rec = self._find_unlocked(key_id)
            if rec is None:
                raise ApiError(404, {"error": "not_found",
                                     "msg": "no such token"})
            if not rec.get("revoked_at"):
                rec["revoked_at"] = round(time.time(), 3)
                self._save_unlocked()
        return dict(rec)

    def list(self) -> List[dict]:
        """Every token INCLUDING expired and revoked, with live status —
        'listed while valid' + both failure modes visible (acceptance).
        Never serializes secret_hash."""
        now = time.time()
        out = []
        with self.lock:
            for it in self.data["items"]:
                r = {k: v for k, v in it.items() if k != "secret_hash"}
                if r.get("revoked_at"):
                    r["status"] = "revoked"
                elif now >= float(r.get("expires_at", 0)):
                    r["status"] = "expired"
                else:
                    r["status"] = "valid"
                out.append(r)
        out.sort(key=lambda r: r.get("created_at", 0))
        return out


class OAuthClientStore(_JsonStore):
    """OAuth client credentials (client_id/secret) that mint 1 h tokens."""

    def create(self, name: str, scopes: List[str]) -> Tuple[dict, str]:
        if not name or not valid_scopes(scopes):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "name and a valid scopes[] are "
                                        "required"})
        client_id = "oc_" + secrets.token_hex(6)
        secret = "ocs_" + secrets.token_urlsafe(32)
        rec = {"id": client_id, "name": name, "scopes": sorted(scopes),
               "created_at": round(time.time(), 3),
               "secret_hash": _hash_secret(secret),
               "revoked_at": None}
        with self.lock:
            self.data["items"].append(rec)
            self._save_unlocked()
        return dict(rec), secret

    def verify(self, client_id: str, secret: str) -> dict:
        with self.lock:
            rec = self._find_unlocked(client_id)
        if rec is None or rec.get("revoked_at"):
            raise ApiError(401, {"error": "invalid_client",
                                 "msg": "unknown or revoked client"})
        if not hmac.compare_digest(_hash_secret(secret),
                                   str(rec.get("secret_hash", ""))):
            raise ApiError(401, {"error": "invalid_client",
                                 "msg": "bad client secret"})
        return dict(rec)

    def revoke(self, client_id: str) -> dict:
        with self.lock:
            rec = self._find_unlocked(client_id)
            if rec is None:
                raise ApiError(404, {"error": "not_found",
                                     "msg": "no such client"})
            if not rec.get("revoked_at"):
                rec["revoked_at"] = round(time.time(), 3)
                self._save_unlocked()
        return dict(rec)

    def list(self) -> List[dict]:
        with self.lock:
            return [{k: v for k, v in it.items() if k != "secret_hash"}
                    for it in self.data["items"]]


class TokenEngine:
    """Mint/verify self-contained OAuth access tokens (1 h, Ed25519 by
    the R2.2 coordinator signing key over canonical_bytes('apitoken'))."""

    def __init__(self, signer: ServerSigningKey):
        self.signer = signer

    def issue(self, client_id: str, scopes: List[str],
              ttl: int = OAUTH_TOKEN_TTL) -> Tuple[str, int]:
        payload = {"typ": "sat", "sub": client_id, "scopes": sorted(scopes),
                   "iat": int(time.time()),
                   "exp": int(time.time()) + ttl,
                   "jti": secrets.token_hex(8)}
        sig = self.signer.sign(TOKEN_SIGNATURE_TYPE, payload)
        body = base64.urlsafe_b64encode(
            canonical_bytes(TOKEN_SIGNATURE_TYPE,
                            payload).split(b"|", 2)[-1]).decode().rstrip("=")
        token = (API_TOKEN_PREFIX + body + "." +
                 base64.urlsafe_b64encode(
                     base64.b64decode(sig)).decode().rstrip("="))
        return token, ttl

    def verify(self, token: str) -> dict:
        if not token.startswith(API_TOKEN_PREFIX):
            raise _unauthorized("malformed_token", "bad access token format")
        try:
            body_b64, _, sig_b64 = token[len(API_TOKEN_PREFIX):].partition(".")
            body = base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4))
            sig = base64.b64encode(base64.urlsafe_b64decode(
                sig_b64 + "=" * (-len(sig_b64) % 4))).decode()
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            raise _unauthorized("malformed_token",
                                "access token is not parseable") from None
        if not isinstance(payload, dict) or payload.get("typ") != "sat":
            raise _unauthorized("malformed_token", "bad token envelope")
        if not self.signer.verify(TOKEN_SIGNATURE_TYPE, payload, sig):
            raise _unauthorized("bad_token_signature",
                                "access token signature is not valid")
        if time.time() >= float(payload.get("exp", 0)):
            raise _unauthorized("expired_token", "access token has expired")
        scopes = payload.get("scopes")
        if not valid_scopes(scopes):
            raise _unauthorized("bad_token_scopes", "token scopes invalid")
        return payload


# ---------------------------------------------------------------------------
# Webhooks: HMAC-SHA256 signed deliveries with stable event ids
# ---------------------------------------------------------------------------

SIGNATURE_HEADER = "X-Shomescale-Signature"
EVENT_ID_HEADER = "X-Shomescale-Event-Id"
TIMESTAMP_HEADER = "X-Shomescale-Timestamp"
SIG_TOLERANCE = 300  # s, replay window for the timestamp component


def sign_delivery(secret: str, ts: str, event_id: str, body: bytes) -> str:
    return "v1=" + hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode() + event_id.encode() + b"." + body,
        hashlib.sha256).hexdigest()


def verify_delivery(secret: str, headers: Dict[str, str], body: bytes,
                    now: Optional[float] = None) -> bool:
    """Consumer-side verification. A replayed body with a TAMPERED field
    fails (signature covers the exact bytes); a fresh copy with a new
    event id verifies (dedupe by id is the consumer's ReplayGuard)."""
    sig = headers.get(SIGNATURE_HEADER) or headers.get(SIGNATURE_HEADER.lower())
    eid = headers.get(EVENT_ID_HEADER) or headers.get(EVENT_ID_HEADER.lower())
    ts = headers.get(TIMESTAMP_HEADER) or headers.get(TIMESTAMP_HEADER.lower())
    if not (sig and eid and ts):
        return False
    try:
        if abs((now or time.time()) - float(ts)) > SIG_TOLERANCE:
            return False
    except ValueError:
        return False
    if not sig.startswith("v1="):
        return False
    return hmac.compare_digest(sig[3:],
                               sign_delivery(secret, ts, eid, body)[3:])


class ReplayGuard:
    """Reference consumer-side event-id dedupe (caps memory)."""

    def __init__(self, max_seen: int = 10000):
        self.seen: "set[str]" = set()
        self.max_seen = max_seen

    def accept(self, event_id: str) -> bool:
        if event_id in self.seen:
            return False
        if len(self.seen) >= self.max_seen:
            self.seen.clear()
        self.seen.add(event_id)
        return True


def _event_matches(event_type: str, pattern: str) -> bool:
    """Subscription patterns: exact, dotted-prefix ('device'), or glob
    ('device.*' matches every event under 'device')."""
    if pattern.endswith(".*"):
        return event_type.startswith(pattern[:-1])
    return event_type == pattern or event_type.startswith(pattern + ".")


class WebhookStore(_JsonStore):
    def __init__(self, path: str):
        super().__init__(path)
        # Plaintext delivery secrets exist only in this process-side copy
        # (SHA-256 at rest; lost on restart — re-add the webhook to
        # rotate, same rule as Stripe/Tailscale).
        self.runtime_secrets: Dict[str, str] = {}

    def add(self, url: str, events: List[str],
            name: str = "") -> Tuple[dict, str]:
        try:
            parts = urlsplit(str(url))
            _ = parts.port  # malformed port raises ValueError
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise ValueError("scheme")
        except Exception:
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "url must be an absolute http(s) URL"}) from None
        if not isinstance(events, list) or not events \
                or not all(isinstance(e, str) and e for e in events):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "events must be a non-empty list "
                                        "of strings"})
        hook_id = "wh_" + secrets.token_hex(4)
        secret = "whsec_" + secrets.token_hex(24)
        rec = {"id": hook_id, "name": name or url, "url": url,
               "events": events, "secret_hash": _hash_secret(secret),
               "created_at": round(time.time(), 3), "active": True,
               "delivered": 0, "failed": 0}
        with self.lock:
            self.data["items"].append(rec)
            self._save_unlocked()
        return dict(rec), secret

    def remove(self, hook_id: str) -> dict:
        with self.lock:
            rec = self._find_unlocked(hook_id)
            if rec is None:
                raise ApiError(404, {"error": "not_found",
                                     "msg": "no such webhook"})
            self.data["items"] = [i for i in self.data["items"]
                                  if i.get("id") != hook_id]
            self._save_unlocked()
        return {"id": hook_id, "removed": True}

    def list(self) -> List[dict]:
        with self.lock:
            return [{k: v for k, v in it.items() if k != "secret_hash"}
                    for it in self.data["items"]]

    def _secret_for(self, hook_id: str) -> Optional[str]:
        return self.runtime_secrets.get(hook_id)

    def note_secret(self, hook_id: str, secret: str):
        self.runtime_secrets[hook_id] = secret

    def bump(self, hook_id: str, ok: bool):
        with self.lock:
            rec = self._find_unlocked(hook_id)
            if rec is not None:
                rec["delivered" if ok else "failed"] = \
                    int(rec.get("delivered" if ok else "failed", 0)) + 1
                self._save_unlocked()


class WebhookDispatcher:
    """Background signer+poster. Every event gets ONE stable event id
    shared by the audit record and every delivery header."""

    def __init__(self, hooks: WebhookStore):
        self.hooks = hooks
        self._q: "list[tuple]" = []
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True,
                                            name="shomescale-webhooks")
            self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def enqueue(self, event_id: str, event_type: str, data: dict):
        self._q.append((event_id, event_type, data))
        self._wake.set()

    def _run(self):
        while not self._stop.is_set():
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            while self._q:
                eid, etype, data = self._q.pop(0)
                try:
                    self._deliver(eid, etype, data)
                except Exception:      # never let one event kill the loop
                    logger.exception("webhook delivery %s crashed", eid)

    def _deliver(self, event_id: str, event_type: str, data: dict):
        ts = str(int(time.time()))
        body = json.dumps({"event_id": event_id, "type": event_type,
                           "ts": ts, "data": data},
                          sort_keys=True).encode("utf-8")
        for hook in self.hooks.list():
            if not hook.get("active", True):
                continue
            if not any(_event_matches(event_type, p)
                       for p in hook.get("events", [])):
                continue
            secret = self.hooks._secret_for(hook["id"])
            if not secret:
                logger.warning("webhook %s has no runtime secret; skipped",
                               hook["id"])
                continue
            ok = self._post(hook["url"], body, ts, event_id, secret)
            self.hooks.bump(hook["id"], ok)

    @staticmethod
    def _post(url: str, body: bytes, ts: str, event_id: str,
              secret: str) -> bool:
        req = urllib.request.Request(  # noqa: S310 — fixed http(s)
            url, data=body, method="POST",
            headers={
                "Content-Type": "application/json",
                SIGNATURE_HEADER: sign_delivery(secret, ts, event_id, body),
                EVENT_ID_HEADER: event_id,
                TIMESTAMP_HEADER: ts,
            })
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 reason="webhook URL from operator config; timeout 5s; fail closed on any error"
                return 200 <= resp.status < 300
        except Exception:
            return False


# ---------------------------------------------------------------------------
# DNS document (nameservers / search paths / per-device preferences)
# ---------------------------------------------------------------------------

class DnsDocument(_JsonStore):
    """The P5 dns.json view. When P2's dns.policy branch lands on the
    train, the read side merges that document; the API SHAPE (nameservers
    / search_paths / preferences) stays the contract."""

    def __init__(self, path: str):
        super().__init__(path)
        self.data.setdefault("nameservers", [])
        self.data.setdefault("search_paths", [])
        self.data.setdefault("preferences", {})

    def _copy_unlocked(self) -> dict:
        # NOTE: _JsonStore.lock is NOT reentrant — anything called from a
        # `with self.lock` block must use this, never get().
        return json.loads(json.dumps(self.data))

    def get(self) -> dict:
        with self.lock:
            return self._copy_unlocked()

    def put_global(self, nameservers=None, search_paths=None):
        with self.lock:
            if nameservers is not None:
                self.data["nameservers"] = _validated_ip_list(
                    nameservers, "nameservers")
            if search_paths is not None:
                self.data["search_paths"] = _validated_search_paths(
                    search_paths)
            self._save_unlocked()
            return self._copy_unlocked()

    def put_prefs(self, device_id: str, prefs: dict):
        if not isinstance(prefs, dict):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "preferences must be an object"})
        clean = {"search_paths": _validated_search_paths(
            prefs.get("search_paths", []))}
        if prefs.get("nameservers") is not None:
            clean["nameservers"] = _validated_ip_list(
                prefs["nameservers"], "nameservers")
        with self.lock:
            self.data.setdefault("preferences", {})[device_id] = clean
            self._save_unlocked()
        return clean


def _validated_ip_list(values, field: str) -> List[str]:
    if not isinstance(values, list):
        raise ApiError(400, {"error": "bad_request",
                             "msg": f"{field} must be a list"})
    out = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_address(str(v))))
        except ValueError:
            raise ApiError(400, {"error": "bad_request",
                                 "msg": f"{field} entries must be IP "
                                        f"addresses, got {v!r}"}) from None
    return out


def _validated_search_paths(values) -> List[str]:
    if not isinstance(values, list):
        raise ApiError(400, {"error": "bad_request",
                             "msg": "search_paths must be a list"})
    pat = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
    for v in values:
        if not pat.match(str(v)):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": f"invalid search path {v!r}"})
    return [str(v) for v in values]


# ---------------------------------------------------------------------------
# HTTP micro-layer (stdlib; one request per connection, close after)
# ---------------------------------------------------------------------------

class Request:
    def __init__(self, method, path, query, headers, body):
        self.method = method
        self.path = path
        self.query = query
        self.headers = headers
        self.body = body

    def json(self) -> dict:
        if not self.body:
            return {}
        try:
            d = json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, {"error": "bad_json",
                                 "msg": "request body is not valid JSON"}) from None
        if not isinstance(d, dict):
            raise ApiError(400, {"error": "bad_json",
                                 "msg": "request body must be a JSON object"})
        return d

    def q(self, key: str, default=None):
        vals = self.query.get(key)
        return vals[0] if vals else default


_STATUS_TEXT = {200: "OK", 201: "Created", 204: "No Content",
                400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
                404: "Not Found", 405: "Method Not Allowed",
                409: "Conflict", 500: "Internal Server Error",
                503: "Service Unavailable"}


def read_request(conn: socket.socket) -> Optional[Request]:
    """Parse one HTTP/1.1 request. Returns None on clean EOF (no request)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEADER_BYTES:
            raise ApiError(400, {"error": "header_too_large"})
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise ApiError(400, {"error": "bad_request_line"})
    method, target, _ver = parts
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        k, sep, v = line.partition(":")
        if sep:
            headers[k.strip().lower()] = v.strip()
    body_len = int(headers.get("content-length", "0") or "0")
    if body_len > MAX_BODY_BYTES:
        raise ApiError(413, {"error": "body_too_large"})
    if "transfer-encoding" in headers:
        raise ApiError(411, {"error": "chunked_unsupported"})
    body = rest
    while len(body) < body_len:
        chunk = conn.recv(min(65536, body_len - len(body)))
        if not chunk:
            raise ApiError(400, {"error": "truncated_body"})
        body += chunk
    path, _, qs = target.partition("?")
    query: Dict[str, List[str]] = {}
    if qs:
        query = parse_qs(qs)
    return Request(method.upper(), path, query, headers, body[:body_len])


def send_response(conn: socket.socket, status: int, body: dict,
                  extra_headers: Optional[dict] = None):
    payload = b"" if status == 204 else json.dumps(
        body, sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(len(payload)),
        "Connection": "close",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    headers.update(extra_headers or {})
    head = (f"HTTP/1.1 {status} {_STATUS_TEXT.get(status, 'Status')}\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            + "\r\n").encode("latin-1")
    try:
        conn.sendall(head + payload)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Router (the single enumeration source for the audit-completeness gate)
# ---------------------------------------------------------------------------

class Route:
    def __init__(self, method: str, path: str, scope: Optional[str],
                 mutating: bool, handler: Callable, *,
                 public: bool = False, audit: str = ""):
        self.method = method
        self.path = path  # template: {param} segments
        self.scope = scope
        self.mutating = mutating
        self.handler = handler
        self.public = public
        self.audit = audit or f"{method} {path}"
        # Compile to regex with named groups.
        pattern = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path)
        self.regex = re.compile("^" + API_PREFIX + pattern + "$")


ROUTES: List[Route] = []


def route(method: str, path: str, scope: Optional[str], mutating: bool,
          public: bool = False):
    def deco(fn):
        ROUTES.append(Route(method, path, scope, mutating, fn,
                            public=public))
        return fn
    return deco


def _match(method: str, path: str):
    path_matched = False
    for r in ROUTES:
        m = r.regex.match(path)
        if not m:
            continue
        path_matched = True
        if r.method == method:
            return r, m.groupdict()
    if path_matched:
        raise ApiError(405, {"error": "method_not_allowed"})
    raise ApiError(404, {"error": "not_found"})


# ---------------------------------------------------------------------------
# Dependencies + auth middleware
# ---------------------------------------------------------------------------

class ApiContext:
    """Everything the API needs; built once by server.start_server()."""

    def __init__(self, get_store: Callable, data_dir: str,
                 signing_key: Optional[ServerSigningKey] = None,
                 start_time: Optional[float] = None):
        self.get_store = get_store
        self.data_dir = data_dir
        self.start_time = start_time or time.time()
        signer = signing_key or ServerSigningKey(
            os.path.join(data_dir, SERVER_IDENTITY_FILE))
        self.engine = TokenEngine(signer)
        self.tokens = ApiKeyStore(os.path.join(data_dir, TOKENS_FILE))
        self.clients = OAuthClientStore(os.path.join(data_dir, OAUTH_FILE))
        self.webhooks = WebhookStore(os.path.join(data_dir, WEBHOOKS_FILE))
        self.dispatcher = WebhookDispatcher(self.webhooks)
        self.dns = DnsDocument(os.path.join(data_dir, DNSDOC_FILE))
        self.policy_versions = PolicyVersions(data_dir)
        # R8-P0B: serialises validate->snapshot->replace->reload for the
        # live policy FILE within this process (HA cross-process is the
        # writer lease's job — see _require_policy_writer).
        self.policy_write_lock = threading.Lock()
        self.audit = shomescale_audit.AuditChain(
            os.path.join(data_dir, shomescale_audit.AUDIT_FILENAME))
        self.requests_total = 0
        self.webhook_events_total = 0
        self.version = API_VERSION


# R10-V1 (audit t_1122cfc9 §4): the wire API version TRACKS the release
# version — one source of truth (shared.VERSION), enforced by
# tests/test_release_versioning.py. A future deliberate fork must replace
# BOTH this line and that test with a documented compatibility matrix.
API_VERSION = shared.VERSION


def authenticate(req: Request, ctx: ApiContext) -> dict:
    authz = req.headers.get("authorization", "")
    if not authz.lower().startswith("bearer "):
        raise _unauthorized("missing_bearer",
                            "Authorization: Bearer <api key or access "
                            "token> is required")
    token = authz[7:].strip()
    if token.startswith(API_KEY_PREFIX):
        key_id, secret = ctx.tokens.parse_api_key(token)
        rec = ctx.tokens.check(key_id, secret)
        return {"type": "api_key", "id": rec["id"], "name": rec.get("name"),
                "scopes": set(rec["scopes"])}
    payload = ctx.engine.verify(token)
    return {"type": "oauth_token", "id": payload.get("sub"),
            "name": None, "scopes": set(payload.get("scopes", []))}


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------

def _store_or_503(ctx: ApiContext):
    store = ctx.get_store()
    if store is None:
        raise ApiError(503, {"error": "store_unavailable",
                             "msg": "coordinator is a read-only replica"})
    return store


def _finite_view(value, _depth: int = 0):
    """Strip non-finite floats (NaN/±Infinity) from a semi-trusted stored
    structure at the READ boundary. A JSON-backend peers.json written by an
    older build — or hand-edited — may already contain bare NaN literals
    (json.loads accepts them); emitting them would make the response
    unparseable for a browser JSON.parse (FINDING-R7-A). Finite values
    round-trip unchanged; depth is capped so a hostile store file cannot
    drive unbounded recursion (real telemetry nests <=4 deep)."""
    if isinstance(value, float):
        return None if not math.isfinite(value) else value
    if isinstance(value, dict):
        if _depth >= 6:
            return {}
        out = {}
        for key, val in value.items():
            cleaned = _finite_view(val, _depth + 1)
            if cleaned is None and isinstance(val, float):
                continue  # drop the non-finite entry entirely
            out[key] = cleaned
        return out
    if isinstance(value, list):
        if _depth >= 6:
            return []
        items = []
        for val in value:
            cleaned = _finite_view(val, _depth + 1)
            if cleaned is None and isinstance(val, float):
                continue
            items.append(cleaned)
        return items
    return value


def _device_public(uid: str, info: dict, store,
                   include_keys: bool = False) -> dict:
    """Device view. PRIVATE key material is never part of it (G1); the
    WireGuard public key appears ONLY when the caller holds the
    ``devices:keys`` scope (P6: pubkey is out of the default payload).
    CALLER MUST HOLD store.lock (PeersStore.lock is non-reentrant;
    _is_revoked_unlocked is used)."""
    rec: dict = {}
    try:
        if info.get("device_id"):
            rec = store.devices.get(info["device_id"]) or {}
    except Exception:
        rec = {}
    view = {
        "id": uid,
        "device_id": info.get("device_id") or "",
        "name": info.get("name"),
        "internal_ip": info.get("internal_ip"),
        "endpoint": info.get("endpoint"),
        "online": bool(info.get("online")),
        "revoked": store._is_revoked_unlocked(uid),
        "legacy_escrow": bool(info.get("legacy_escrow")),
        "tags": rec.get("tags", []),
        "registered_at": info.get("registered_at", 0),
        "last_seen": info.get("last_hello", 0),
        # R7-T1 telemetry: client self-reports (sanitized at write time
        # by record_path / record_netcheck). Diagnostics only — never
        # part of the netmap or peer distribution. _finite_view is the
        # read boundary for stores already poisoned before the gate fix.
        "paths": _finite_view(info.get("paths") or {}),
        "paths_updated": _finite_view(info.get("paths_updated", 0)),
        "netcheck": _finite_view(info.get("netcheck")),
        "netcheck_updated": _finite_view(info.get("netcheck_updated", 0)),
        # R7-T4 telemetry: bounded v1 hello self-report (sanitized at the
        # server gate by shared.telemetry_sanitize). Diagnostics only.
        "telemetry": _finite_view(info.get("telemetry")),
        "telemetry_updated": _finite_view(info.get("telemetry_updated", 0)),
        "observed_endpoint": info.get("observed_endpoint"),
        "observed_last_seen": info.get("observed_last_seen", 0),
    }
    if include_keys:
        view["pubkey"] = info.get("pubkey")
    return view


def _matches_filters(d: dict, q: str, tag: str, online: Optional[bool],
                     revoked: Optional[bool]) -> bool:
    if q:
        hay = " ".join(str(d.get(k) or "") for k in
                       ("name", "id", "device_id", "internal_ip",
                        "endpoint")).lower()
        if q.lower() not in hay:
            return False
    if tag and tag not in (d.get("tags") or []):
        return False
    if online is not None and bool(d.get("online")) != online:
        return False
    if revoked is not None and bool(d.get("revoked")) != revoked:
        return False
    return True


def _tri(v) -> Optional[bool]:
    """Parse an optional tri-state query flag ('true'/'false'/absent)."""
    if v is None or v == "":
        return None
    s = str(v).lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    raise ApiError(400, {"error": "bad_request",
                         "msg": "flag must be true or false"})


@route("GET", "/devices", "devices:read", False)
def h_devices_list(req, ctx, p, principal):
    store = _store_or_503(ctx)
    keys = KEYS_SCOPE in principal["scopes"]
    with store.lock:
        items = [_device_public(uid, dict(info), store,
                                include_keys=keys)
                 for uid, info in store.peers.items()]
    items.sort(key=lambda d: (d["revoked"], d["name"] or ""))
    # P6: server-side filtering BEFORE pagination — a filtered page must
    # never be silently short, and 'total' means 'matching this filter'.
    items = [d for d in items
             if _matches_filters(d, str(req.q("q", "") or ""),
                                 str(req.q("tag", "") or ""),
                                 _tri(req.q("online")),
                                 _tri(req.q("revoked")))]
    limit = min(int(req.q("limit", 200) or 200), 2000)
    offset = max(int(req.q("offset", 0) or 0), 0)
    return 200, {"devices": items[offset:offset + limit],
                 "total": len(items), "offset": offset, "limit": limit}


def _find_uid(store, ident: str) -> str:
    uid = store.name_index.get(ident) or (ident if ident in store.peers
                                          else None)
    if uid is None:
        rec = store.devices.get(ident)
        if rec:
            uid = rec.get("uid")
    if not isinstance(uid, str) or uid not in getattr(store, "peers", {}):
        raise ApiError(404, {"error": "not_found",
                             "msg": "no such device"})
    return uid


@route("GET", "/devices/{id}", "devices:read", False)
def h_devices_get(req, ctx, p, principal):
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    with store.lock:
        info = store.peers.get(uid)
        if info is None:
            raise ApiError(404, {"error": "not_found",
                                 "msg": "no such device"})
        return 200, _device_public(uid, dict(info), store,
                                   include_keys=KEYS_SCOPE
                                   in principal["scopes"])


# ---------------------------------------------------------------------------
# R7-T3: "why is this pair relayed?" diagnostics (read-only)
#
# Derives a human-readable answer from the R7-T1 telemetry fields exposed on
# the device view (paths / netcheck self-reports, sanitized at write time by
# record_path / record_netcheck). Diagnostics ONLY: path selection never
# reads these values and a client may claim anything about its NAT — the
# verdict is labelled by the data's provenance and carries last-update ages
# so operators can tell fresh truth from stale claim. Old clients that never
# reported render as "unknown", never as an error. No key material is ever
# included (the diagnostics view never takes the devices:keys exception).

_TIER_RANK = {"DIRECT_LAN": 0, "DIRECT_WAN": 1, "PEER_RELAY": 2,
              "DERP_RELAY": 3, "BLOCKED": 4}
_RELAY_TIERS = ("PEER_RELAY", "DERP_RELAY")
_DIRECT_TIERS = ("DIRECT_LAN", "DIRECT_WAN")
_NAT_BOOL_KEYS = ("udp", "udp_blocked", "ipv6_supported",
                  "mapping_varies_by_dest", "hairpin")
_NAT_STR_KEYS = ("ipv4", "ipv6", "port_mapping", "nat_type",
                 "port_mapping_endpoint")


def _diag_num(value):
    """Finite numeric telemetry value or None (bool is an int subclass —
    reject). Non-finite floats are rejected here because a JSON-backend
    store file may already contain a bare NaN literal (json.loads accepts
    it); this is the read boundary that keeps it out of API responses."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value):
        return None
    return value


def _diag_str(value):
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    if "\n" in value or "\r" in value:
        return None
    return value


def _diag_bool(value):
    return value if isinstance(value, bool) else None


def _diag_scalars(value, max_keys=16):
    """Keep only JSON-scalar entries (bounded strings) from a client dict."""
    out = {}
    if not isinstance(value, dict):
        return out
    for key, val in list(value.items())[:max_keys]:
        key = _diag_str(key)
        if key is None:
            continue
        if isinstance(val, bool) or val is None:
            out[key] = val
        elif isinstance(val, (int, float)):
            if math.isfinite(val):
                out[key] = val
        else:
            text = _diag_str(val)
            if text is not None:
                out[key] = text
    return out


def _nat_summary(netcheck):
    src = netcheck if isinstance(netcheck, dict) else {}
    out = {key: _diag_bool(src.get(key)) for key in _NAT_BOOL_KEYS}
    out.update({key: _diag_str(src.get(key)) for key in _NAT_STR_KEYS})
    return out


def _diag_age(ts_value, now):
    ts_value = _diag_num(ts_value)
    if ts_value is None or ts_value <= 0:
        return None
    return round(max(0.0, now - ts_value), 1)


def _peer_verdict(state):
    if state in _DIRECT_TIERS:
        return "direct"
    if state in _RELAY_TIERS:
        return "relay"
    if state == "BLOCKED":
        return "blocked"
    return "unknown"


def _peer_reasons(peer, nat):
    """Human-readable why for one peer-path, from tier + NAT evidence.

    Every string embeds only bounded, sanitized telemetry text — safe as
    JSON data; the console renders with textContent only."""
    reasons = []
    state = peer["state"]
    if state in _DIRECT_TIERS:
        return reasons
    if state is None:
        reasons.append("Device reported no ladder state for this peer "
                       "(old client, or telemetry not uploaded yet).")
    elif state not in _TIER_RANK:
        reasons.append("Reported ladder tier is not a known rung: " +
                       state + " (old client or newer protocol?).")
    if nat.get("mapping_varies_by_dest") is True:
        reasons.append("Mapping varies by destination (endpoint-dependent "
                       "NAT): a hole punched for one peer does not work "
                       "for others.")
    if nat.get("nat_type") not in (None, "unknown"):
        reasons.append("Device reports NAT type: " + nat["nat_type"] + ".")
    if nat.get("udp_blocked") is True or nat.get("udp") is False:
        reasons.append("UDP is blocked or unreachable from this device.")
    if nat.get("hairpin") is False:
        reasons.append("NAT hairpinning failed: the device cannot loop "
                       "back to itself through its own NAT mapping.")
    if state in _RELAY_TIERS:
        fails = peer["fails"]
        cooldown = peer["cooldown"]
        if fails is not None and fails > 0:
            reasons.append(str(int(fails)) + " consecutive direct-path "
                           "failures; the ladder demoted this peer to "
                           "relay.")
        if cooldown is not None and cooldown > 0:
            reasons.append("Direct rung in cooldown (~" +
                           str(int(cooldown)) + "s until the next "
                           "promotion attempt).")
        if not any("ladder demoted" in r for r in reasons):
            reasons.append("Direct rungs never became healthy (see "
                           "evidence: last handshake age / rx counters).")
    elif state == "BLOCKED":
        reasons.append("All ladder rungs failed — peer is BLOCKED; no "
                       "path carries traffic.")
    return reasons


def _peer_diagnostics(name, snap, nat):
    snap = snap if isinstance(snap, dict) else {}
    evidence = _diag_scalars(snap.get("evidence"))
    fails = _diag_num(evidence.get("consecutive_failures"))
    if fails is None:
        fails = _diag_num(snap.get("fails"))
    peer = {
        "peer": name,
        "state": _diag_str(snap.get("state")),
        "verdict": _peer_verdict(_diag_str(snap.get("state"))),
        "aim": _diag_str(snap.get("aim")),
        "aim_endpoint": _diag_str(snap.get("aim_endpoint")),
        "endpoint": _diag_str(evidence.get("endpoint")),
        "ladder": ([_diag_str(entry) for entry in ladder_in[:16]
                    if _diag_str(entry) is not None]
                   if isinstance(ladder_in := snap.get("ladder"), list)
                   else []),
        "fails": fails,
        "cooldown": _diag_num(snap.get("cooldown")),
        "last_transition": _diag_num(snap.get("last_transition")),
        "evidence": evidence,
    }
    peer["relay_in_use"] = peer["verdict"] == "relay"
    peer["reasons"] = _peer_reasons(peer, nat)
    return peer


def build_diagnostics(view: dict, now: Optional[float] = None) -> dict:
    """Assemble the 'why is this pair relayed?' answer for one device view.

    ``view`` is a public device view (``_device_public`` shape, R7-T1
    telemetry fields). Pure function — ``now`` injectable for tests."""
    now = time.time() if now is None else float(now)
    paths_in = view.get("paths")
    paths = paths_in if isinstance(paths_in, dict) else {}
    netcheck = view.get("netcheck") if isinstance(view.get("netcheck"),
                                                  dict) else None
    nat = _nat_summary(netcheck)
    peers = [_peer_diagnostics((_diag_str(name) or "peer")[:64], snap, nat)
             for name, snap in sorted(paths.items(),
                                      key=lambda kv: str(kv[0]))[:256]]
    ranked = [_TIER_RANK.get(p["state"], -1) for p in peers]
    ranked = [r for r in ranked if r >= 0]
    if ranked:
        worst = max(ranked)
        verdict = {0: "direct", 1: "direct", 2: "relay", 3: "relay",
                   4: "blocked"}[worst]
    elif peers:
        verdict = "unknown"
    else:
        verdict = "unknown"
    has_paths = bool(paths)
    has_netcheck = netcheck is not None and any(
        v is not None for v in netcheck.values())
    if has_paths and has_netcheck:
        telemetry = "full"
    elif has_paths or has_netcheck:
        telemetry = "partial"
    else:
        telemetry = "absent"
    ts = {
        "paths": _diag_num(view.get("paths_updated")) or 0,
        "netcheck": _diag_num(view.get("netcheck_updated")) or 0,
        "last_seen": _diag_num(view.get("last_seen")) or 0,
        "observed": _diag_num(view.get("observed_last_seen")) or 0,
    }
    return {
        "id": view.get("id"),
        "name": _diag_str(view.get("name")),
        "online": bool(view.get("online")),
        "revoked": bool(view.get("revoked")),
        "verdict": verdict,
        "telemetry": telemetry,
        "peers_reported": len(peers),
        "peers_relayed": sum(1 for p in peers if p["relay_in_use"]),
        "peers_unknown": sum(1 for p in peers if p["verdict"] == "unknown"),
        "peers": peers,
        "nat": nat,
        "observed_endpoint": _diag_str(view.get("observed_endpoint")),
        "updated": ts,
        "ages": {key: _diag_age(value, now) for key, value in ts.items()},
        "generated_at": round(now, 1),
    }


def _diagnostics_overview_row(diag: dict) -> dict:
    return {
        "id": diag["id"],
        "name": diag["name"],
        "online": diag["online"],
        "revoked": diag["revoked"],
        "verdict": diag["verdict"],
        "telemetry": diag["telemetry"],
        "peers_reported": diag["peers_reported"],
        "peers_relayed": diag["peers_relayed"],
        "peers_unknown": diag["peers_unknown"],
        "nat_type": diag["nat"]["nat_type"],
        "ages": {"paths": diag["ages"]["paths"],
                 "netcheck": diag["ages"]["netcheck"]},
    }


@route("GET", "/diagnostics", "devices:read", False)
def h_diagnostics_overview(req, ctx, p, principal):
    """Fleet-wide 'who is relayed and why' rows (read-only, no keys)."""
    store = _store_or_503(ctx)
    with store.lock:
        items = [_device_public(uid, dict(info), store)
                 for uid, info in store.peers.items()]
    now = time.time()
    rows = [_diagnostics_overview_row(build_diagnostics(d, now=now))
            for d in items]
    q = str(req.q("q", "") or "").lower()
    if q:
        rows = [r for r in rows
                if q in " ".join(str(r.get(k) or "") for k in
                                 ("name", "id", "verdict",
                                  "nat_type")).lower()]
    verdict_filter = str(req.q("verdict", "") or "").lower()
    if verdict_filter:
        rows = [r for r in rows if r["verdict"] == verdict_filter]
    # Relayed/blocked pairs first — they are the ones someone asks about.
    rows.sort(key=lambda r: (-{"blocked": 2, "relay": 1}.get(r["verdict"],
                                                            0),
                             r["name"] or ""))
    limit = min(int(req.q("limit", 200) or 200), 2000)
    offset = max(int(req.q("offset", 0) or 0), 0)
    return 200, {"devices": rows[offset:offset + limit],
                 "total": len(rows), "offset": offset, "limit": limit}


@route("GET", "/devices/{id}/diagnostics", "devices:read", False)
def h_device_diagnostics(req, ctx, p, principal):
    """Per-device 'why relayed?' detail. Never carries key material —
    devices:keys scope is deliberately NOT consulted."""
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    with store.lock:
        info = store.peers.get(uid)
        if info is None:
            raise ApiError(404, {"error": "not_found",
                                 "msg": "no such device"})
        view = _device_public(uid, dict(info), store)
    return 200, build_diagnostics(view)


@route("PATCH", "/devices/{id}", "devices:write", True)
def h_devices_patch(req, ctx, p, principal):
    store = _store_or_503(ctx)
    body = req.json()
    uid = _find_uid(store, p["id"])
    fields = {}
    if "name" in body:
        name = body["name"]
        if not isinstance(name, str) or not re.match(
                r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", name):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "invalid device name"})
        fields["name"] = name
    if "tags" in body:
        if not isinstance(body["tags"], list) or not all(
                isinstance(t, str) and 0 < len(t) <= 64
                for t in body["tags"]):
            raise ApiError(400, {"error": "bad_request",
                                 "msg": "tags must be a list of short "
                                        "strings"})
        fields["tags"] = body["tags"]
    if not fields:
        raise ApiError(400, {"error": "bad_request",
                             "msg": "no supported fields in body"})
    renamed = api_update_device(store, uid, fields)
    return 200, {"updated": True, "device": renamed}


def api_update_device(store, uid: str, fields: dict) -> dict:
    """Rename/tags for a device, maintaining the store's name index and
    the signed device record where present. Lives HERE (not in
    shomescale_store.py) to keep the hot merge surface small; it only
    uses store lock/peers/name_index/devices — documented dependencies."""
    with store.lock:
        info = store.peers.get(uid)
        if info is None:
            raise ApiError(404, {"error": "not_found"})
        if "name" in fields:
            new = fields["name"]
            if new != info["name"]:
                if store._name_taken(new):
                    raise ApiError(409, {"error": "name_taken",
                                         "msg": "device name exists"})
                store.name_index.pop(info["name"], None)
                info["name"] = new
                store.name_index[new] = uid
        if "tags" in fields and info.get("device_id"):
            rec = store.devices.get(info["device_id"])
            if rec is not None:
                # Refresh the signed device record so name/tags changes
                # carry the coordinator signature (R2.2 record shape).
                rec = dict(rec)
                if "tags" in fields:
                    rec["tags"] = fields["tags"]
                rec["name"] = info["name"]
                store.devices.bind(
                    info["device_id"], rec.get("uid", uid),
                    rec.get("device_pub", ""), rec.get("node_pub", ""),
                    info["name"], tags=rec["tags"],
                    owner=rec.get("owner", ""),
                    not_before=rec.get("not_before", 0),
                    not_after=rec.get("not_after", 0))
        store._save_unlocked()
        store._bump_unlocked()
        return _device_public(uid, dict(info), store)


@route("DELETE", "/devices/{id}", "devices:write", True)
def h_devices_delete(req, ctx, p, principal):
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    ok, resp = store.revoke_peer(uid)
    if not ok:
        raise ApiError(409, {"error": "revoke_failed", "detail": resp})
    return 200, {"revoked": True, "id": uid}


@route("POST", "/devices/{id}/approve", "devices:write", True)
def h_devices_approve(req, ctx, p, principal):
    """Console 'approve device': the admin-side gate flip.

    shomescale has no pending-enrolment device state (registration is
    automatic; the ADMIN GATE is what makes power effective). Approving
    therefore = (a) unrevoke if the device was removed, and (b) approve
    every route advertisement the device has pending at the route gate
    (shomescale_routes T2/T3 validation still applies per prefix — a
    conflicting prefix is refused, not forced). This is the documented
    answer for R4 §6 W5 'approve device'; it never invents a state the
    coordination plane does not have.
    """
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    unrevoked = False
    with store.lock:
        was_revoked = store._is_revoked_unlocked(uid)
    if was_revoked:
        ok, resp = store.unrevoke_peer(uid)
        if not ok:
            raise ApiError(409, {"error": "unrevoke_failed", "detail": resp})
        unrevoked = True
    approved, refused = [], []
    for row in store.list_routes():
        if row["uuid"] != uid or row["approved"]:
            continue
        ok, resp = store.approve_route(uid, row["cidr"],
                                       mode=row.get("mode") or "nat")
        if ok:
            approved.append(row["cidr"])
        else:
            refused.append({"cidr": row["cidr"],
                            "reason": (resp or {}).get("error",
                                                       "approval_refused")})
    return 200, {"id": uid, "unrevoked": unrevoked,
                 "approved_routes": approved, "refused_routes": refused}


# ---------------------------------------------------------------------------
# S3-B exit nodes (console/API surface; same store gates as the admin-hmac
# trio — approval validation, directory-server refusal and the policy
# offering gate all live in shomescale_exit, this is a thin transport).
# ---------------------------------------------------------------------------

@route("GET", "/exits", "devices:read", False)
def h_exits_list(req, ctx, p, principal):
    store = _store_or_503(ctx)
    if not hasattr(store, "list_exits"):
        raise ApiError(409, {"error": "exit_nodes_unsupported",
                             "detail": "JSON store backend required"})
    return 200, {"exits": store.list_exits(), "epoch": store.epoch}


@route("POST", "/devices/{id}/exit/approve", "devices:write", True)
def h_devices_exit_approve(req, ctx, p, principal):
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    ok, resp = store.approve_exit(uid)
    if not ok:
        resp = resp or {}
        raise ApiError(int(resp.get("http_status") or 409),
                       {"error": resp.get("code", "approval_refused"),
                        "detail": resp})
    return 200, resp


@route("POST", "/devices/{id}/exit/revoke", "devices:write", True)
def h_devices_exit_revoke(req, ctx, p, principal):
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    ok, resp = store.revoke_exit(uid)
    if not ok:
        resp = resp or {}
        raise ApiError(int(resp.get("http_status") or 409),
                       {"error": resp.get("code", "revocation_refused"),
                        "detail": resp})
    return 200, resp


@route("GET", "/dns", "dns:read", False)
def h_dns_get(req, ctx, p, principal):
    _store_or_503(ctx)
    return 200, ctx.dns.get()


@route("PUT", "/dns", "dns:write", True)
def h_dns_put(req, ctx, p, principal):
    _store_or_503(ctx)
    body = req.json()
    doc = ctx.dns.put_global(nameservers=body.get("nameservers"),
                             search_paths=body.get("search_paths"))
    return 200, doc


@route("PUT", "/devices/{id}/dns", "dns:write", True)
def h_dns_prefs_put(req, ctx, p, principal):
    store = _store_or_503(ctx)
    uid = _find_uid(store, p["id"])
    prefs = ctx.dns.put_prefs(uid, req.json())
    return 200, {"id": uid, "preferences": prefs}


@route("GET", "/policy", "policy:read", False)
def h_policy_get(req, ctx, p, principal):
    store = _store_or_503(ctx)
    path = _policy_path(store)
    doc = {"groups": {}, "isolate": []}
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as err:
            raise ApiError(500, {"error": "policy_unreadable",
                                 "msg": "ACL document could not be read"}) from err
    return 200, {"document": doc, "epoch": store.epoch}


# ---------------------------------------------------------------------------
# R8-P0B: policy document commit machinery (PUT and revert share it).
#
# The OLD flow wrote the candidate to the live path (tmp+os.replace) BEFORE
# any validation, then called store.reload_acls() and IGNORED its False.
# An invalid v3 document therefore stayed on disk behind a 200: the engine
# kept serving last-good only until the NEXT restart, where
# PolicyEngine.deny_all() turned the typo into a tailnet-wide outage. The
# new flow is validate-then-swap: compile the candidate from a temp file,
# touch the live file only once it compiles, honour the writer lease, and
# ROLL the bytes back if the engine still refuses to reload.
# ---------------------------------------------------------------------------

def _policy_path(store) -> Optional[str]:
    """Live policy path, for BOTH engine flavours. A PolicyEngine (v3)
    carries no .acls_file — the PolicyManager owns the path there."""
    path = getattr(store.acls, "acls_file", None)
    if path:
        return path
    mgr = getattr(store, "policy_manager", None)
    return getattr(mgr, "path", None) if mgr is not None else None


def _require_policy_writer(store, action: str) -> None:
    """Policy files are tailnet state: a standby front that does not hold
    the writer lease MUST NOT replace the live document (two writers on one
    file is exactly what S6b exists to prevent)."""
    gate = getattr(store, "_require_writer", None)
    if gate is None:
        return
    ref = gate(action)
    if ref:
        _ok, payload = ref
        raise ApiError(int(payload.get("code") or 503),
                       {"error": str(payload.get("reason")
                                     or "writer_lease_unconfirmed"),
                        "msg": str(payload.get("msg")
                                   or "writer lease not held")})


def _validate_policy_candidate(store, live_path: str, data: bytes) -> None:
    """Compile the candidate document from a temp sibling of the live file
    WITHOUT touching it. v3 documents must compile against the live device
    facts; unparseable/v3-invalid candidates are 4xx with the precise
    engine detail. Non-v3 (legacy groups/isolate) documents keep the
    existing shape semantics AND are checked against the legacy engine's
    structural rules (AclEngine._parse_dict: every rule and isolate entry
    must be a dict, groups/rules/isolate of the right container type) —
    exactly what try_reload_acls() will enforce on the written bytes, so a
    structurally invalid legacy document is a 4xx client error here rather
    than a 500 rollback after the swap."""
    cand = "%s.candidate.%d.%d" % (live_path, os.getpid(),
                                   threading.get_ident())
    try:
        with open(cand, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            doc = shomescale_policy_parse(cand)[0]
        except PolicyRejected as err:
            raise ApiError(400, {"error": "policy_rejected",
                                 "msg": str(err)}) from err
        if (getattr(store, "policy_manager", None) is None
                and isinstance(doc, dict)):
            # Engine-compatibility guard (t_073f28ef, option (a)): the
            # legacy AclEngine interprets ONLY groups/rules/isolate and
            # silently ignores every other top-level section, so a
            # candidate carrying anything else (version 3, a version-
            # stripped grants doc, a groups+grants hybrid, foreign or
            # junk keys) would land on the live path while the serving
            # plane keeps enforcing something else — the 200-with-
            # allow-all class. Reject before any write/snapshot/epoch
            # change. PUT and revert share this funnel, so a revert of
            # stored v3 bytes on a legacy-started server 409s too.
            # Engine mismatch dominates content validity here: an
            # invalid v3 doc on a legacy server is 409, not 422.
            foreign = sorted(set(doc) - {"groups", "rules", "isolate"})
            if foreign:
                raise ApiError(409, {
                    "error": "engine_mismatch",
                    "msg": "server is serving the legacy ACL engine; "
                           "candidate declares sections the legacy engine "
                           "cannot enforce: %s. Adopting policy-v3 "
                           "requires replacing the policy file and "
                           "restarting the server (engine is selected at "
                           "startup). No bytes were written."
                           % ", ".join(foreign),
                    "offending_sections": foreign,
                })
        if isinstance(doc, dict) and doc.get("version") == 3:
            devices_fn = getattr(store, "_policy_devices", None)
            try:
                compile_policy(cand,
                               devices=devices_fn() if devices_fn else [])
            except PolicyRejected as err:
                raise ApiError(422, {"error": "policy_rejected",
                                     "msg": str(err),
                                     "error_path": getattr(err, "path",
                                                           None)}) from err
        else:
            # Legacy candidate: the serving engine on this server is
            # AclEngine (the store only builds a PolicyManager for v3), so
            # enforce AclEngine's own load-time structural semantics now.
            legacy_err = AclEngine.validate_text(
                data.decode("utf-8", "replace"))
            if legacy_err is not None:
                raise ApiError(400, {"error": "policy_rejected",
                                     "msg": legacy_err})
    finally:
        try:
            os.unlink(cand)
        except OSError:
            pass


def _atomic_write_policy(path: str, data: bytes) -> None:
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _commit_policy_document(ctx: "ApiContext", store, data: bytes,
                            principal: dict, cause: str) -> dict:
    """Lease-gated, validate-then-swap write of a policy document.

    Returns the snapshot entry for the document this write displaces
    ({} when the live file did not exist). Raises 4xx/5xx ApiError on any
    rejection WITHOUT leaving new bytes on the live path; if the engine
    still refuses the freshly-written (compiled-clean) document, the
    previous bytes are restored and a 500 is returned."""
    path = _policy_path(store)
    if not path:
        raise ApiError(409, {"error": "policy_file_unconfigured",
                             "msg": "server has no --acls path"})
    _require_policy_writer(store, cause)
    _validate_policy_candidate(store, path, data)
    with ctx.policy_write_lock:
        try:
            with open(path, "rb") as f:
                previous = f.read()
        except OSError:
            previous = None
        superseded = ctx.policy_versions.snapshot_file(path, principal,
                                                       cause) or {}
        _atomic_write_policy(path, data)
        ok, res = store.try_reload_acls()
        if not ok:
            if previous is not None:
                _atomic_write_policy(path, previous)
                store.try_reload_acls()
            raise ApiError(500, {
                "error": "policy_reload_failed",
                "msg": "policy engine refused the written document; the "
                       "previous bytes have been restored",
                "detail": res})
        if getattr(store, "policy_manager", None) is None:
            # Legacy AclEngine path: reload_and_diff() does NOT bump the
            # store epoch the way reload_acls() did; keep that contract.
            store.next_epoch()
    return superseded


@route("PUT", "/policy", "policy:write", True)
def h_policy_put(req, ctx, p, principal):
    store = _store_or_503(ctx)
    doc = req.json()  # must be the ACL JSON object itself
    if not isinstance(doc, dict) or not isinstance(doc.get("groups", {}),
                                                  dict) or not isinstance(
            doc.get("isolate", []), list):
        raise ApiError(400, {"error": "bad_request",
                             "msg": "policy document needs dict "
                                    "'groups' and list 'isolate'"})
    superseded = _commit_policy_document(
        ctx, store, (json.dumps(doc, indent=2) + "\n").encode("utf-8"),
        principal, "replaced-by-PUT")
    # Link the audit record to the version this write displaced, so the
    # console audit view can offer "undo to here" (revert-from-audit).
    req.audit_detail = {"superseded_version": superseded.get("id")}
    return 200, {"updated": True, "epoch": store.epoch,
                 "superseded_version": superseded.get("id")}


# --- policy history & revert (P6) -------------------------------------------
#
# Model: every SUPERSEDED policy document is stored byte-exact before the
# write that replaces it (content-addressed blob + JSONL-free JSON index).
# The live file is the current state; history holds everything it grew out
# of, including documents displaced by a revert itself — history is
# append-only, so nothing is ever lost by reverting. Revert then restores
# the stored bytes verbatim (no JSON re-serialisation: byte-identical is
# the acceptance criterion) and, being a mutating route, audited exactly
# like any other write.

POLICY_VERSIONS_FILE = "policy_versions.json"


class PolicyVersions:
    """Byte-exact history of the policy document (P6 revert support)."""

    def __init__(self, data_dir: str):
        self.index_path = os.path.join(data_dir, POLICY_VERSIONS_FILE)
        self.blob_dir = os.path.join(data_dir, "policy_versions")
        self.lock = threading.Lock()
        os.makedirs(self.blob_dir, exist_ok=True)
        self._index: List[dict] = self._load()

    def _load(self) -> List[dict]:
        try:
            with open(self.index_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save_unlocked(self):
        # R11-Q4: single shared atomic writer (was plain open("w") on a
        # predictable ".tmp", no fsync, chmod after rename).
        atomic_write_json(self.index_path, self._index, mode=0o600,
                          fsync_dir=True, indent=2)

    def snapshot_bytes(self, data: bytes, principal: dict,
                       cause: str) -> dict:
        """Store one superseded document. Returns the version entry."""
        sha = hashlib.sha256(data).hexdigest()
        entry = {
            "id": "pv_" + sha[:16],
            "sha256": sha,
            "size": len(data),
            "saved_at": round(time.time(), 3),
            "cause": cause,
            "actor": (principal or {}).get("name")
                     or (principal or {}).get("id"),
        }
        blob = os.path.join(self.blob_dir, sha)
        with self.lock:
            if not os.path.exists(blob):
                with open(blob, "wb") as f:
                    f.write(data)
                try:
                    os.chmod(blob, 0o600)
                except OSError:
                    pass
            if not self._index or self._index[-1]["sha256"] != sha:
                self._index.append(entry)
                self._save_unlocked()
            return entry

    def snapshot_file(self, path: str, principal: dict,
                      cause: str) -> Optional[dict]:
        """Snapshot the on-disk document if it exists (first-ever write
        records the genesis document as the first history entry)."""
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return None
        return self.snapshot_bytes(data, principal, cause)

    def get_entry(self, version_id: str) -> dict:
        for e in reversed(self._index):
            if e["id"] == version_id:
                return e
        raise ApiError(404, {"error": "version_not_found",
                             "msg": f"no policy version {version_id!r}"})

    def read_bytes(self, entry: dict) -> bytes:
        with open(os.path.join(self.blob_dir, entry["sha256"]), "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ApiError(500, {"error": "version_corrupt",
                                 "msg": "stored policy blob failed its "
                                        "content hash"})
        return data

    def list(self, limit: int, offset: int) -> Tuple[List[dict], int]:
        with self.lock:
            newest_first = list(reversed(self._index))
        total = len(newest_first)
        return newest_first[offset:offset + limit], total


@route("GET", "/policy/history", "policy:read", False)
def h_policy_history(req, ctx, p, principal):
    limit = min(int(req.q("limit", 50) or 50), 500)
    offset = max(int(req.q("offset", 0) or 0), 0)
    items, total = ctx.policy_versions.list(limit, offset)
    return 200, {"versions": items, "total": total,
                 "offset": offset, "limit": limit}


@route("POST", "/policy/revert", "policy:write", True)
def h_policy_revert(req, ctx, p, principal):
    """Restore a prior policy document BYTE-EXACTLY, audited as its own
    event (the mutating-route audit is this endpoint's audit entry)."""
    store = _store_or_503(ctx)
    body = req.json()
    version_id = body.get("version")
    if not isinstance(version_id, str) or not version_id:
        raise ApiError(400, {"error": "bad_request",
                             "msg": "body needs string 'version'"})
    entry = ctx.policy_versions.get_entry(version_id)
    restore = ctx.policy_versions.read_bytes(entry)
    no_op = False
    try:
        with open(_policy_path(store) or "", "rb") as f:
            no_op = f.read() == restore
    except OSError:
        pass
    if not no_op:
        # The document being displaced joins history first (inside the
        # commit) — a revert is itself reversible. R8-P0B: the restore
        # bytes are validated BEFORE the swap too; history is append-only
        # and an old test fixture must not be able to dark the tailnet.
        _commit_policy_document(ctx, store, restore, principal,
                                "replaced-by-revert")
    req.audit_detail = {"restored_version": entry["id"], "no_op": no_op}
    return 200, {"reverted_to": entry["id"], "sha256": entry["sha256"],
                 "no_op": no_op, "epoch": store.epoch}


@route("GET", "/logs", "logs:read", False)
def h_logs(req, ctx, p, principal):
    # P6 console paging: cursor over seq (newest first) + action filter.
    limit = min(int(req.q("limit", 50) or 50), 500)
    before = req.q("before_seq")
    before_seq = int(before) if before not in (None, "") else None
    action = str(req.q("action", "") or "") or None
    events, nxt = ctx.audit.window(before_seq=before_seq, limit=limit,
                                   action=action)
    return 200, {"events": events, "next_before_seq": nxt}


@route("GET", "/logs/verify", "logs:read", False)
def h_logs_verify(req, ctx, p, principal):
    ok, bad = ctx.audit.verify()
    return 200, {"chain_ok": ok, "first_bad_seq": bad}


@route("GET", "/metrics", "metrics:read", False)
def h_metrics(req, ctx, p, principal):
    store = ctx.get_store()
    out = {"api_requests_total": ctx.requests_total,
           "webhook_events_total": ctx.webhook_events_total,
           "tokens": {"api_keys": len([t for t in ctx.tokens.list()
                                       if t["status"] == "valid"]),
                      "oauth_clients": len([c for c in ctx.clients.list()
                                            if not c.get("revoked_at")])},
           "uptime_seconds": round(time.time() - ctx.start_time, 1)}
    if store is not None:
        st = store.get_status()
        out["peers"] = {"total": st["total_peers"], "online": st["online"],
                        "revoked": st["revoked"]}
    return 200, out


@route("GET", "/version", "metrics:read", False)
def h_version(req, ctx, p, principal):
    return 200, {"version": ctx.version, "api": "v1",
                 "route_group": "http-api",
                 "alpn": ["shomescale-api/1", "shomescale/2"],
                 "tls": "TLS1.3 minimum"}


# --- token / client / webhook management (policy scope; P6 console uses
#     ONLY these — no private mutation path) --------------------------------

@route("GET", "/tokens", "policy:read", False)
def h_tokens_list(req, ctx, p, principal):
    return 200, {"tokens": ctx.tokens.list()}


@route("POST", "/tokens", "policy:write", True)
def h_tokens_create(req, ctx, p, principal):
    body = req.json()
    # R8-P0B: requested scopes must be a SUBSET of the caller's own.
    scopes = _mint_scopes_or_deny(body.get("scopes", []), principal,
                                  "an API token")
    rec, secret = ctx.tokens.create(body.get("name", ""),
                                    scopes,
                                    body.get("days", 30))
    # The secret is returned EXACTLY once, never stored in plaintext.
    return 201, {"token": {k: v for k, v in rec.items()
                           if k != "secret_hash"},
                 "api_key": secret,
                 "note": "store this now; it cannot be retrieved later"}


@route("POST", "/tokens/{id}/revoke", "policy:write", True)
def h_tokens_revoke(req, ctx, p, principal):
    rec = ctx.tokens.revoke(p["id"])
    return 200, {"token": {k: v for k, v in rec.items()
                           if k != "secret_hash"}}


@route("POST", "/tokens/{id}/rotate", "policy:write", True)
def h_tokens_rotate(req, ctx, p, principal):
    """Console 'rotate token': fresh secret and expiry window for the
    SAME token id, in one audited action. The new secret is shown exactly
    once, like /tokens POST."""
    body = req.json() if req.body else {}
    old = None
    for t in ctx.tokens.list():
        if t["id"] == p["id"]:
            old = t
            break
    if old is None:
        raise ApiError(404, {"error": "not_found", "msg": "no such token"})
    if old.get("status") != "valid":
        raise ApiError(409, {"error": "token_not_valid",
                             "msg": "only a valid token can be rotated"})
    # R8-P0B: rotation hands the caller a FRESH secret for this token, so
    # the same containment as minting applies — otherwise a policy:write
    # holder could obtain a devices:keys secret by ROTATING one instead
    # of minting one.
    _mint_scopes_or_deny(sorted(old.get("scopes") or []), principal,
                         "a rotation of this token")
    try:
        days = int(body.get("days", 30))
    except (TypeError, ValueError):
        raise ApiError(400, {"error": "bad_request",
                             "msg": "days must be an integer"}) from None
    rec, secret = ctx.tokens.rotate(p["id"], days)
    return 201, {"token": {k: v for k, v in rec.items()
                           if k != "secret_hash"},
                 "rotated_from": p["id"],
                 "api_key": secret,
                 "note": "store this now; it cannot be retrieved later"}


@route("GET", "/oauth/clients", "policy:read", False)
def h_clients_list(req, ctx, p, principal):
    return 200, {"clients": ctx.clients.list()}


@route("POST", "/oauth/clients", "policy:write", True)
def h_clients_create(req, ctx, p, principal):
    body = req.json()
    # R8-P0B: same containment as /tokens — no minting above one's own rank.
    scopes = _mint_scopes_or_deny(body.get("scopes", []), principal,
                                  "an OAuth client")
    rec, secret = ctx.clients.create(body.get("name", ""),
                                     scopes)
    return 201, {"client": rec, "client_secret": secret,
                 "note": "store this now; it cannot be retrieved later"}


@route("POST", "/oauth/clients/{id}/revoke", "policy:write", True)
def h_clients_revoke(req, ctx, p, principal):
    return 200, {"client": ctx.clients.revoke(p["id"])}


@route("POST", "/oauth/token", None, False, public=True)
def h_oauth_token(req, ctx, p, principal):
    body = req.json()
    grant = body.get("grant_type")
    if grant != "client_credentials":
        raise ApiError(400, {"error": "unsupported_grant_type",
                             "msg": "only client_credentials is supported"})
    client = ctx.clients.verify(str(body.get("client_id", "")),
                                str(body.get("client_secret", "")))
    scopes = client["scopes"]
    requested = body.get("scope")
    if requested:
        want = set(requested.split() if isinstance(requested, str)
                   else requested)
        if not want <= set(scopes):
            raise ApiError(400, {"error": "invalid_scope",
                                 "msg": "requested scope exceeds client "
                                        "grants"})
        scopes = sorted(want)
    token, ttl = ctx.engine.issue(client["id"], scopes)
    return 200, {"access_token": token, "token_type": "bearer",
                 "expires_in": ttl, "scope": " ".join(scopes)}


@route("GET", "/webhooks", "logs:read", False)
def h_webhooks_list(req, ctx, p, principal):
    return 200, {"webhooks": ctx.webhooks.list()}


@route("POST", "/webhooks", "policy:write", True)
def h_webhooks_add(req, ctx, p, principal):
    body = req.json()
    rec, secret = ctx.webhooks.add(body.get("url", ""),
                                   body.get("events", []),
                                   body.get("name", ""))
    ctx.webhooks.note_secret(rec["id"], secret)
    return 201, {"webhook": rec, "secret": secret,
                 "note": "HMAC-SHA256 delivery key; shown exactly once"}


@route("DELETE", "/webhooks/{id}", "policy:write", True)
def h_webhooks_delete(req, ctx, p, principal):
    return 200, ctx.webhooks.remove(p["id"])


# ---------------------------------------------------------------------------
# Connection entry point (called by server.connection_worker on API ALPN)
# ---------------------------------------------------------------------------

def _audit_event_type(method: str, path: str) -> str:
    # NOTE: callers pass the ROUTE path (already prefix-free, e.g. "/dns");
    # do NOT strip API_PREFIX again or every event type degrades to ".verb"
    # and no subscription can ever match.
    seg = path.strip("/").split("/")
    res = seg[0] if seg and seg[0] else "api"
    if res == "oauth":
        res = "tokens"
    if res == "tokens":
        res = "policy"      # token management audited as policy config
    if res == "webhooks":
        res = "policy"
    return {"devices": "device", "dns": "dns", "policy": "policy",
            "logs": "logs", "metrics": "metrics"}.get(res, res) + "." + \
        method.lower()


def handle_api_connection(conn: socket.socket, ctx: ApiContext,
                          addr: Tuple[str, int]):
    """Serve exactly one API request per connection, then close."""
    try:
        conn.settimeout(30)
    except OSError:
        pass
    try:
        try:
            req = read_request(conn)
        except ApiError as e:
            send_response(conn, e.status, e.body)
            return
        if req is None:
            return
        ctx.requests_total += 1
        status, body = dispatch_request(req, ctx, addr)
        send_response(conn, status, body)
    except Exception:
        logger.exception("API handler failure from %s", addr)
        try:
            send_response(conn, 500, {"error": "internal_error",
                                      "msg": "unhandled API failure"})
        except Exception:  # noqa: S110 reason="best-effort 500; original handler failure already logged via logger.exception"
            # R11-Q6: the client otherwise just sees a dropped
            # connection — make the lost response correlatable in logs.
            logger.debug("could not send API 500 to %s", addr)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def dispatch_request(req: Request, ctx: ApiContext, addr,
                     principal: Optional[dict] = None,
                     ) -> Tuple[int, dict]:
    """Route+authorize one API request and return (status, body). Socket
    agnostic: the TLS ALPN path and the P6 console's in-process proxy path
    share EXACTLY this code, so the console has no private mutation path —
    it runs the same router, scopes, audit and redaction.

    ``principal``: pre-authenticated caller (console session). When None
    the request authenticates from its own Bearer header."""
    try:
        is_public = False
        try:
            candidate, params = None, {}
            for r in ROUTES:
                m = r.regex.match(req.path)
                if m and r.method == req.method:
                    candidate, params = r, m.groupdict()
                    break
            is_public = bool(candidate and candidate.public)
        except Exception:
            is_public = False

        if not req.path.startswith(API_PREFIX + "/") and \
                req.path != API_PREFIX:
            # Never served on the coordination framing; a hard,
            # data-free 404.
            return 404, {"error": "not_found"}

        if principal is None:
            if is_public:
                principal = {"type": "public", "id": None, "scopes": set()}
            else:
                principal = authenticate(req, ctx)

        r, params = _match(req.method, req.path)
        if r.scope:
            _require(principal, r.scope)
        status, body = r.handler(req, ctx, params, principal)
    except ApiError as e:
        return e.status, e.body

    if r.mutating:
        _record_mutation(ctx, r, req, params, principal, addr, status, body)
    return status, body


def _require(principal: dict, scope: str):
    if scope not in principal["scopes"]:
        raise _forbidden_scope(scope)


# Keys whose VALUES must never leak into audit records or webhook
# payloads, even in request bodies (defence in depth; no mutating route
# currently takes a secret, but /oauth/token-adjacent routes could).
_REDACT_KEYS = frozenset({
    "secret", "client_secret", "api_key", "apikey", "token", "access_token",
    "refresh_token", "password", "private_key", "key",
})


def _redact(d, _depth: int = 0):
    """Recursively redact secret-looking values; bound depth/width/size so
    a hostile body can neither leak a credential nor balloon a webhook."""
    if _depth > 4:
        return "[truncated]"
    if isinstance(d, dict):
        return {str(k)[:64]: ("[redacted]" if str(k).lower() in _REDACT_KEYS
                              else _redact(v, _depth + 1))
                for k, v in list(d.items())[:64]}
    if isinstance(d, list):
        return [_redact(v, _depth + 1) for v in d[:64]]
    if isinstance(d, str) and len(d) > 256:
        return d[:256] + "…"
    return d


def _body_snapshot(req: Request) -> dict:
    """Sanitized snapshot of the JSON request body for the audit record
    and webhook payload. Never raises: handlers already validated on the
    success path, but a bare DELETE may never have parsed a body."""
    try:
        return _redact(req.json())
    except Exception:
        return {}


def _record_mutation(ctx: ApiContext, r: Route, req: Request,
                     params: dict, principal: dict, addr,
                     status: int, body: dict):
    """EXACTLY ONE audit record per authorized mutation, and one webhook
    event sharing the record's event id (G8)."""
    snapshot = _body_snapshot(req)
    event_id = None
    # Handlers may attach structured, already-validated ids for the audit
    # trail (e.g. the policy version superseded by a write).
    extra = getattr(req, "audit_detail", None)
    detail = {"scopes": sorted(principal.get("scopes", ())),
              "path": req.path, "body": snapshot}
    if isinstance(extra, dict):
        detail["audit_detail"] = _redact(extra)
    try:
        record = ctx.audit.append({
            "actor": {"type": principal.get("type"),
                      "id": principal.get("id"),
                      "name": principal.get("name"),
                      "addr": f"{addr[0]}:{addr[1]}"},
            "action": r.audit,
            "target": "/".join(f"{k}={v}" for k, v in sorted(params.items()))
                      or req.path,
            "result": f"http_{status}",
            "detail": detail,
        })
        event_id = record["event_id"]
    except Exception:
        logger.exception("audit append failed for %s %s", r.method, req.path)
    if event_id:
        etype = _audit_event_type(r.method, r.path)
        data = {"actor": principal.get("id"), "path": req.path,
                "params": params, "body": snapshot, "result": status}
        ctx.webhook_events_total += 1
        ctx.dispatcher.enqueue(event_id, etype, data)


# Back-compat alias for tests/harness use.
handle_connection = handle_api_connection
