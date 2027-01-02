#!/usr/bin/env python3
"""shomescale server - Thin CLI entry point.

Usage:
    python3 server.py start [--bg] [--host HOST] [--port PORT]
                            [--web-port PORT] [--dns-port PORT]
    python3 server.py status
    python3 server.py stop
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import socket
import sys
import threading
import time
import weakref
from typing import Tuple

import shared
import shomescale_audit as audit_mod
from shomescale_protocol import send_json, recv_json, ReadTimeoutError
from shomescale_store import PeersStore
from shomescale_ha import StoreUnavailable
from shomescale_store_pg import PgStore, PoolExhaustedError
from shomescale_dns import DNSServer
from shomescale_web import run_web_server
import shomescale_auth as auth
import shomescale_transport as transport
import shomescale_api
import shomescale_ca
import shomescale_identity as ident
import shomescale_sshcert as sshcert_mod
import shomescale_relaymap as relaymap
import shomescale_relayb_cp as relayb_cp
import shomescale_relayc_cp as relayc_cp

logger = logging.getLogger("shomescale-server")

# ---------------------------------------------------------------------------
# R6.2c — option-B relay control plane (relayb_challenge RPC authority)
# ---------------------------------------------------------------------------
# Injected by whoever co-locates the relay (see
# shomescale_relayb_cp.colocated()); None means "this deployment has no
# relay-B tier", which every relay_b path below treats FAIL-CLOSED:
# get_peers carries no relay_b_vni, relayb_challenge answers
# relayb_disabled, so the client shim refuses binds and the ladder
# simply never grows the RELAY_UDP rung. Never a half-enabled tier.
_RELAYB_CP = None


def set_relayb_control_plane(cp):
    """Install (or with None, remove) the relay-B control plane."""
    global _RELAYB_CP
    _RELAYB_CP = cp


def get_relayb_control_plane():
    return _RELAYB_CP


# ---------------------------------------------------------------------------
# R10 (v1.1.0) — relay-B advertised endpoint: netmap pass-through (pure data)
# ---------------------------------------------------------------------------
# The co-located relay's dial address (``--relay-b-advertise`` is wired by
# R10-IMPL-RELAY via this setter; bind != advertise is the operator's
# call, e.g. public FQDN behind NAT). This card lands the SCHEMA: the
# get_peers response carries the value verbatim under ``relay_b`` so the
# RELAY card's client consumes it from the netmap instead of hand-edited
# config.json, and a cached last-known-good survives directory outages.
# None = not advertised => field absent (older/relay-less deployments keep
# byte-identical payloads). No ACL meaning: reachability hint only, the
# relay itself still gates every allocation through grant_lookup.
_RELAY_B_ADVERTISE = None


def set_relay_b_advertise(endpoint):
    """Install the operator-configured relay-B dial address (or None)."""
    global _RELAY_B_ADVERTISE
    if endpoint is not None:
        ep = str(endpoint).strip()
        # Netmap-borne string: refuse whitespace/control characters
        # (wg-quick injection class) and absurd lengths; host:port shape
        # validation is the client's problem (FQDNs are legitimate).
        if not ep or len(ep) > 253 or any(c.isspace() or c < "\x20"
                                          for c in ep):
            raise ValueError("relay_b advertise endpoint must be a "
                             "whitespace-free host:port string")
        endpoint = ep
    _RELAY_B_ADVERTISE = endpoint
    logger.info("relay-B advertised endpoint: %s",
                endpoint or "(not advertised)")


# ---------------------------------------------------------------------------
# R10-IMPL-RELAY — co-located relay-B startup (the packaged wiring path)
# ---------------------------------------------------------------------------
# Decision t_3c1ed27c D4: v1.1.0 ships the Option-B relay CO-LOCATED in
# shomescaled only. The standalone ``shomescale_relayb`` CLI builds a
# RelayBServer with no grant_lookup and can NEVER be granted
# (_on_bind -> ERR_NO_GRANT); it stays a dev tool, unsupported in v1.1.0.
# This helper is the single production path: colocated pair -> control
# plane installed globally -> relay socket live -> advertise installed ->
# GC reaper. Tests (R11 rows) drive this same function, not the bare
# colocated() shortcut.

_RELAY_B_GC_INTERVAL = 3600.0   # hourly reconciliation pass (D4 GC)
_WILDCARD_HOSTS = ("", "0.0.0.0", "::")


def start_relay_b(bind_host: str, port: int,
                  state_path=None, advertise=None,
                  gc_interval: float = _RELAY_B_GC_INTERVAL):
    """Build + start the co-located option-B relay and its control plane.

    Returns ``(relay, cp)``. Raises ValueError when ``advertise`` is
    missing for a wildcard bind (clients could not learn a dialable
    address — fail LOUD at startup, exactly like ``--pg`` without
    ``--dsn``) or when it is not a whitespace-free host:port string
    (``set_relay_b_advertise`` is the single validation point).
    """
    if advertise is None and bind_host in _WILDCARD_HOSTS:
        raise ValueError(
            "--relay-b with a wildcard bind needs --relay-b-advertise "
            "host:port (the client-facing dial address; e.g. the public "
            "FQDN of this host on the relay port)")
    if advertise is not None:
        # Validate (and install) BEFORE binding: a malformed advertise
        # must never leave a half-started tier behind.
        set_relay_b_advertise(advertise)
    relay, cp = relayb_cp.colocated(
        state_path=state_path, host=bind_host, port=port,
        cp_state_path=(state_path + ".cp" if state_path else None))
    try:
        relay.start()      # fail loud on EADDRINUSE, before any globals
    except OSError:
        set_relay_b_advertise(None)
        raise
    set_relayb_control_plane(cp)
    if advertise is None:
        set_relay_b_advertise("%s:%d" % (bind_host, relay.port))
    logger.warning("RELAY_UDP tier ENABLED: option-B relay on %s:%d "
                   "(advertise %s, state %s). Firewall: this UDP port must "
                   "be inbound-open on this host. Standalone relayb CLI is "
                   "unsupported in v1.1.0.",
                   bind_host, relay.port, _RELAY_B_ADVERTISE,
                   state_path or "(none: grants do not survive restart)")
    return relay, cp


def relay_b_active_peers(store):
    """Hex node pubkeys the directory still considers live, for the GC
    prune; None when the enumeration is not trustworthy (pass skipped —
    a store error must never mass-revoke grants).

    all_peers=True is the trusted admin enumeration (skips ACL/self
    viewer filtering, not the lease/expiry rules); entries that still
    carry a revoked/expired marker are excluded defensively even though
    the instant paths (revoke dispatch) already dropped their grants.
    """
    if store is None:
        return None
    try:
        peers = store.get_peers(all_peers=True)
    except Exception as e:
        logger.warning("relay-B GC pass skipped (store enumeration "
                       "failed): %s", e)
        return None
    active = set()
    for p in peers or []:
        if p.get("revoked") or p.get("expired"):
            continue
        hx = _pub_b64_to_hex(p.get("pubkey") or "")
        if hx:
            active.add(hx)
    return active


def run_relay_b_gc(cp, store_getter,
                   interval: float = _RELAY_B_GC_INTERVAL) -> None:
    """Reaper body: hourly prune of allocations/marks for departed nodes.

    ``store_getter()`` is re-evaluated per pass (HA promotes the store
    later than startup on a replica). Skips (never prunes) on any
    enumeration problem — fail-safe per RelayBControlPlane.prune().
    """
    while True:
        time.sleep(interval)
        try:
            active = relay_b_active_peers(store_getter())
            if active is None:
                continue
            dropped = cp.prune(active)
            if dropped:
                logger.info("relay-B GC pruned %d stale allocation(s)",
                            dropped)
        except Exception:
            logger.exception("relay-B GC pass failed (will retry)")


def _pub_b64_to_hex(value):
    """Directory pubkeys are base64; the relay wire works in hex."""
    try:
        raw = base64.b64decode(str(value), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.hex() if len(raw) == 32 else None


# ---------------------------------------------------------------------------
# R10-FOLLOWUP-RELAYC (v1.1.x) — TLS relay ("Option C" dev shorthand)
# ---------------------------------------------------------------------------
# The RELAY_TLS rung: the framed relay in shomescale_relay (DERP-shaped
# frames over TLS/TCP 443) co-located in shomescaled, exactly like the
# UDP relay above. It exists for networks that drop all UDP except DNS:
# RELAY_UDP cannot exist there, RELAY_TLS can. Control-plane authority is
# shomescale_relayc_cp.RelayCControlPlane (capability marks via hello,
# lazy pair allocations, instant revoke, hourly prune); admission is the
# relay's revocable verify_client hook. FAIL-CLOSED everywhere: no CP =>
# no rung, garbage netmap strings refused at BOTH ends.
#
# Certificate pin: clients must not have to trust the relay's word about
# its own certificate over an unauthenticated path, so the server
# publishes a SHA256 certificate pin (the pin form
# shomescale_relay.RelayClient verifies — whole-DER SHA256, the module's
# documented convention) inside the authenticated netmap. A client with
# the pin verifies the pin only (private-CA certs work); a client with no
# pin available (operator set a public-CA cert and no pin) falls back to
# normal CA verification.

_RELAYC_CP = None
_RELAY_TLS_ADVERTISE = None
_RELAY_TLS_PIN = None


def set_relayc_control_plane(cp):
    """Install (or with None, remove) the TLS-relay control plane."""
    global _RELAYC_CP
    _RELAYC_CP = cp


def get_relayc_control_plane():
    return _RELAYC_CP


def set_relay_tls_advertise(endpoint, pin=None):
    """Install the operator-configured TLS-relay dial address (or None)
    plus the certificate pin clients should enforce (None = CA path)."""
    global _RELAY_TLS_ADVERTISE, _RELAY_TLS_PIN
    if endpoint is not None:
        ep = str(endpoint).strip()
        if not ep or len(ep) > 253 or any(c.isspace() or c < "\x20"
                                          for c in ep):
            raise ValueError("relay_tls advertise endpoint must be a "
                             "whitespace-free host:port string")
        endpoint = ep
    if pin is not None:
        p = str(pin).strip()
        if not p.startswith("sha256/") or len(p) > 80 or \
                any(c.isspace() or c < "\x20" for c in p):
            raise ValueError("relay_tls pin must be a whitespace-free "
                             "sha256/<base64> string")
        pin = p
    _RELAY_TLS_ADVERTISE = endpoint
    _RELAY_TLS_PIN = pin
    logger.info("TLS relay advertised endpoint: %s (pin %s)",
                endpoint or "(not advertised)", pin or "(CA verification)")


def relay_cert_pin(cert_path):
    """Netmap pin for a PEM certificate: ``sha256/<b64(SHA256(DER))>`` —
    the exact form RelayClient verifies against (single source of truth:
    the helper lives in shomescale_relay next to the comparison)."""
    import ssl  # noqa: F401  (import early to fail loud on odd envs)
    from shomescale_relay import _spki_b64pin
    with open(cert_path) as fh:
        pem = fh.read()
    body = "".join(line for line in pem.splitlines()
                   if "-----" not in line)
    if not body:
        raise ValueError("relay_tls cert %s has no PEM certificate body"
                         % cert_path)
    der = base64.b64decode(body)
    return "sha256/" + _spki_b64pin(der)


def start_relay_tls(bind_host: str, port: int,
                    cert_path=None, key_path=None,
                    advertise=None, state_path=None,
                    gc_interval: float = _RELAY_B_GC_INTERVAL):
    """Build + start the co-located TLS relay and its control plane.

    Returns ``(relay, cp)``. Raises ValueError on a config that cannot
    carry the tier (missing/absent cert material, wildcard bind without
    an advertise address, malformed advertise/pin) — all before any
    socket or global is touched, same fail-loud discipline as
    ``start_relay_b``.
    """
    if not cert_path or not key_path:
        raise ValueError(
            "--relay-tls needs --relay-tls-cert and --relay-tls-key "
            "(the relay terminates TLS on this port; the client pins "
            "the certificate or verifies it against a public CA)")
    for what, path in (("cert", cert_path), ("key", key_path)):
        if not os.path.exists(path):
            raise ValueError("--relay-tls %s file not found: %s"
                             % (what, path))
    if advertise is None and bind_host in _WILDCARD_HOSTS:
        raise ValueError(
            "--relay-tls with a wildcard bind needs --relay-tls-advertise "
            "host:port (the client-facing dial address; e.g. the public "
            "FQDN of this host on the TLS relay port)")
    pin = relay_cert_pin(cert_path)   # before bind: a broken cert must
    if advertise is not None:         # never leave a half-started tier
        set_relay_tls_advertise(advertise, pin)
    relay, cp = relayc_cp.colocated(
        host=bind_host, port=port, tls_cert=cert_path, tls_key=key_path,
        cp_state_path=(state_path + ".cp" if state_path else None))
    try:
        relay.start()      # fail loud on EADDRINUSE, before any globals
    except OSError:
        set_relay_tls_advertise(None)
        raise
    set_relayc_control_plane(cp)
    if advertise is None:
        set_relay_tls_advertise("%s:%d" % (bind_host, relay.port), pin)
    logger.warning(
        "RELAY_TLS tier ENABLED: TLS relay on %s:%d (advertise %s, pin "
        "%s, pair table %s). Firewall: inbound TCP %d must be open on "
        "this host. Networks that block UDP now get a relay path at the "
        "bottom of the ladder.",
        bind_host, relay.port, _RELAY_TLS_ADVERTISE, pin,
        state_path or "(none: pairs do not survive restart)", port)
    return relay, cp


def run_relayc_gc(cp, store_getter,
                  interval: float = _RELAY_B_GC_INTERVAL) -> None:
    """TLS-relay reaper body: hourly prune mirroring run_relay_b_gc —
    drop allocations + capability marks for departed nodes, skip (never
    prune) on any store-enumeration problem."""
    while True:
        time.sleep(interval)
        try:
            active = relay_b_active_peers(store_getter())
            if active is None:
                continue
            dropped = cp.prune(active)
            if dropped:
                logger.info("TLS relay GC pruned %d stale allocation(s)",
                            dropped)
        except Exception:
            logger.exception("TLS relay GC pass failed (will retry)")


def _node_pub_hex(ident):
    """The pubkey that authenticated THIS session (set by _auth_peer);
    always derived from the proof, never from request payload."""
    return _pub_b64_to_hex((ident or {}).get("node_pub", ""))

# Shared rate limiter for failed authentications (per source address).
_AUTH_LIMITER = auth.AuthRateLimiter()

# ---------------------------------------------------------------------------
# Route table (R2.7 / gate G8)
# ---------------------------------------------------------------------------
# THE single enumeration of the protocol surface. Every action the wire
# dispatcher can route MUST appear here with a classification:
#
#   class "config"    — mutates security-relevant configuration (who is in
#                       the mesh, what the policy is, key lifecycle, route
#                       approvals, admin credentials). Emits EXACTLY ONE
#                       audit event per call, on success AND on failure
#                       (a refused revoke is still evidence of intent).
#   class "read"      — no state change, no event.
#   class "telemetry" — mutates only ephemeral liveness fields reported by
#                       the authenticated peer itself (endpoint/online/
#                       paths/observations) at heartbeat cadence. NOT
#                       audited: an always-on config log that floods every
#                       30 s heartbeat is evidence death (Tailscale's
#                       config audit log likewise records configuration,
#                       not netmap churn). Route ADVERTISEMENTS are
#                       telemetry too — the configuration change is the
#                       admin APPROVAL, which is audited.
#
# An action missing from this table is a bug: tests/test_audit.py asserts
# this table's key set equals the dispatchable action set, so a new
# endpoint cannot silently dodge classification.

CONFIG = "config"
READ = "read"
TELEMETRY = "telemetry"

ROUTE_TABLE: "dict[str, dict]" = {  # R11-Q5: heterogeneous literal inferred as object values
    # bootstrap (enrollment token gate; the new device has no identity yet)
    "register": {"class": CONFIG, "audit": "device_enrolled",
                 "actor": "bootstrap"},
    # peer actions (wg-keyproof authenticated)
    "hello": {"class": TELEMETRY, "audit": None,
              "reason": "liveness/endpoint heartbeat; route approvals "
                        "are the audited config change"},
    "get_peers": {"class": READ, "audit": None},
    "get_keys": {"class": READ, "audit": None,
                 "reason": "least-privilege self-read; no state change"},
    "report_path": {"class": TELEMETRY, "audit": None,
                    "reason": "per-peer path telemetry for the dashboard"},
    "report_observed": {"class": TELEMETRY, "audit": None,
                        "reason": "observer-internal NAT tuple attribution"},
    # R6.2c: relay-B bind challenge serve. Reads the RELAY's pending
    # challenge for the CALLER's own (vni, pubkey) and hands it back over
    # the authenticated channel; no state changes here (the bind state
    # machine lives in the relay, the allocation table is mutated by
    # hello/get_peers/revocation, not by this fetch). Repeated fetches of
    # the same pending challenge at heartbeat cadence must not flood the
    # config log, so: READ, no event.
    "relayb_challenge": {"class": READ, "audit": None,
                         "reason": "serve the caller's own pending bind "
                                   "challenge; no state change"},
    # admin actions (admin-HMAC + scope authenticated)
    "rotate_keys": {"class": CONFIG, "audit": "node_key_rotated",
                    "actor": "admin"},
    "reload_acls": {"class": CONFIG,
                    "audit": ("policy_applied", "policy_rejected"),
                    "actor": "admin"},
    "get_status": {"class": READ, "audit": None},
    "revoke": {"class": CONFIG, "audit": "revoked", "actor": "admin"},
    "unrevoke": {"class": CONFIG, "audit": "unrevoked", "actor": "admin"},
    "approve_route": {"class": CONFIG, "audit": "route_approved",
                      "actor": "admin"},
    "revoke_route": {"class": CONFIG, "audit": "route_revoked",
                     "actor": "admin"},
    "list_routes": {"class": READ, "audit": None},
    # S2b route-selection policy pair (R1 D10; same routes:admin gate as
    # the other route-admin actions). set_route_policy mutates the
    # tailnet-wide selection mode — a config change audited generically;
    # the read is a plain settings read like list_routes.
    "get_route_policy": {"class": READ, "audit": None,
                         "reason": "route-selection mode read; no state "
                                   "change (changes audited via "
                                   "route_policy_updated)"},
    "set_route_policy": {"class": CONFIG, "audit": "route_policy_updated",
                         "actor": "admin"},
    # S3-B exit node approvals: same authority and audit family as route
    # approvals (config change; the ADVERTISEMENT is telemetry like route
    # advertisements and rides the un-audited hello heartbeat).
    "approve_exit": {"class": CONFIG, "audit": "exit_node_approved",
                     "actor": "admin"},
    "revoke_exit": {"class": CONFIG, "audit": "exit_node_revoked",
                    "actor": "admin"},
    "list_exits": {"class": READ, "audit": None},
    # R2.2 key-hierarchy v2 rotation (peer-authenticated config change;
    # the emitting call site is _dispatch_peer, actor = verified uuid)
    "rotate": {"class": CONFIG, "audit": "node_key_rotated"},
    # R2.8 Serve: CA material reads are least-privilege self-reads like
    # get_keys; `ca_issue` mints/renews a node TLS leaf and IS a config
    # event (peer action; actor = the authenticated uuid). Enrollment-time
    # auto-issue is NOT double-emitted — device_enrolled already covers it.
    "get_ca": {"class": READ, "audit": None,
               "reason": "CA certificate public material; no state change"},
    "get_policy": {"class": READ, "audit": None,
                   "reason": "policy text read for edge proxies; no state "
                             "change (changes are audited via reload_acls)"},
    "ca_issue": {"class": CONFIG, "audit": "ca_cert_issued"},
    # R5.1 SSH: sshcert is a CONFIG event pair (ssh_cert_issued /
    # ssh_cert_denied) emitted INLINE by the issuance path — exactly one
    # per request, issued BEFORE signing (card §3.4) — actor = verified
    # uuid (call site: shomescale_sshcert). get_krl ships public
    # revocation material (host pull side of the atomic KRL replace).
    "sshcert": {"class": CONFIG,
                "audit": ("ssh_cert_issued", "ssh_cert_denied")},
    "get_krl": {"class": READ, "audit": None,
                "reason": "public KRL material; no state change"},
    # R5.1 admin revocation -> unsigned monotonic KRL republish
    "ssh_revoke": {"class": CONFIG, "audit": "ssh_krl_published",
                   "actor": "admin"},
    # R2.4 enrollment plane (admin; actor = verified credential record,
    # emitted generically by _audit_admin_action).
    "keys_create": {"class": CONFIG, "audit": "auth_key_created",
                    "actor": "admin"},
    "keys_list": {"class": READ, "audit": None,
                  "reason": "capabilities read; secrets never stored "
                            "or returned"},
    "keys_revoke": {"class": CONFIG, "audit": "auth_key_revoked",
                    "actor": "admin"},
    "approve": {"class": CONFIG, "audit": "device_approved",
                "actor": "admin"},
    "unapprove": {"class": CONFIG, "audit": "device_unapproved",
                  "actor": "admin"},
    "pending_list": {"class": READ, "audit": None},
    "set_approval": {"class": CONFIG, "audit": "approval_mode_changed",
                     "actor": "admin"},
    # R2.5 key lifecycle admin actions (generic admin emitter)
    "extend_key": {"class": CONFIG, "audit": "key_extended",
                   "actor": "admin"},
    "set_expiry": {"class": CONFIG, "audit": "key_expiry_changed",
                   "actor": "admin"},
    # R2.4/R2.6 peer-side state changes (peer-authenticated; the emitting
    # call site is the owning path, actor = verified uuid — same pattern
    # as `rotate`). The R2.6 relay actions mutate tailnet lock state even
    # though the coordinator only stores opaque bytes.
    "logout": {"class": CONFIG, "audit": "device_logged_out"},
    # R2.6 lock relay: publish = state change, since-read = public chain
    # material like get_ca.
    "lock_aum_publish": {"class": CONFIG, "audit": "lock_aum_published"},
    # P2 DNS policy stack (train-side classification; DNS/device-pref
    # changes are audited CONFIG events here, and the raw dns/policy
    # event sidecars ride the chain via sidecar_anchored — t_52940d6f).
    "set_device_prefs": {"class": CONFIG, "audit": "device_prefs_updated"},
    "set_dns_policy": {"class": CONFIG, "audit": "dns_policy_updated"},
    "get_dns_policy": {"class": READ, "audit": None},
    "get_dns_audit": {"class": READ, "audit": None},
    "lock_aum_since": {"class": READ, "audit": None,
                       "reason": "public chain material; no state change"},
    "nodekey_sig_publish": {"class": CONFIG,
                            "audit": "nodekey_sig_published"},
    # S5a relay map (parity-E2 G8 classification). get_relay_map ships the
    # operator-published DERPMap-shaped relay material plus the node's own
    # stored home region — a plain read like get_ca/list_routes.
    # report_home_region is the peer's SELF-reported relay reachability
    # preference: same trust class as hello's endpoint/nat_type churn and
    # report_path (ephemeral per-peer path telemetry; grants no privilege,
    # and region validity is enforced by the map itself). The audited
    # configuration change is the operator publishing the map out-of-band.
    "get_relay_map": {"class": READ, "audit": None,
                      "reason": "operator-published relay map material + "
                                "self read of own home region; no state "
                                "change"},
    "report_home_region": {"class": TELEMETRY, "audit": None,
                           "reason": "self-reported per-node relay "
                                     "preference; path telemetry like "
                                     "endpoint/nat_type (grants no "
                                     "capability; map enforces region "
                                     "validity)"},
    # P5 /api/v1 credential plane (admin, gated api:admin): each mutation
    # is audited EXACTLY ONCE on the API's own hash chain
    # (shomescale_api.AuditChain -> api_audit.jsonl). The event names are
    # the real shomescale_api._audit_event_type outputs (tokens/oauth/
    # webhooks all fold into the `policy` resource). Double-emitting onto
    # the main audit chain would corrupt per-chain sequence verification,
    # so the API chain is the audit record.
    "api_token_create": {"class": CONFIG, "audit": "policy.post"},
    "api_token_list": {"class": READ, "audit": None},
    "api_token_revoke": {"class": CONFIG, "audit": "policy.delete"},
    "oauth_client_create": {"class": CONFIG, "audit": "policy.post"},
    "oauth_client_list": {"class": READ, "audit": None},
    "oauth_client_revoke": {"class": CONFIG, "audit": "policy.delete"},
    "webhook_add": {"class": CONFIG, "audit": "policy.post"},
    "webhook_list": {"class": READ, "audit": None},
    "webhook_remove": {"class": CONFIG, "audit": "policy.delete"},
}


def _epoch_of(store):
    """policy epoch for audit context, tolerant of both store backends."""
    epoch = getattr(store, "epoch", None)
    if isinstance(epoch, int):
        return epoch
    fn = getattr(store, "current_epoch", None)
    if callable(fn):
        try:
            return int(fn())
        except Exception:
            return None
    return None


def _policy_context(store):
    """(policy_version, policy_hash) from the live ACL engine, if any."""
    acls = getattr(store, "acls", None)
    if acls is None:
        return None, None
    return (getattr(acls, "version", None), getattr(acls, "policy_hash", None))


def _emit_audit(audit, action, actor, target=None, diff=None, details=None,
                store=None):
    """Single guarded append site. An audit failure is CRITICAL: the
    operation already happened (or was refused) and the evidence is
    missing — surface it loudly, never swallow silently, and never let
    the audit path corrupt the protocol response."""
    if audit is None:
        return
    policy_version, policy_hash = (None, None)
    policy_epoch = None
    if store is not None:
        policy_version, policy_hash = _policy_context(store)
        policy_epoch = _epoch_of(store)
    try:
        audit.append(action, actor, target=target, diff=diff,
                     details=details, policy_version=policy_version,
                     policy_hash=policy_hash, policy_epoch=policy_epoch)
    except Exception:
        logger.critical(
            "AUDIT APPEND FAILED for action=%s actor=%s/%s — the audit "
            "chain may be missing this configuration change. Investigate "
            "the audit log before trusting it.",
            action, getattr(actor, "type", "?"), getattr(actor, "id", "?"),
            exc_info=True)


# ---------------------------------------------------------------------------
# Sidecar anchoring (t_52940d6f)
# ---------------------------------------------------------------------------
# lifecycle-events.jsonl (R2.5) and policy-events.jsonl (R2.3) are RAW
# (no seq / no hash) event trails and must never share a file with the
# hash chain — AuditLog.head() would read non-chain lines and refuse to
# append. Chain coverage therefore comes from ANCHORING, not from moving
# the raw trail: every sidecar line appended while wired lands as exactly
# one ``sidecar_anchored`` chain event carrying the sidecar name, the
# 1-based line number, the sidecar event name and the sha256 of the exact
# record bytes (line without the trailing newline). Lines that already
# existed when the sink was attached are covered once by a whole-file
# baseline anchor (digest + line count). The sidecars stay the
# authoritative raw trail; the chain is the tamper-evident evidence and
# replay/verify cover the anchors like any other event.

def _sidecar_line_count(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return sum(1 for ln in f if ln.strip())
    except OSError:
        return 0


def _sidecar_file_digest(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _sidecar_anchor_sink(audit, sidecar_name: str):
    """Build the sink(line, seq) -> chain event closure. ``line`` is the
    exact JSON written (including its trailing newline); the anchor
    digest covers the record bytes WITHOUT that newline.

    Deliberately NO ``store=`` context on the emit: the sink fires from
    inside store mutation paths and must not re-enter the store. The
    audit failure path is _emit_audit's CRITICAL log (loud, never
    silent); the raw sidecar line stays durably written regardless.
    """
    def sink(line: str, seq: int) -> None:
        body = line.rstrip("\n")
        try:
            event_name = str(json.loads(body).get("event", "?"))[:64]
        except ValueError:
            event_name = "?"
        _emit_audit(audit, "sidecar_anchored",
                    audit_mod.Actor.server("sidecar-anchor"),
                    target={"type": "sidecar", "id": sidecar_name},
                    details={"sidecar": sidecar_name, "seq": int(seq),
                             "event": event_name,
                             "sha256": hashlib.sha256(
                                 body.encode("utf-8")).hexdigest()})
    return sink


# Review-D2: stores whose sidecars are already anchored by THIS process.
# Keyed weakly so test stores and swapped-out stores can be collected; the
# value is the audit instance they were wired to (a store re-adopted under a
# different chain must re-baseline, the same store under the same chain must
# NOT get a second baseline anchor or a reset seq).
_wired_sidecar_stores: weakref.WeakKeyDictionary[object, object] = (
    weakref.WeakKeyDictionary())
_wired_sidecar_lock = threading.Lock()


def sidecar_anchors_wired(store, audit) -> bool:
    """True if wire_sidecar_anchors already bound ``store`` to ``audit``."""
    try:
        with _wired_sidecar_lock:
            return _wired_sidecar_stores.get(store) is audit
    except TypeError:  # unhashable / non-weakref-able test double
        return False


def wire_sidecar_anchors(store, audit) -> None:
    """Attach the audit chain to this store's raw sidecar writers.

    Idempotent per (store, audit): a store already anchored to this chain
    by this process is skipped (no duplicate baseline anchor, no seq
    reset). Re-wiring a store under a DIFFERENT audit replaces the sink
    and re-baselines. Backends without a given sidecar writer are
    skipped: the Postgres HA store keeps lifecycle/policy state in its
    own tables, not sidecars.

    Review-D2: callers must re-wire after every store (re)adoption —
    startup AND the HA reconnect/failover swap (run_store_reconnect).
    """
    if audit is None or store is None:
        return
    if sidecar_anchors_wired(store, audit):
        logger.debug("sidecar anchors already wired for this store; skipped")
        return

    def wire(path: str, attach, name: str) -> None:
        n = _sidecar_line_count(path)
        if n:
            digest = _sidecar_file_digest(path)
            if digest:
                _emit_audit(audit, "sidecar_anchored",
                            audit_mod.Actor.server("sidecar-anchor"),
                            target={"type": "sidecar", "id": name},
                            details={"sidecar": name, "scope": "file",
                                     "lines": n, "sha256": digest})
        attach(_sidecar_anchor_sink(audit, name), n)

    lifecycle_writer = getattr(store, "audit", None)
    attach = getattr(lifecycle_writer, "attach_anchor_sink", None)
    if callable(attach):
        path = str(getattr(lifecycle_writer, "path", "") or "")
        wire(path, attach, os.path.basename(path) or "lifecycle-events.jsonl")
    attach_policy = getattr(store, "attach_policy_anchor", None)
    if callable(attach_policy):
        path = str(getattr(store, "audit_file", "") or "")
        wire(path, attach_policy, os.path.basename(path) or "policy-events.jsonl")
    try:
        with _wired_sidecar_lock:
            _wired_sidecar_stores[store] = audit
    except TypeError:  # non-weakref-able object: wiring still active
        pass


def _audit_admin_action(audit, action, req, store, admin_rec, response,
                        ctx):
    """One event per authenticated admin config call (success or failure).

    ``admin_rec`` is the record verified by the admin-HMAC handshake —
    the actor is the VERIFIED credential, never the request's claimed
    admin_id string. ``ctx`` carries dispatch-side facts the wire
    response does not (diffs, resolved uuids, exact rejection reasons).
    """
    if audit is None:
        return
    spec = ROUTE_TABLE.get(action)
    if not spec or spec["class"] != CONFIG:
        return
    actor = audit_mod.Actor.admin(admin_rec)
    ok = response.get("status") == "ok"
    if action == "reload_acls":
        if ok:
            _emit_audit(audit, "policy_applied", actor,
                        target={"type": "tailnet", "id": "default"},
                        diff=ctx.get("diff"),
                        details={"ok": True}, store=store)
        else:
            # policy_version/policy_hash below come from the UNCHANGED
            # live engine: a rejected apply records the exact reason and
            # proves the running policy did not move.
            _emit_audit(audit, "policy_rejected", actor,
                        target={"type": "tailnet", "id": "default"},
                        details={"ok": False,
                                 "reason": ctx.get("reason")
                                 or response.get("msg", "rejected")},
                        store=store)
        return
    if action in ("revoke", "unrevoke"):
        uid = ctx.get("uuid") or response.get("uuid")
        target = {"type": "device", "id": str(uid or req.get("peer", "?"))}
        details = {"ok": ok}
        if not ok:
            details["error"] = response.get("msg", "failed")
        else:
            if response.get("name"):
                details["name"] = response["name"]
            if response.get("recovery"):
                details["recovery"] = response["recovery"]
        _emit_audit(audit, spec["audit"], actor, target=target,
                    details=details, store=store)
        return
    if action in ("approve_route", "revoke_route"):
        target = {"type": "route", "id": str(req.get("cidr", "?"))}
        details = {"ok": ok, "target_peer": str(
            ctx.get("uuid") or req.get("uuid") or req.get("name") or "?")}
        if ok and req.get("mode"):
            details["mode"] = req["mode"]
        if not ok:
            details["error"] = response.get("msg", response.get("code",
                                                                "failed"))
        _emit_audit(audit, spec["audit"], actor, target=target,
                    details=details, store=store)
        return
    if action in ("approve_exit", "revoke_exit"):
        # S3-B: one event per call (success or refusal), bound to the
        # RESOLVED node uuid — the approval is per identity, not per name.
        target = {"type": "exit_node",
                  "id": str(ctx.get("uuid") or req.get("uuid")
                            or req.get("name") or "?")}
        details = {"ok": ok}
        if not ok:
            details["error"] = response.get("code",
                                            response.get("msg", "failed"))
        _emit_audit(audit, spec["audit"], actor, target=target,
                    details=details, store=store)
        return
    if action == "ssh_revoke":
        # R5.1: one ssh_krl_published per revocation call, carrying the
        # monotonic KRL version so the log proves WHICH republish happened.
        details = {"ok": ok, "device": str(req.get("device") or ""),
                   "serial": req.get("serial")}
        if ok:
            details["krl_version"] = ctx.get("krl_version")
            details["changed"] = ctx.get("changed")
        else:
            details["error"] = response.get("code",
                                            response.get("msg", "failed"))
        _emit_audit(audit, spec["audit"], actor,
                    target={"type": "krl", "id": "default"},
                    details=details, store=store)
        return
    # generic config action (rotate_keys and any future CONFIG entry):
    # exactly one event carrying the wire response outcome.
    details = {"ok": ok}
    if ok:
        for k in ("rotated_count",):
            if k in response:
                details[k] = response[k]
    else:
        details["error"] = response.get("msg", "failed")
    _emit_audit(audit, spec["audit"], actor,
                target={"type": "peer_set", "id": "all"},
                details=details, store=store)


def _audit_register(audit, req, response, store):
    """One device_enrolled event per bootstrap register (incl. refusals).

    The registering device has no authenticated identity yet — the
    actor is the ENROLLMENT KEY that authorized it (hashed handle,
    never the token), or the server's open-bootstrap mode when no
    enrollment token is configured (explicitly named, so the log shows
    exactly how exposed enrollment was).
    """
    if audit is None:
        return
    actor = audit_mod.enroll_key_actor(auth.enroll_token_required())
    ok = response.get("status") == "ok"
    uid = response.get("uuid")
    details = {"ok": ok, "name": str(req.get("name", "?"))[:64]}
    if ok:
        details["pubkey"] = str(req.get("pubkey", ""))[:16]
    else:
        details["error"] = response.get("msg", "rejected")
    _emit_audit(audit, "device_enrolled", actor,
                target={"type": "device", "id": str(uid or req.get("name", "?"))},
                details=details, store=store)


def _default_admins(store):
    """AdminEngine colocated with peers.json / keystore.json."""
    base_dir = os.path.dirname(os.path.abspath(store.keys.store_file))
    return auth.AdminEngine(os.path.join(base_dir, auth.ADMINS_FILE))


# ---------------------------------------------------------------------------
# R2.8 Serve: internal CA + per-node TLS issuance (card t_b654dff2 L2)
# ---------------------------------------------------------------------------

_CA_LOCK = threading.Lock()
_CA_CACHE: "dict[Tuple[str, str], shomescale_ca.CertAuthority]" = {}


def _ca_base_dir(store):
    """Directory holding authoritative state (peers/keystore colocated).

    The CA private key lives ONLY here, on the coordinator (design §11.2).
    A store with no local state path (a store-less replica) gets None and
    every CA route answers `ca_unavailable` — never a guess.
    """
    path = getattr(store, "peers_file", None) \
        or getattr(getattr(store, "keys", None), "store_file", None)
    return os.path.dirname(os.path.abspath(path)) if path else None


def _ca_for(store, kind=None):
    base = _ca_base_dir(store)
    if base is None:
        return None
    key = (base, kind or shomescale_ca.CA_KIND_TLS)
    with _CA_LOCK:
        ca = _CA_CACHE.get(key)
        if ca is None:
            ca = shomescale_ca.CertAuthority(base, kind=key[1])
            _CA_CACHE[key] = ca
        return ca


def _issue_node_cert(store, uid, tls_pub):
    """Issue/renew the node cert for AUTHENTICATED peer `uid`.

    Returns (ok, response). The certificate subject is derived from the
    store's CANONICAL name for the authenticated uuid — a client-claimed
    name is never an input (same identity discipline as get_peers).
    """
    ca = _ca_for(store)
    if ca is None:
        return False, {"status": "error", "code": "ca_unavailable",
                       "msg": "no local state directory for the CA on this "
                              "coordinator"}
    try:
        ident.require_pub_b64(tls_pub, "tls_pub")
    except Exception:
        return False, {"status": "error", "code": "bad_key",
                       "msg": "tls_pub must be a 32-byte ed25519 public key"}
    with store.lock:
        info = store.peers.get(uid)
        name = info.get("name") if info else None
    if name is None:
        return False, {"status": "error", "msg": "Unknown peer"}
    ca.ensure_init()  # lazy root: `ca init` pre-creates it, but first
    # issuance works too (TOFU: clients pin the CA cert they first receive)
    out = ca.issue(name, tls_pub)
    out["status"] = "ok"
    out["ca_cert"] = ca.ca_cert_pem()
    if not store.set_tls_pub(uid, tls_pub):
        return False, {"status": "error", "msg": "Unknown peer"}
    logger.info("Serve: issued node cert for %s (SAN %s, not_after %s)",
                uid[:8], out["subject"],
                time.strftime("%Y-%m-%d", time.gmtime(out["not_after"])))
    return True, out


def _get_policy_response(store):
    """Raw policy text + hash + device records for the edge re-check.

    The edge compiles THIS text (shomescale_serve.PolicyGate), so the two
    enforcement layers provably share one policy file (design §11.4). No
    configured file -> empty text: the edge fails closed on compile, which
    is the same deny-by-default posture the coordinator takes.
    """
    text = ""
    path = getattr(store, "acls_file", None)
    if path and os.path.exists(path):
        with open(path) as f:
            text = f.read()
    devices = store.devices.all_records() if hasattr(store, "devices") else []
    return {"status": "ok", "policy_text": text,
            "policy_hash": hashlib.sha256(text.encode()).hexdigest(),
            "devices": devices}


# ---------------------------------------------------------------------------
# Route admin (design §4.2.2 step 4 — authenticated admin action, S2 gate)
# ---------------------------------------------------------------------------

def _handle_route_admin(store, action, req, ctx=None):
    # NOTE (network train): the legacy `store.check_admin_token` gate was
    # removed here — approve/revoke/list route now ride the unified
    # admin-hmac ADMIN_ACTIONS gate in handle_client (one admin authority).
    ctx = {} if ctx is None else ctx
    if not hasattr(store, "list_routes"):
        # HA/Postgres backend does not carry S2 routes (JSON sidecar only).
        return {"status": "error", "msg": "routes require the JSON store backend"}
    if action == "list_routes":
        return {"status": "ok", "routes": store.list_routes(),
                "epoch": store.epoch}
    if action == "approve_route":
        _, resp = store.approve_route(
            req.get("uuid") or req.get("name", ""),
            req.get("cidr", ""),
            mode=req.get("mode", "nat"),
        )
        ctx["uuid"] = resp.get("uuid")
        return resp
    if action == "revoke_route":
        _, resp = store.revoke_route(
            req.get("uuid") or req.get("name", ""), req.get("cidr", ""))
        ctx["uuid"] = resp.get("uuid")
        return resp
    if action == "get_route_policy":
        if not hasattr(store, "get_route_selection"):
            return {"status": "error", "msg": "route policy requires the "
                                              "JSON store backend"}
        return dict(store.get_route_selection(), status="ok")
    if action == "set_route_policy":
        if not hasattr(store, "set_route_selection"):
            return {"status": "error", "msg": "route policy requires the "
                                              "JSON store backend"}
        ok, resp = store.set_route_selection(req.get("mode", ""))
        return resp
    # ------------------------------------------------------ S3-B exit node
    if action == "list_exits":
        if not hasattr(store, "list_exits"):
            return {"status": "error",
                    "msg": "exit nodes require the JSON store backend"}
        return {"status": "ok", "exits": store.list_exits(),
                "epoch": store.epoch}
    if action == "approve_exit":
        _, resp = store.approve_exit(req.get("uuid") or req.get("name", ""))
        ctx["uuid"] = resp.get("uuid")
        return resp
    if action == "revoke_exit":
        _, resp = store.revoke_exit(req.get("uuid") or req.get("name", ""))
        ctx["uuid"] = resp.get("uuid")
        return resp
    return {"status": "error", "msg": "unreachable"}


# ---------------------------------------------------------------------------
# HA coordination front (S6 design §4.6): stateless front over an
# authoritative store; a store-less replica fails closed with 503.
# ---------------------------------------------------------------------------

# Actions that mutate authoritative state. A replica that lost the store
# refuses these (§4.6.6: reads only) with 503 store_unavailable.
MUTATING_ACTIONS = {"register", "rotate_keys", "reload_acls", "get_keys",
                    "hello"}


class ApiFront:
    """Stateless coordination front over an authoritative store.

    Holds NO mutable local state. When configured for the Postgres store
    but the store is unreachable at startup, it degrades to 503s from a
    startup snapshot; a background reconnect probe swaps the live store
    back in and adopts the STORE's epoch (never its own). With the
    security-train wire, authentication itself needs the authoritative
    keystore, so a store-less replica serves NO data-plane reads.
    """

    def __init__(self, store=None, read_only_snapshot=None,
                 reconnect_probe=None):
        self.store = store
        self.snapshot = read_only_snapshot or {}
        self.probe = reconnect_probe

    @property
    def read_only(self):
        return self.store is None

    def get_store(self):
        return self.store


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def handle_client(conn, addr, api_or_store, admins=None, limiter=None,
                  observer_token=None, plaintext=False, api_ctx=None,
                  audit=None):
    """Handle one coordination request on an accepted connection.

    Read-path contract (t_7ff6ab5e): the socket carries a per-recv
    deadline (shared.SOCKET_READ_TIMEOUT_SECONDS, applied at accept and
    re-asserted here for direct callers). A stalled or partial-frame
    client can therefore pin this handler for at most one recv timeout,
    never indefinitely; timeouts mid-protocol (auth challenge 2nd
    message) surface as ReadTimeoutError and end the handler via the
    shared error path. This is deliberately NOT an idle-session kill:
    progress resets the deadline, so established authenticated peers —
    including the send-only watch_netmap stream — are unaffected.
    """
    # Back-compat: callers (and older tests) may pass a raw store object.
    api = (api_or_store if isinstance(api_or_store, ApiFront)
           else ApiFront(store=api_or_store))
    limiter = limiter or _AUTH_LIMITER
    try:
        # Read/write deadline so stalled clients cannot hold a worker forever.
        conn.settimeout(shared.SOCKET_READ_TIMEOUT_SECONDS)
    except OSError:
        pass
    try:
        req = recv_json(conn)
    except (ConnectionError, Exception) as e:
        logger.debug("Bad request from %s: %s", addr, e)
        conn.close()
        return

    response = {}
    try:
        action = req.get("action")

        if api.read_only and action in MUTATING_ACTIONS:
            # §4.6.6: replica without the store refuses allocation/approval.
            response = {"status": "error", "code": 503,
                        "msg": "store_unavailable (read-only replica)"}
            send_json(conn, response)
            return

        store = api.get_store()
        if store is None:
            # Peer/admin proofs verify against the AUTHORITATIVE keystore:
            # a degraded replica cannot authenticate anyone, so even reads
            # fail closed with 503 (the client keeps its cached peer set).
            # Anonymous snapshot reads are not an option: the auth envelope
            # is the only peer-view authority on this train.
            response = {"status": "error", "code": 503,
                        "msg": "store_unavailable (read-only replica)"}
            send_json(conn, response)
            return

        if action == "watch_netmap":
            # S6b D9: RESUMABLE NETMAP STREAM. Auth rides the normal peer
            # envelope (pinned identity first, frames second; a candidate
            # is trusted on epoch grounds only after it authenticates).
            # The connection stays open and carries {seq, epoch,
            # kind: full|delta} frames; seq advances on ANY netmap change
            # (endpoint roam included), epoch certifies policy only.
            # A standby raises StoreUnavailable before the first frame ->
            # the standard 503 path below.
            # R8-P0A: this path bypassed the PEER_ACTIONS dispatch gate,
            # so expired/grace keys streamed netmaps and frames carried
            # EVERY online peer regardless of the viewer's ACL position.
            # Apply the same identity gates as _dispatch_peer and stream
            # ONLY what this authenticated viewer may see (get_peers
            # visibility) in both backends.
            ident, eff_req = _auth_peer(req, addr, store, limiter, conn)
            uid = ident["uuid"]
            if ident.get("expired"):
                raise auth.AuthError(
                    "key_expired",
                    "node key expired; netmap streaming requires a "
                    "proven rotation")
            if ident.get("grace"):
                raise auth.AuthError(
                    "stale_key",
                    "peer key rotated; fetch new keys before streaming")
            _serve_netmap_stream(conn, store, eff_req, ident, addr)
            return

        if action in auth.PEER_ACTIONS:
            ident, eff_req = _auth_peer(req, addr, store, limiter, conn)
            response = _dispatch_peer(action, eff_req, ident, addr, store,
                                      audit=audit)
        elif action in auth.ADMIN_ACTIONS:
            # The return value is the VERIFIED credential record; the
            # audit actor comes from here, never from req["auth"].
            admin_rec = _auth_admin(req, addr, store, limiter, conn, admins,
                                    auth.ADMIN_ACTIONS[action])
            audit_ctx = {}
            response = _dispatch_admin(action, req, store, admin_rec,
                                       audit_ctx, api_ctx=api_ctx)
            # P5 credential actions (api_token_*/oauth_*/webhook_*) are
            # absent from ROUTE_TABLE, so this R2.7 emitter no-ops for
            # them; _dispatch_admin_api already audited them on the API
            # chain.
            _audit_admin_action(audit, action, req, store, admin_rec,
                                response, audit_ctx)
        elif action == "register":
            # Bootstrap trust anchor. Enrollment gate (R2.4): a per-purpose
            # auth key REPLACES the shared enrollment token; a request
            # without one keeps the legacy SHOMESCALE_ENROLL_TOKEN path.
            auth_key = req.get("auth_key")
            auth_caps = None
            if auth_key is not None:
                if not (req.get("device_pub") or req.get("node_pub")):
                    send_json(conn, {
                        "status": "error", "code": "auth_key_requires_v2",
                        "msg": "auth keys require key-hierarchy v2 "
                               "(client-generated device/node keys)"})
                    return
                if not hasattr(store, "auth_keys"):
                    send_json(conn, {
                        "status": "error", "code": "not_supported",
                        "msg": "auth keys unsupported by this store"})
                    return
                ok_key, caps = store.auth_keys.redeem(str(auth_key))
                if not ok_key:
                    logger.warning("auth key rejected from %s: %s",
                                   addr[0], caps.get("code"))
                    send_json(conn, {"status": "error", **caps})
                    return
                auth_caps = caps
            else:
                auth.check_enroll_token(req.get("enroll_token"))
            # P0-B: every field below is attacker-controlled and flows into
            # EVERY peer's wg0.conf. Validate at the trust boundary; a
            # newline in name/port/local_endpoint would forge wg-quick
            # directives (PreUp/PreDown run as root).
            name = auth.require_peer_name(req["name"])
            port = auth.require_port(req["port"])
            local_endpoint = req.get("local_endpoint")
            if local_endpoint is not None:
                local_endpoint = auth.require_ipv4_endpoint(local_endpoint)
            if req.get("device_pub") or req.get("node_pub"):
                # KEY-HIERARCHY v2 (R2.2): client generated everything;
                # the server receives PUBLIC halves plus a device-key
                # signature and NEVER sees a private key.
                ok, response = store.register_v2(
                    name,
                    req.get("device_pub", ""),
                    req.get("node_pub", ""),
                    f"{addr[0]}:{port}",
                    local_endpoint=local_endpoint,
                    enroll_msg=req.get("enroll"),
                    device_sig=req.get("device_sig"),
                     auth_caps=auth_caps,
                     key_expiry_days=req.get("key_expiry_days"),
                )
            else:
                # LEGACY dual-accept window (pre-v2 clients, e.g. the
                # un-upgraded Pis): server mints the keypair and hands
                # the private half to the registering peer exactly once;
                # it is quarantined in escrow.json until the peer
                # migrates via a proven rotate, or is revoked.
                ok, response = store.register(
                    name,
                    req["pubkey"],
                    f"{addr[0]}:{port}",
                    local_endpoint=local_endpoint,
                    key_expiry_days=req.get("key_expiry_days"),
                )
                if ok:
                    # Private key goes ONLY to the registering peer itself.
                    uid = response.get("uuid")
                    if uid:
                        privkey, _, gen = store.keys.get_keypair(uid) \
                            if hasattr(store, "keys") else store.get_keypair(uid)
                        if privkey:
                            response["privkey"] = privkey
                            response["legacy_escrow"] = True
                            # R2.1 AUDIT EVENT (residual until R2.2 retires
                            # server-side key minting, see docs/THREAT_MODEL.md):
                            # a server-minted WireGuard private key crossed the
                            # coordination wire. On TLS it is at least
                            # confidentiality-protected end to end; a plaintext
                            # delivery is called out explicitly.
                            logger.info(
                                "AUDIT register privkey-delivered peer=%s uid=%s "
                                "transport=%s%s",
                                name, uid,
                                "plaintext" if plaintext else "tls",
                                "" if not plaintext else
                                " !! R2.1 RESIDUAL OVER DEPRECATED PLAINTEXT",
                            )
            if ok:
                # R2.4: enrollment may be gated (auth key required and/or
                # device approval on) -> the fresh device may come back
                # pending_approval instead of active.
                if response.get("status") == "pending_approval":
                    logger.info("device %s (%s) awaiting approval",
                                response.get("device_id"), name)
                # S2: registration may carry first route advertisement
                # (v2 and legacy paths alike).
                uid = response.get("uuid")
                adv = req.get("advertised_routes")
                if uid and adv is not None and hasattr(store, "advertise"):
                    _, adv_resp = store.advertise(uid, adv)
                    response["routes"] = adv_resp
                # S3-B: registration may carry the first exit request too
                # (still only a REQUEST — approval is the config change).
                if uid and req.get("advertise_exit") is not None and \
                        hasattr(store, "advertise_exit"):
                    _, e_resp = store.advertise_exit(
                        uid, bool(req["advertise_exit"]))
                    response["exit_advertisement"] = e_resp
                # R2.8 auto-issue at enrollment: the node generated its own
                # TLS keypair and sends only the public half; the CA signs
                # the CANONICAL name of the just-registered identity.
                if uid and req.get("tls_pub"):
                    cert_ok, cert_resp = _issue_node_cert(
                        store, uid, req["tls_pub"])
                    if cert_ok:
                        for k in ("cert_pem", "subject", "not_before",
                                  "not_after", "ca_fingerprint", "ca_cert"):
                            response[k] = cert_resp[k]
                    else:
                        # Enrollment must not fail because Serve material
                        # could not be issued; the daemon retries via
                        # ca_issue on its next peer check.
                        response["tls_issue_error"] = cert_resp.get("msg",
                                                                    "unknown")
                else:
                    ca = _ca_for(store)
                    if uid and ca is not None and ca.initialized:
                        # No TLS key offered (pre-Serve client): hand out
                        # the CA anyway so the node can pin it early.
                        response["ca_cert"] = ca.ca_cert_pem()
            _audit_register(audit, req, response, store)
        elif action == "report_observed":
            # S4: relay observer -> control plane. Internal action with
            # its OWN token gate (deny when the server has none
            # configured); constant-time compare, never a bare !=.
            presented = str(req.get("observer_token", ""))
            if not observer_token or not hmac.compare_digest(
                    presented, str(observer_token)):
                response = {"status": "error", "msg": "unauthenticated observer"}
                logger.warning("report_observed rejected (bad/missing observer "
                               "token) from %s", addr[0])
            elif not hasattr(store, "record_observed"):
                response = {"status": "error",
                            "msg": "observer not supported by this "
                                   "store backend"}
            else:
                matched = 0
                for item in req.get("observations", []):
                    if store.record_observed(item.get("pubkey"),
                                             item.get("observed"),
                                             item.get("last_seen")):
                        matched += 1
                response = {"status": "ok", "matched": matched}
        else:
            response = {"status": "error", "msg": f"Unknown action: {action}"}
        send_json(conn, response)
    except auth.AuthError as e:
        # SINGLE fail() site for the whole protocol (F-3): auth helpers only
        # raise, they never count. A `rate_limited` rejection is NOT a new
        # failure — counting it would self-extend the lockout with every
        # probe during the window.
        if e.code != "rate_limited":
            limiter.fail(addr[0])
        logger.warning("Auth rejected from %s (%s): %s", addr,
                       req.get("action"), e.code)
        try:
            resp = {"status": "error", "code": e.code, "msg": e.msg}
            if e.code == "revoked":
                # Unified teardown signal (P0-2): the daemon tears down
                # WireGuard on the boolean `revoked` field, whatever the
                # auth layer's error code shape is.
                resp["revoked"] = True
            if e.code == "key_expired":
                # R2.5: NOT a teardown signal. The daemon keeps its key
                # files and drives a client-side rotate to re-auth.
                resp["key_expired"] = True
            send_json(conn, resp)
        except Exception:  # noqa: S110 reason="best-effort reply to a peer that may already be gone"
            pass
    except PoolExhaustedError as e:
        # Explicit pool-exhaustion contract (T10), not a generic error.
        logger.error("IP pool exhausted for %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "code": 409,
                             "reason": "pool_exhausted", "msg": str(e)})
        except Exception:  # noqa: S110 reason="best-effort 409 reply; original PoolExhaustedError already logged"
            pass
    except StoreUnavailable as e:
        logger.error("Store unavailable handling %s from %s: %s",
                     req.get("action") if isinstance(req, dict) else "?",
                     addr, e)
        try:
            send_json(conn, {"status": "error", "code": 503,
                             "msg": "store_unavailable"})
        except Exception:  # noqa: S110 reason="best-effort 503 reply; original StoreUnavailable already logged"
            pass
    except KeyError as e:
        logger.warning("Missing key in request from %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "msg": f"Missing field: {e}"})
        except Exception:  # noqa: S110 reason="best-effort 400 reply; original KeyError already logged"
            pass
    except ReadTimeoutError as e:
        # Stalled mid-protocol peer (slowloris-style): reclaim quietly.
        # A traceback here would let every stalled probe spam the log, and
        # a response send would just burn another timeout — the finally
        # closes the socket and the thread returns to the pool.
        logger.debug("Read timeout from %s: %s", addr, e)
    except Exception:
        logger.exception("Error handling client %s", addr)
        try:
            # Error contract §5.3: do not leak internal exception text.
            send_json(conn, {"status": "error", "code": 500,
                             "msg": "internal_error"})
        except Exception:  # noqa: S110 reason="best-effort 500; original failure logged via logger.exception above"
            # R11-Q6: annotate the lost error response (R11 audit: silent
            # 500-send failure is invisible to operators chasing hangs).
            logger.debug("could not send 500 response to %s", addr)
    finally:
        conn.close()


def _auth_peer(req, addr, store, limiter, conn):
    """wg-keyproof challenge/response. Returns authenticated peer uuid.

    Message 1 carries auth{uuid, client_nonce}; we answer with a challenge
    and wait for message 2 on the SAME connection carrying auth.proof.
    The ephemeral private key lives only in this call's stack; the proof is
    bound to fresh nonces, so it is not replayable.
    """
    a = req.get("auth") or {}
    limiter.check(addr[0])
    if a.get("method") != "wg-keyproof":
        raise auth.AuthError("auth_required",
                             "action requires peer identity proof")
    uid = str(a.get("uuid", ""))
    _priv, registered_pub, gen = store.keys.get_keypair(uid)
    # P2-9: NO pre-challenge `unknown_peer` answer. A distinguishable
    # error before the challenge lets unauthenticated callers enumerate
    # registered uuids. We issue the challenge for EVERY uuid and let
    # verification fail identically (invalid_proof) below: an unknown
    # uuid has no registered pubkey, so _verify_peer_proof cannot derive
    # a matching shared secret and returns exactly the response a
    # registered peer with a wrong proof gets. Pre- and post-challenge
    # responses are then byte-identical in shape and code.
    # (`revoked` stays a pre-challenge answer on purpose: the unified
    # teardown signal P0-2 requires the daemon to receive revoked:true
    # without key material it no longer has.)
    if store.is_revoked(uid):
        # Revoked peers lose BOTH the current key and the rotation grace.
        # store.is_revoked covers BOTH revocation authorities (keystore
        # flag and the peers.json entry), so no half-revoked state can
        # slip past the auth gate into dispatch.
        raise auth.AuthError("revoked", "peer key material revoked")

    client_nonce = str(a.get("client_nonce", ""))
    proof = a.get("proof")

    if proof is None:
        # Issue challenge with a fresh ephemeral keypair, then block for
        # the client's second message on this connection.
        eph_priv = os.urandom(32)
        eph_pub_b64 = base64.b64encode(auth.x25519_pub(eph_priv)).decode()
        # PendingChallenge is the single authoritative record of what THIS
        # connection issued: the response must echo its server_nonce and
        # the proof is verified only against that stored value. (The
        # ephemeral already binds proofs per-connection, but the echoed
        # nonce must never be trusted as verification input.)
        challenge = auth.PendingChallenge(
            kind="peer", identity=uid, client_nonce=client_nonce,
            server_nonce=auth.new_nonce(), eph_priv=eph_priv,
            server_eph_pub_b64=eph_pub_b64)
        send_json(conn, {"status": "challenge",
                         "server_nonce": challenge.server_nonce,
                         "server_pubkey": challenge.server_eph_pub_b64})
        req2 = recv_json(conn)
        a2 = req2.get("auth") or {}
        if (a2.get("uuid") != uid or a2.get("client_nonce") != client_nonce):
            raise auth.AuthError("bad_challenge",
                                 "second message does not match challenge")
        try:
            issued_nonce = challenge.consume(a2.get("server_nonce", ""))
        except auth.AuthError:
            # F-3: auth helpers never count — handle_client is the single
            # fail() site (a bad/replayed server_nonce still fails once there).
            raise
        ident = _verify_peer_proof(uid, registered_pub, eph_priv,
                                   client_nonce, issued_nonce,
                                   a2.get("proof"), addr, limiter, store)
        # R6.2c: the pubkey that VERIFIED this session, exported for
        # identity-bound actions (relayb_challenge). It comes from the
        # keystore row the proof was checked against — never from the
        # request — so payload fields can never claim another node's key.
        ident["node_pub"] = registered_pub
        # The issued nonce binds any second-message payload (e.g. the
        # `rotate` device signature) to THIS authenticated connection.
        ident["server_nonce"] = issued_nonce
        # R2.5: an EXPIRED key authenticates (TLS + PoP succeeded) but
        # dispatch restricts it to get_keys/rotate-class actions until
        # the client re-authenticates with a proven rotation. This is
        # deliberately checked AFTER proof verification: expiry never
        # changes the auth exchange's shape (no oracle).
        ident["expired"] = bool(store.is_key_expired(uid))
        # Dispatch acts on the AUTHENTICATED second message, which is
        # where rotate payloads ride (first message carries only auth).
        return ident, req2

    # Single-message path (proof supplied up front is only valid if the
    # client already knows server nonces - never happens; reject hard).
    raise auth.AuthError("bad_request",
                         "proof without challenge is never valid")


# R8-P0A: fixed dummy u-coordinate for the unknown-uuid proof path.
# Deliberately an INDEPENDENT random point - NOT the X25519 basepoint
# (bytes([9]) + bytes(31)) and NOT low-order/zero. The old basepoint
# dummy let an attacker who knows the server EPHEMERAL public key (sent
# in the clear with the challenge) derive the same shared secret they
# use for a legitimate proof: X25519(eph_priv, basepoint) == server_pub.
# Unknown uuids therefore AUTHENTICATED (full bypass, reproduced). With
# this constant the attacker's HMAC can never match (the dummy's secret
# is nobody's), while the X25519 + HMAC work keeps P2-9 timing parity.
_DUMMY_UCOORD = bytes.fromhex(
    "36a3b672405e46a897aee1f845afc115e169fdd007a05e80424ef49337ffe97c")


def _peer_hmac(shared, client_nonce, server_nonce, uid):
    return hmac.new(
        shared,
        auth._transcript(b"peer", client_nonce, server_nonce, uid),
        hashlib.sha256).hexdigest()


def _verify_peer_proof(uid, registered_pub_b64, eph_priv, client_nonce,
                       server_nonce, proof, addr, limiter, store=None):
    """Verify possession proof. Returns {"uuid", "grace"}.

    registered_pub_b64 may be None (unknown uuid, P2-9): verification then
    runs against a dummy point and always fails with invalid_proof, so
    unknown uuids are indistinguishable from wrong proofs.

    Primary path: proof against the CURRENT registered pubkey.
    Grace path: proof against the PREVIOUS pubkey, accepted ONLY within
    AUTH_GRACE_SECONDS after a rotation and ONLY to fetch the new keypair
    (enforced by the caller via the returned grace flag).
    """
    if not proof or not client_nonce or not server_nonce:
        raise auth.AuthError("bad_request", "missing proof fields")
    try:
        if registered_pub_b64 is None:
            # P2-9 parity + R8-P0A fix: unknown uuid. Run the full
            # X25519 + HMAC against the fixed INDEPENDENT dummy point
            # so this path has the same crypto cost (timing) as the
            # known-peer path. The dummy is NOT the basepoint: the
            # challenge's server_pubkey equals X25519(eph_priv,
            # basepoint), so a basepoint dummy let an attacker compute
            # the valid HMAC proof for a NONEXISTENT uuid (auth bypass,
            # reproduced in review). With this point no attacker-side
            # computation can ever key the HMAC to the server's value;
            # the None check below then rejects unconditionally.
            client_pub = _DUMMY_UCOORD
        else:
            client_pub = auth._b64d(registered_pub_b64)
        shared = auth.x25519(eph_priv, client_pub)
    except auth.AuthError:
        # Any malformed/absent registered pubkey cannot produce a
        # possession proof: fail identically (no oracle on why). Migrated
        # legacy peers keep a real pubkey in the keystore (privkey is
        # None until first rotation - F2), so they authenticate fine.
        raise auth.AuthError("invalid_proof", "possession proof failed") from None
    if registered_pub_b64 is None:
        # R8-P0A: unknown uuid ALWAYS fails. The dummy comparison above
        # burned the same crypto work for timing parity; regardless of
        # its (impossible) outcome there is no registered key to have
        # proven possession of, so reject with the exact wrong-proof
        # error a registered peer gets (P2-9 indistinguishability).
        raise auth.AuthError("invalid_proof", "possession proof mismatch")
    if hmac.compare_digest(_peer_hmac(shared, client_nonce, server_nonce, uid),
                           str(proof)):
        limiter.decay(addr[0])
        return {"uuid": uid, "grace": False}

    # Grace path: old key right after rotation.
    if store is not None:
        prev_pub_b64, rotated_at = store.keys.get_prev_pubkey(uid)
        # The grace window is judged on the STORE clock (injectable in
        # tests/HA); last_rotated_at was stamped from the same clock.
        if prev_pub_b64 and (store.clock() - rotated_at
                             < auth.AUTH_GRACE_SECONDS):
            try:
                shared_prev = auth.x25519(eph_priv, auth._b64d(prev_pub_b64))
            except auth.AuthError:
                shared_prev = None
            if shared_prev is not None and hmac.compare_digest(
                    _peer_hmac(shared_prev, client_nonce, server_nonce, uid),
                    str(proof)):
                limiter.decay(addr[0])
                return {"uuid": uid, "grace": True}

    raise auth.AuthError("invalid_proof", "possession proof mismatch")


def _auth_admin(req, addr, store, limiter, conn, admins, scope):
    a = req.get("auth") or {}
    limiter.check(addr[0])
    if a.get("method") != "admin-hmac":
        raise auth.AuthError("auth_required",
                             "action requires an authenticated admin credential")
    admin_id = str(a.get("admin_id", ""))
    if admins is None:
        raise auth.AuthError("no_admins", "no admin credentials configured")

    client_nonce = str(a.get("client_nonce", ""))
    if a.get("proof") is None:
        if not client_nonce:
            raise auth.AuthError("bad_request", "auth.client_nonce missing")
        # The admin HMAC key is STATIC (sha256(secret)) with no ephemeral,
        # so replay resistance lives entirely in the server nonce: the
        # response must echo the exact nonce issued on THIS connection
        # and is verified only against that stored value. Without this
        # equality check, msg2 of one captured plaintext admin session
        # replays forever on fresh connections (full admin).
        challenge = auth.PendingChallenge(
            kind="admin", identity=admin_id, client_nonce=client_nonce,
            server_nonce=auth.new_nonce())
        send_json(conn, {"status": "challenge",
                         "server_nonce": challenge.server_nonce})
        req2 = recv_json(conn)
        a2 = req2.get("auth") or {}
        if (a2.get("admin_id") != admin_id
                or a2.get("client_nonce") != client_nonce):
            raise auth.AuthError("bad_challenge",
                                 "second message does not match challenge")
        try:
            issued_nonce = challenge.consume(a2.get("server_nonce", ""))
        except auth.AuthError:
            # F-3: auth helpers never count — handle_client is the single
            # fail() site (a bad/replayed server_nonce still fails once there).
            raise
        rec = admins.verify_proof(admin_id, client_nonce, issued_nonce,
                                  a2.get("proof"))
    else:
        # Same hard reject as the peer path: pre-supplied proofs are invalid.
        raise auth.AuthError("bad_request",
                             "proof without challenge is never valid")
    if scope not in rec.get("scopes", []):
        raise auth.AuthError("forbidden_scope",
                             f"admin credential lacks scope '{scope}'")
    limiter.decay(addr[0])
    # The HMAC verified the secret OF THIS admin_id specifically, so the
    # id is now a server-verified identity: attach it for the audit actor
    # (Actor.admin reads record["id"]; the request's claimed strings never
    # reach this point for a different id).
    return {**rec, "id": admin_id}


def _serve_netmap_stream(conn, store, req, uid, addr):
    """Persistent watch_netmap delivery (S6b D9).

    Frame contract (store.watch_netmap): {seq, epoch, kind, lease_confirmed}
    plus peers (full) or added/updated/removed (delta). The delivered cursor
    advances after every frame, so later frames on THIS connection are
    deltas; a client that reconnects passes since_seq and resumes from the
    retained window (or gets a full map when the cursor is older).

    Bounds: poll_seconds controls wake latency, max_seconds caps one
    connection so a silently-dead client cannot pin a handler thread.
    Client disconnect is normal shutdown (debug-level, no exception spam).
    """
    since = req.get("since_seq")
    try:
        since = int(since) if since is not None else None
    except (TypeError, ValueError):
        since = None
    try:
        poll = min(max(float(req.get("poll_seconds", 2.0)), 0.1), 30.0)
    except (TypeError, ValueError):
        poll = 2.0
    try:
        max_seconds = min(max(float(req.get("max_seconds", 300.0)), 1.0),
                          3600.0)
    except (TypeError, ValueError):
        max_seconds = 300.0
    deadline = time.time() + max_seconds
    delivered = None
    # R8-P0A: `uid` is the AUTHENTICATED ident dict from _auth_peer (the
    # dispatch path pins identity the same way). Frames are filtered to
    # this viewer's get_peers visibility inside the store.
    viewer_uuid = uid["uuid"] if isinstance(uid, dict) else uid
    logger.info("watch_netmap stream opened for %s (since_seq=%r)",
                viewer_uuid, since)
    try:
        while True:
            frame = store.watch_netmap(since_seq=since,
                                       viewer_uuid=viewer_uuid)
            send_json(conn, frame)
            delivered = frame["seq"]
            since = delivered  # every later frame on this conn is a delta
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            new_seq = store.wait_for_seq_change(
                delivered, timeout=min(poll, remaining))
            if new_seq <= delivered:
                continue  # poll tick: nothing netmap-visible happened
    except (OSError, ConnectionError, ValueError) as e:
        # Broken pipe / reset / framing error = client left. Normal.
        logger.debug("watch_netmap stream to %s closed: %s", uid, e)
    finally:
        logger.info("watch_netmap stream ended for %s (last seq=%r)",
                    uid, delivered)


# ---------------------------------------------------------------------------
# S5a: the relay map — CONTROL-PLANE-OWNED object (design delta D3).
# Operators publish it as JSON (SHOMESCALE_RELAY_MAP, or set_relay_map() for
# embedded/test use). Clients FETCH it over the authenticated channel,
# CACHE it on disk, and keep using the stale cache while this server is
# down — so an empty/absent map here never strands existing clients.
# ---------------------------------------------------------------------------
_RELAY_MAP = None
_RELAY_MAP_LOCK = threading.Lock()
# R11-Q9 (R10-AUDIT-CODE §3.9): "no map configured" and "map file is
# broken" are DIFFERENT facts. Callers distinguish them via
# get_relay_map_error(); the server start path refuses to boot on a
# broken map (validate_relay_map_config).
_RELAY_MAP_ERROR: "str | None" = None


class RelayMapConfigError(RuntimeError):
    """R11-Q9: SHOMESCALE_RELAY_MAP is set but the map cannot be loaded.
    A routing-deciding config object must not silently degrade to
    'no map' — every client would keep using a cached map the operator
    believes replaced it."""


def set_relay_map(rmap):
    """Install the authoritative RelayMap (or None to unset). Bumps a
    fresh map_version so fetching clients notice the change."""
    global _RELAY_MAP, _RELAY_MAP_ERROR
    with _RELAY_MAP_LOCK:
        _RELAY_MAP = rmap
        if rmap is not None:
            _RELAY_MAP_ERROR = None


def load_relay_map(path=None):
    """Load/validate the operator map file into the control plane."""
    path = path or os.environ.get("SHOMESCALE_RELAY_MAP", "")
    if not path:
        return None
    with open(path) as f:
        rmap = relaymap.RelayMap.parse(f.read())
    rmap.validate()
    set_relay_map(rmap)
    return rmap


def validate_relay_map_config():
    """R11-Q9 startup contract: if SHOMESCALE_RELAY_MAP is set, the file
    MUST load — a broken map is a startup failure, not a runtime surprise.

    Returns the loaded RelayMap (or None when no map is configured).
    Raises RelayMapConfigError when the configured file is unreadable or
    fails validation. The server start path calls this BEFORE binding
    sockets; the lazy getter below keeps its never-raise contract for
    request paths (a getter must not turn into a 500) but records the
    failure so callers and diagnostics can tell 'absent' from 'broken'.
    """
    global _RELAY_MAP_ERROR
    path = os.environ.get("SHOMESCALE_RELAY_MAP", "")
    if not path:
        return None
    try:
        rmap = load_relay_map(path)
    except (OSError, ValueError, relaymap.RelayMapError) as e:
        with _RELAY_MAP_LOCK:
            _RELAY_MAP_ERROR = str(e)
        raise RelayMapConfigError(
            f"SHOMESCALE_RELAY_MAP={path!r} cannot be loaded: {e}") from e
    return rmap


def get_relay_map_error():
    """R11-Q9: None = healthy (loaded, or nothing configured). A string =
    the configured map file failed to load (last reason)."""
    with _RELAY_MAP_LOCK:
        return _RELAY_MAP_ERROR


def get_relay_map_object():
    global _RELAY_MAP_ERROR
    with _RELAY_MAP_LOCK:
        if _RELAY_MAP is not None or not os.environ.get(
                "SHOMESCALE_RELAY_MAP"):
            return _RELAY_MAP
    # R11-Q9: load OUTSIDE the lock. load_relay_map() installs through
    # set_relay_map(), which takes this very (non-reentrant) lock — the
    # previous shape deadlocked the first get_relay_map request whenever
    # an env-configured map had not been loaded yet. A concurrent double
    # load is benign (same file parsed twice, last install wins).
    try:
        load_relay_map()
    except (OSError, ValueError, relaymap.RelayMapError) as e:
        with _RELAY_MAP_LOCK:
            already = _RELAY_MAP_ERROR == str(e)
            _RELAY_MAP_ERROR = str(e)
        if not already:
            logger.error("relay map load failed: %s", e)
        return None
    with _RELAY_MAP_LOCK:
        return _RELAY_MAP


def _decorate_relayb_vnis(peers, ident):
    """R6.2c get_peers projection: add ``relay_b_vni`` for every peer
    that is relay-B capable, from the pair-allocation table. Silent
    no-op when the requesting node itself never announced capability
    (no shim => the field would only confuse client_relayb)."""
    if _RELAYB_CP is None:  # R11-Q5: control plane not initialised
        return                # -> same silent no-op as no capability
    my = _node_pub_hex(ident)
    if my is None or not _RELAYB_CP.is_capable(my):
        return
    for p in peers:
        theirs = _pub_b64_to_hex(p.get("pubkey", ""))
        if not theirs or theirs == my or not _RELAYB_CP.is_capable(theirs):
            continue
        vni = _RELAYB_CP.ensure_allocation(my, theirs)
        if vni is not None:
            p["relay_b_vni"] = vni


def _decorate_relayc_allocs(peers, ident):
    """R10-FOLLOWUP-RELAYC get_peers projection: mark every relay-TLS
    capable peer whose PAIR is allocated as ``relay_tls_alloc`` (the
    option-C mirror of relay_b_vni — the framed relay has no vni, the
    pair allocation is the grant). Lazy: allocation happens on first
    mutual appearance of two capable, mutually visible nodes; a node
    without the field never grows a RELAY_TLS candidate. Silent no-op
    when the requesting node itself never announced capability."""
    if _RELAYC_CP is None:
        return
    my = _node_pub_hex(ident)
    if my is None or not _RELAYC_CP.is_capable(my):
        return
    for p in peers:
        theirs = _pub_b64_to_hex(p.get("pubkey", ""))
        if not theirs or theirs == my or not _RELAYC_CP.is_capable(theirs):
            continue
        if _RELAYC_CP.ensure_allocation(my, theirs) is not None:
            p["relay_tls_alloc"] = True


def _dispatch_peer(action, req, ident, addr, store, audit=None):
    """Peer actions; identity `ident['uuid']` is AUTHENTICATED, never
    client-claimed. `grace=True` means the peer authenticated with its
    PREVIOUS key inside the rotation grace window: only get_keys is allowed,
    so a rotated client can fetch its new keypair and nothing else."""
    uid = ident["uuid"]
    if ident.get("expired") and action not in ("get_keys", "rotate"):
        # R2.5: an expired key authenticates but is confined to the
        # re-auth path (get_keys/rotate-class) until it proves a fresh
        # node key. Its netmap is empty and peers have dropped it; the
        # daemon must rotate (or an admin must extend) to rejoin.
        raise auth.AuthError("key_expired",
                             "node key expired; drive a client-side "
                             "rotate to re-authenticate")
    if ident.get("grace") and action != "get_keys":
        raise auth.AuthError("stale_key",
                             "peer key rotated; fetch new keys first")
    if action == "hello":
        # P0-B: same trust-boundary validation as register; hello rewrites
        # the endpoint fields that every other peer's wg0.conf is built from.
        # R6.2c: a hello carrying relay_b=true marks the AUTHENTICATED node
        # key as running a relay-B shim; the flag is a capability signal
        # only — its claimed pubkeys/uuid are never consulted (the ident's
        # verified node_pub is). Sticky until logout/revoke/rotate.
        if _RELAYB_CP is not None and req.get("relay_b"):
            _hb = _node_pub_hex(ident)
            if _hb:
                _RELAYB_CP.mark_capable(_hb, uuid=uid)
        # R10-FOLLOWUP-RELAYC: same capability discipline for the TLS
        # relay (RELAY_TLS tier): the flag is a capability signal only,
        # the AUTHENTICATED node key is the subject. Sticky until
        # logout/revoke/rotate.
        if _RELAYC_CP is not None and req.get("relay_tls"):
            _hc = _node_pub_hex(ident)
            if _hc:
                _RELAYC_CP.mark_capable(_hc, uuid=uid)
        port = auth.require_port(req["port"])
        local_endpoint = req.get("local_endpoint")
        if local_endpoint is not None:
            local_endpoint = auth.require_ipv4_endpoint(local_endpoint)
        # R10: additive multi-address advertisement. FAIL-SOFT by design
        # (contrast local_endpoint above, which is strict): an invalid
        # entry is dropped, logged and counted — a stale or hostile extra
        # address must never cut a node off the mesh, and RFC1918-only
        # filtering here keeps a compromised peer from turning every other
        # node into an LAN scanner (path selection is never an
        # authorization channel). Key present but wholly invalid clears
        # the list; key absent leaves the stored list untouched.
        local_endpoints = req.get("local_endpoints")
        if local_endpoints is not None:
            local_endpoints, dropped = shared.sanitize_local_endpoints(
                local_endpoints)
            if dropped:
                logger.warning(
                    "hello %s: dropped %d invalid local_endpoints "
                    "entr%s (RFC1918 IPv4:port only; hello survives)",
                    uid, dropped, "y" if dropped == 1 else "ies")
                try:
                    import shomescale_metrics
                    shomescale_metrics.get_default_registry().inc(
                        "shomescaled_local_endpoint_entries_dropped_total",
                        value=dropped)
                except Exception:  # noqa: S110 — telemetry never gates
                    pass  # telemetry never gates the dataplane
        ok, response = store.hello(uid, f"{addr[0]}:{port}",
                                   local_endpoint=local_endpoint,
                                   nat_type=req.get("nat_type"),
                                   observed_udp_endpoint=req.get(
                                       "observed_udp_endpoint"),
                                   local_endpoints=local_endpoints)
        # S4c (R1 D6): RECORD the netcheck self-report for diagnosis
        # ("why is this pair relayed?"). It MUST NOT drive path
        # selection — path evidence is the WireGuard handshake, and the
        # report is unauthenticated self-assertion. Sanitized by the
        # store (whitelisted scalars only); never echoed to other peers.
        netcheck = req.get("netcheck")
        if isinstance(netcheck, dict) and ok and \
                hasattr(store, "record_netcheck"):
            store.record_netcheck(uid, netcheck)
        # R7-T4: OPTIONAL telemetry self-report rides the authenticated
        # hello. Absent or unknown-version -> ignored (old clients are
        # untouched). Sanitized to the bounded v1 whitelist HERE, at the
        # trust boundary, so the store never sees unsanitized client
        # text; invalid fields are dropped, never a hello rejection.
        # Metadata only — never echoed to peers, never bumps netmap_seq.
        telemetry = shared.telemetry_sanitize(req.get("telemetry"))
        if telemetry is not None and ok and \
                hasattr(store, "record_telemetry"):
            store.record_telemetry(uid, telemetry)
        response["epoch"] = store.epoch
        # S6b: heartbeat answer certified only when THIS instance served
        # it as lease holder; the standby refusal payload (ok=False) keeps
        # its own lease-naming error body and must not gain a True flag.
        if response.get("status") == "ok":
            response["lease_confirmed"] = True
        # S2: heartbeat may carry/refresh route ADVERTISEMENTS (T3: the
        # admin approve gate makes them effective, never the client).
        adv = req.get("advertised_routes")
        if adv is not None and hasattr(store, "advertise"):
            ok_a, adv_resp = store.advertise(uid, adv)
            if ok_a and (adv_resp.get("accepted")
                         or adv_resp.get("rejected")):
                response["routes"] = adv_resp
        # S3-B: heartbeat may carry/refresh the exit-node REQUEST (T3 shape:
        # the admin APPROVAL makes it effective, never the client) and an
        # exit SELECTION, which the server validates against the approved
        # serving set + the S3-A usage grant — unapproved selections are
        # refused here, at the control-plane boundary.
        if "advertise_exit" in req and hasattr(store, "advertise_exit"):
            ok_e, e_resp = store.advertise_exit(
                uid, bool(req.get("advertise_exit")))
            if ok_e:
                response["exit_advertisement"] = e_resp
        if "exit_node" in req and hasattr(store, "set_exit_selection"):
            ok_s, s_resp = store.set_exit_selection(uid,
                                                    req.get("exit_node"))
            response["exit_selection"] = s_resp
        # R2.6: lock advertisement (advisory head + approval gate) and our
        # own relayed node-key signature, so the daemon can self-check.
        if hasattr(store, "lock_advertisement"):
            response.update(store.lock_advertisement())
            own_sig = store.lock_own_sig(uid)
            if own_sig:
                response["own_node_key_sig"] = own_sig
        return response
    if action == "rotate":
        # Key-hierarchy v2 rotation (R2.2). Reaching this line already
        # proves the CURRENT node key (wg-keyproof above). The store
        # enforces the SECOND proof: an Ed25519 device signature over
        # the canonical rotate message bound to this connection's
        # server nonce. First rotate of a legacy peer doubles as
        # migration: it must carry device_pub and deletes the escrow.
        rotate_msg = req.get("rotate")
        if isinstance(rotate_msg, dict):
            rotate_msg = dict(rotate_msg)
            if rotate_msg.get("server_nonce") != ident.get("server_nonce"):
                raise auth.AuthError("bad_challenge",
                                     "device signature is bound to a "
                                     "different challenge")
            rotate_msg["server_nonce"] = ident.get("server_nonce", "")
        ok, response = store.rotate_node(
            uid,
            req.get("new_node_pub", ""),
            rotate_msg=rotate_msg,
            device_sig=req.get("device_sig"),
            device_pub=req.get("device_pub"),
        )
        if ok:
            logger.info("Node key rotated for %s (gen %s)", uid,
                        response.get("key_generation"))
            # R6.2c: a rotated node key is a NEW node key for the relay
            # plane — every allocation/capability recorded under the old
            # (just-verified) key is dropped; the daemon's next hello
            # re-marks capability under the fresh key and pairs lazily
            # re-allocate.
            if _RELAYB_CP is not None:
                _old = _node_pub_hex(ident)
                if _old:
                    _RELAYB_CP.drop_node(_old)
            # R10-FOLLOWUP-RELAYC: same for the TLS relay plane — old-key
            # allocations are revoked (live relay conns closed) and the
            # fresh key re-marks on its next hello.
            if _RELAYC_CP is not None:
                _old = _node_pub_hex(ident)
                if _old:
                    _RELAYC_CP.drop_node(_old)
        # G8: rotate is a config change made by the peer itself; the
        # actor is the AUTHENTICATED uuid (ident), never a claimed id.
        rot_details = ({"ok": True,
                        "key_generation": response.get("key_generation")}
                       if ok else
                       {"ok": False, "error": response.get("msg", "failed")})
        _emit_audit(audit, "node_key_rotated",
                    audit_mod.Actor("device", str(uid)),
                    target={"type": "device", "id": str(uid)},
                    details=rot_details, store=store)
        return response
    if action == "get_peers":
        if getattr(store, "is_pending", None) and store.is_pending(uid):
            # R2.4: a pending device gets NO netmap, whatever its ACL
            # position would otherwise be (S8 device approval).
            return {"status": "pending_approval", "peers": [],
                    "epoch": store.current_epoch()}
        # ACL filtering is bound to the AUTHENTICATED identity: the store
        # resolves uuid -> canonical name INTERNALLY (AclEngine matches on
        # names), so a client-claimed name is not an input here. The epoch
        # certifies the payload (§4.6.3 wire contract).
        epoch, peers = store.get_peers_with_epoch(source_uuid=uid)
        if peers is None:
            # Fail-closed store denial for a revoked identity: never
            # serialize as {"status":"ok","peers":null}. Convert to the
            # unified revoked signal (code + boolean) so the daemon's
            # teardown trigger fires on the boolean field.
            raise auth.AuthError("revoked", "peer key material revoked")
        resp = {"status": "ok", "peers": peers, "epoch": epoch,
                # S6b: this payload is served ONLY from the lease holder
                # (a standby raised StoreUnavailable above). Clients gate
                # acceptance on this flag (EpochGuard lease gate).
                "lease_confirmed": True}
        # R6.2c: inject relay_b_vni for pairs where BOTH nodes announced
        # relay-B capability (hello heartbeat). Lazy: the allocation is
        # created and pushed to the relay on first mutual appearance, and
        # a node without a shim never sees the field (client_relayb keys
        # the RELAY_UDP candidate off it).
        if _RELAYB_CP is not None:
            _decorate_relayb_vnis(peers, ident)
        # R10-FOLLOWUP-RELAYC: same lazy projection for the TLS relay
        # tier (RELAY_TLS candidates key off relay_tls_alloc).
        if _RELAYC_CP is not None:
            _decorate_relayc_allocs(peers, ident)
        # R10: relay-B dial address rides the netmap (pure data, set by
        # the RELAY card's startup flag via set_relay_b_advertise; absent
        # when not advertised). Client-side last-known-good caching and
        # RELAY_UDP consumption belong to R10-IMPL-RELAY.
        if _RELAY_B_ADVERTISE:
            resp["relay_b"] = {"endpoint": _RELAY_B_ADVERTISE}
        # R10-FOLLOWUP-RELAYC: the TLS relay dial address + certificate
        # pin ride the netmap (pure data, both installed at startup by
        # start_relay_tls). The pin travels INSIDE the authenticated
        # control channel, so the client never has to trust the relay
        # about its own identity. Absent field = no tier (fail-closed).
        if _RELAY_TLS_ADVERTISE:
            rt = {"endpoint": _RELAY_TLS_ADVERTISE}
            if _RELAY_TLS_PIN:
                rt["pin"] = _RELAY_TLS_PIN
            resp["relay_tls"] = rt
        # P2: the DNS policy document rides the netmap (design decision:
        # DNS is state delivered in the peer payload; the client renders
        # and materialises it locally, so a later directory outage cannot
        # strand a connected device). JSON stores carry it; the Postgres
        # backend does not yet (S2 precedent) and serves policy-less.
        if hasattr(store, "get_dns_policy"):
            resp["dns"] = store.get_dns_policy()
        # Router-role payload (S2 design §4.2.4, T4): own route state +
        # server-rendered per-prefix source sets so the router enforces the
        # SAME ACL the control plane advertises. S2 routes live in the
        # JSON store sidecar; the Postgres HA backend does not carry them
        # yet, so such routers simply receive no rules.
        if hasattr(store, "routes_self_and_rules"):
            with store.lock:
                name = store.peers.get(uid, {}).get("name")
            if name is None:
                return {"status": "error", "msg": "Unknown peer"}
            routes_self, router_rules = store.routes_self_and_rules(name)
            if routes_self:
                resp["routes_self"] = routes_self
            if router_rules:
                resp["router_rules"] = router_rules
        # R2.6 lock: advisory head in the netmap + relayed node-key
        # signatures per peer. The daemon re-verifies every sig against ITS
        # OWN TKA before the peer touches wg0 — relay attribution is data.
        if hasattr(store, "lock_advertisement"):
            adv = store.lock_advertisement()
            resp["approval_gate"] = adv["approval_gate"]
            if adv["lock_head"]:
                resp["lock_head"] = adv["lock_head"]
                if adv["lock_disabled"]:
                    resp["lock_disabled"] = True
            store.lock_attach_sigs(resp["peers"])
        # S2b (R1 D10): per-prefix HA visibility — eligible routers, which
        # one is primary, the selection policy + published failover bound,
        # and prefixes to BLACKHOLE (all routers of a more-specific prefix
        # down; never fall back to a broader served prefix).
        if hasattr(store, "routes_ha_view"):
            ha = store.routes_ha_view(uid)
            if ha:
                resp["route_ha"] = ha
                # Election state may have bumped the epoch during this
                # call; certify the payload with the FRESH epoch.
                resp["epoch"] = store.epoch
        # S3-B exit node: own exit state (+ the server-rendered wg-exit0
        # dataplane contract while this node SERVES), the offered-exit list
        # (only for policy-authorized clients — S3-A gate), and the valid
        # selection. Empty view adds nothing: an exit-free netmap is
        # byte-identical to the pre-S3 payload (features stay off by
        # default down to the wire format).
        if hasattr(store, "exit_view_for"):
            resp.update(store.exit_view_for(uid))
        return resp
    if action == "report_path":
        # S4: per-peer path state for the dashboard ("why relayed?").
        # Identity is the AUTHENTICATED uuid — the client-claimed
        # uuid/name in the payload is ignored. Path telemetry has no
        # Postgres HA table yet: ack as a no-op rather than crash.
        if not hasattr(store, "record_path"):
            return {"status": "ok", "msg": "path telemetry not stored "
                    "by this backend"}
        # R10-DIAG: the client is UNTRUSTED input (same rule as
        # record_netcheck): re-sanitize the report to bounded metadata
        # before it can touch the store, whatever the client sent.
        if store.record_path(uid, shared.sanitize_path_report(
                req.get("paths") or {})):
            return {"status": "ok"}
        return {"status": "error", "msg": "Unknown node"}
    if action == "relayb_challenge":
        # R6.2c: option-B bind-challenge fetch (the counterpart of
        # client_relayb.control_channel_challenge). The AUTHENTICATED node
        # key is the only authority: claimed my_pub must equal it, the
        # vni must be a directory allocation for exactly {my_pub,
        # peer_pub}, and the challenge itself comes from the RELAY via
        # the control plane — never from anything the client can see on
        # the relay's wire. Every failure answers with a generic error
        # (the fetcher returns None -> the shim refuses the bind ->
        # RELAY_UDP never appears; fail closed, no downgrade to echoing
        # the wire copy).
        if _RELAYB_CP is None:
            return {"status": "error", "code": "relayb_disabled",
                    "msg": "no relay-B control plane configured"}
        authed_hex = _node_pub_hex(ident)
        if authed_hex is None:
            raise auth.AuthError("bad_request",
                                 "session carries no verified node key")
        vni = req.get("vni")
        my_pub = relayb_cp.norm_pub_hex(req.get("my_pub"))
        peer_pub = relayb_cp.norm_pub_hex(req.get("peer_pub"))
        if (my_pub is None or peer_pub is None
                or isinstance(vni, bool) or not isinstance(vni, int)
                or not 0 <= vni <= 0xFFFFFF):
            return {"status": "error", "code": "bad_request",
                    "msg": "relayb_challenge needs int vni and 64-hex pubs"}
        if my_pub != authed_hex:
            # Identity the caller CLAIMS is never an input; a fetch for
            # someone else's challenge is exactly an impersonation
            # attempt on the bind handshake.
            logger.warning("relayb_challenge identity mismatch from %s",
                           uid)
            return {"status": "error", "code": "relayb_identity_mismatch",
                    "msg": "my_pub does not match the authenticated key"}
        if _RELAYB_CP.pair_for_vni(vni) != _RELAYB_CP._pair_key(
                my_pub, peer_pub):
            return {"status": "error", "code": "relayb_no_grant",
                    "msg": "vni is not an allocation for this pair"}
        challenge = _RELAYB_CP.challenge(authed_hex, vni, my_pub, peer_pub)
        if challenge is None:
            return {"status": "error", "code": "relayb_no_challenge",
                    "msg": "no bind challenge outstanding for this pair"}
        return {"status": "ok", "challenge": challenge.hex()}
    if action == "logout":
        # R2.4 (S6): an EPHEMERAL node removes itself from the tailnet
        # immediately; a persistent node merely goes offline.
        if not hasattr(store, "logout"):
            resp = {"status": "error",
                    "msg": "logout unsupported by this store backend"}
        else:
            resp = store.logout(uid)
        # R6.2c: a departed node's relay-B pairs are revoked instantly
        # (peer entries vanish -> the surviving side's BIND meets
        # ERR_REVOKED at the relay within one rebind, and the directory
        # stops advertising the vni).
        if _RELAYB_CP is not None and resp.get("status") == "ok":
            _lb = _node_pub_hex(ident)
            if _lb:
                _RELAYB_CP.drop_node(_lb)
        # R10-FOLLOWUP-RELAYC: departed node's TLS-relay pairs revoked
        # instantly (unregister closes its relay connections; the
        # surviving side's candidate vanishes and the ladder demotes).
        if _RELAYC_CP is not None and resp.get("status") == "ok":
            _lc = _node_pub_hex(ident)
            if _lc:
                _RELAYC_CP.drop_node(_lc)
        # G8 (t_52940d6f): exactly one device_logged_out per logout call,
        # success or refusal (a backend without a logout verb still
        # leaves evidence of the attempt). Actor is the AUTHENTICATED
        # uuid — owning-path pattern as rotate/ca_issue, never a claimed
        # id; the call never emits twice.
        ok = resp.get("status") == "ok"
        _emit_audit(audit, "device_logged_out",
                    audit_mod.Actor.peer(uid),
                    target={"type": "device", "id": str(uid)},
                    details=({"ok": True,
                              "removed": bool(resp.get("removed"))}
                             if ok else
                             {"ok": False,
                              "error": resp.get("msg", "failed")}))
        return resp
    # ------------------------------------------------------------------
    # R2.6 tailnet lock: the coordinator is an OPAQUE carrier. It stores
    # and forwards AUMs / node-key signatures exactly as received (for a
    # size cap and parseability), never validates them, and holds no TLK
    # private key — it cannot forge. Any authenticated peer may publish;
    # nodes do all verification. Postgres HA backend carries no relay:
    # explicit not_supported, never a silent no-op.
    # ------------------------------------------------------------------
    if action in ("lock_aum_publish", "lock_aum_since",
                  "nodekey_sig_publish"):
        if getattr(store, "lock_relay", None) is None:
            resp = {"status": "error", "code": "not_supported",
                    "msg": "tailnet lock relay unsupported by this "
                           "store backend"}
            if action == "lock_aum_since":
                # Review-D1 (D-1): the READ has no ROUTE_TABLE audit name
                # (None is CONFIG-only territory); falling into the emit
                # below made AuditLog.append raise AuditError and log a
                # CRITICAL + traceback per request on every relay-less
                # (PgStore HA) backend. A not_supported READ answers
                # here and never touches the chain.
                return resp
        elif action == "lock_aum_publish":
            resp = store.lock_publish_aum(str(req.get("aum", "")))
        elif action == "lock_aum_since":
            # `head` is accepted for forward compatibility; an opaque
            # carrier cannot compute "since", so it replays EVERYTHING
            # (bounded by MAX_CHANGELOG) and the node's replay is
            # idempotent over AUMs it already holds.
            return store.lock_chain()
        else:
            resp = store.lock_publish_sig(str(req.get("node_pub", "")),
                                          str(req.get("tlpub", "")),
                                          str(req.get("sig", "")))
        # G8 (t_52940d6f): PUBLISHING mutates the relayed lock state
        # (AUM log / sig store) even though the coordinator stays opaque
        # — exactly one chain event per publish call (accepted, duplicate
        # or refused), actor = verified uuid, event name from ROUTE_TABLE.
        # lock_aum_since is a READ (returned above on BOTH paths — chain
        # replay when a relay exists, not_supported when it doesn't):
        # it never emits.
        ok = resp.get("status") == "ok"
        details = {"ok": ok}
        if ok:
            if action == "lock_aum_publish":
                details["h"] = str(resp.get("h", ""))[:96]
                if resp.get("duplicate"):
                    details["duplicate"] = True
            else:
                details["node_pub"] = str(req.get("node_pub", ""))[:16]
        else:
            details["error"] = resp.get("code", resp.get("msg", "failed"))
        _emit_audit(audit, ROUTE_TABLE[action]["audit"],
                    audit_mod.Actor.peer(uid),
                    target={"type": "device", "id": str(uid)},
                    details=details)
        return resp
    if action == "get_relay_map":
        # S5a AC5: the map + THIS node's stored home region (the one it
        # last reported, not the map's own default). No map configured is
        # an explicit signal — clients fall back to their on-disk cache.
        rmap = get_relay_map_object()
        if rmap is None:
            broken = get_relay_map_error()
            if broken:
                # R11-Q9: SAME fallback code (clients keep their cached
                # map) but a distinguishable, diagnostic-bearing answer:
                # absent and broken are no longer blurred.
                return {"status": "error", "code": "no_relay_map",
                        "relay_map_broken": True,
                        "msg": f"configured relay map is unreadable: "
                               f"{broken}; use the cached map"}
            return {"status": "error", "code": "no_relay_map",
                    "msg": "control plane has no relay map configured; "
                           "use the cached map"}
        home = None
        if hasattr(store, "peers"):
            with store.lock:
                home = store.peers.get(uid, {}).get("home_region")
        else:  # PgStore: no home-region column yet (S6b carries it)
            get_hr = getattr(store, "get_home_region", None)
            if get_hr is not None:
                home = get_hr(uid)
        return {"status": "ok", "relay_map": rmap.as_dict(),
                "map_version": rmap.map_version, "home_region": home}
    if action == "report_home_region":
        # Stored per-node and redistributed in get_peers, so peers know
        # where to REACH each other (home region = relay preference).
        try:
            region = int(req.get("region_id"))
        except (TypeError, ValueError):
            return {"status": "error", "msg": "bad region_id"}
        rmap = get_relay_map_object()
        if rmap is not None:
            try:
                rmap.check_home_region(region)  # unknown/STUN-only rejected
            except relaymap.RelayMapError as e:
                return {"status": "error", "msg": str(e)}
        elif region <= 0:
            return {"status": "error", "msg": "bad region_id"}
        if not hasattr(store, "set_home_region"):
            return {"status": "ok", "msg": "home region not stored "
                    "by this backend"}
        if store.set_home_region(uid, region):
            return {"status": "ok"}
        return {"status": "error", "msg": "Unknown node"}
    if action == "get_keys":
        # Least privilege: a peer may retrieve ONLY its own keypair.
        requested = req.get("uuid", "")
        if requested != uid:
            raise auth.AuthError("forbidden",
                                 "peers may only retrieve their own keys")
        keys = store.get_peer_keys(uid)
        if keys:
            return {"status": "ok", "keys": keys}
        if store.is_revoked(uid):
            # Defense in depth: the auth gate normally denies revoked peers
            # before dispatch; never answer with a bare error that could be
            # mistaken for a transient failure by a revoked daemon.
            raise auth.AuthError("revoked", "peer key material revoked")
        if store.is_key_expired(uid):
            # R2.5: expired credentials are NOT fetchable. The daemon
            # must drive a proven rotate (the sanctioned re-auth), not
            # treat this as a transient key-fetch failure.
            _pv, _pu, gen = store.keys.get_keypair(uid)
            return {"status": "error", "code": "key_expired",
                    "key_expired": True, "key_generation": gen,
                    "msg": "node key expired; rotate to re-authenticate"}
        # F2: migrated legacy peers have no server-side private key;
        # under key-hierarchy v2 NO peer has one. Tell the daemon
        # explicitly (with the current generation so it can tell a
        # forced rotation from its steady state) so it KEEPS its locally
        # generated keypair instead of installing garbage; a generic
        # error would read as a transient fetch failure and retry forever.
        _pv, _pu, gen = store.keys.get_keypair(uid)
        return {"status": "error", "code": "rotation_required",
                "key_generation": gen,
                "msg": "key is client-generated; server holds no private "
                       "material — drive a client-side `rotate` to migrate"
                       if store.keys.provenance(uid) != "escrow" else
                       "legacy key not held by server; "
                       "trigger key rotation to migrate"}
    if action == "set_device_prefs":
        # P2: per-device DNS opt-out. PARTIAL update semantics — only the
        # fields present in req["prefs"] change. Identity is the
        # AUTHENTICATED uuid; a peer can never edit another device's
        # prefs, and the store allow-list bounds what this verb touches.
        if not hasattr(store, "set_device_prefs"):
            return {"status": "error",
                    "msg": "device prefs not supported by this backend"}
        ok, resp = store.set_device_prefs(uid, req.get("prefs") or {})
        return resp
    if action == "ca_issue":
        # R2.8 Serve cert issuance/renewal. Identity is the AUTHENTICATED
        # uuid; the cert subject comes from the store's canonical name,
        # never from anything the client claims here.
        ok, resp = _issue_node_cert(store, uid, req.get("tls_pub", ""))
        # G8: one ca_cert_issued per issuance attempt (actor = verified
        # device). The enrollment auto-issue path does NOT emit: that
        # issuance is evidenced by the device_enrolled event.
        _emit_audit(audit, "ca_cert_issued",
                    audit_mod.Actor("device", str(uid)),
                    target={"type": "device", "id": str(uid)},
                    details=({"ok": True,
                              "subject": str(resp.get("subject", ""))[:128]}
                             if ok else
                             {"ok": False,
                              "error": resp.get("msg", "failed")}),
                    store=store)
        return resp
    if action == "get_ca":
        ca = _ca_for(store)
        if ca is None:
            return {"status": "error", "code": "ca_unavailable",
                    "msg": "no local state directory for the CA"}
        if not ca.initialized:
            return {"status": "error", "code": "ca_uninitialized",
                    "msg": "run `server ca init` on the coordinator"}
        import hashlib as _hl
        der = shomescale_ca.pem_decode(ca.ca_cert_pem(), "CERTIFICATE")
        return {"status": "ok", "ca_cert": ca.ca_cert_pem(),
                "ca_fingerprint": _hl.sha256(der).hexdigest()}
    if action == "get_policy":
        return _get_policy_response(store)
    if action == "sshcert":
        # R5.1 issuance. Identity is the AUTHENTICATED uuid (the device
        # record's device_id/device_pub bind the inner signature); the
        # path emits its own exactly-one audit event pair and never trusts
        # client-claimed names (see shomescale_sshcert.handle).
        return sshcert_mod.sshcert_dispatch(store, ident, req, audit=audit)
    if action == "get_krl":
        return sshcert_mod.get_krl_dispatch(store)
    return {"status": "error", "msg": f"Unknown action: {action}"}


ADMIN_API_ACTIONS = frozenset(
    a for a in auth.ADMIN_ACTIONS if a.startswith(("api_token", "oauth_",
                                                   "webhook_")))


def _audit_admin_mutation(api_ctx, action, admin_rec, target, result):
    """Admin-channel credential mutations join the SAME hash chain as
    /api/v1 mutations (P5: one audited record per mutation, wherever the
    mutation arrived from)."""
    try:
        api_ctx.audit.append({
            "actor": {"type": "admin-hmac",
                      "id": (admin_rec or {}).get("id"),
                      "name": (admin_rec or {}).get("name")},
            "action": "admin." + action,
            "target": str(target or ""),
            "result": str(result),
        })
    except Exception:
        logger.exception("audit append failed for admin action %s", action)


def _dispatch_admin_api(action, req, api_ctx, admin_rec):
    """P5 credential management over the admin-hmac channel. This is the
    BOOTSTRAP authority: it exists before any API token does, so the first
    API key can be minted without a chicken-and-egg."""
    if api_ctx is None:
        return {"status": "error", "msg": "api route group not enabled"}
    try:
        if action == "api_token_create":
            rec, secret = api_ctx.tokens.create(
                req.get("name", ""), req.get("scopes", []),
                req.get("days", 30))
            rec.pop("secret_hash", None)
            resp = {"status": "ok", "token": rec, "api_key": secret,
                    "note": "store this now; it cannot be retrieved later"}
        elif action == "api_token_list":
            return {"status": "ok", "tokens": api_ctx.tokens.list()}
        elif action == "api_token_revoke":
            rec = api_ctx.tokens.revoke(req.get("id", ""))
            rec.pop("secret_hash", None)
            resp = {"status": "ok", "token": rec}
        elif action == "oauth_client_create":
            rec, secret = api_ctx.clients.create(req.get("name", ""),
                                                 req.get("scopes", []))
            rec.pop("secret_hash", None)
            resp = {"status": "ok", "client": rec, "client_secret": secret,
                    "note": "store this now; it cannot be retrieved later"}
        elif action == "oauth_client_list":
            return {"status": "ok", "clients": api_ctx.clients.list()}
        elif action == "oauth_client_revoke":
            rec = api_ctx.clients.revoke(req.get("id", ""))
            rec.pop("secret_hash", None)
            resp = {"status": "ok", "client": rec}
        elif action == "webhook_add":
            rec, secret = api_ctx.webhooks.add(
                req.get("url", ""), req.get("events", []),
                req.get("name", ""))
            rec.pop("secret_hash", None)
            api_ctx.webhooks.note_secret(rec["id"], secret)
            resp = {"status": "ok", "webhook": rec, "secret": secret,
                    "note": "HMAC-SHA256 delivery key; shown exactly once"}
        elif action == "webhook_list":
            return {"status": "ok", "webhooks": api_ctx.webhooks.list()}
        elif action == "webhook_remove":
            resp = {"status": "ok", "webhook": api_ctx.webhooks.remove(
                req.get("id", ""))}
        else:
            return {"status": "error", "msg": f"Unknown action: {action}"}
    except shomescale_api.ApiError as e:
        _audit_admin_mutation(api_ctx, action, admin_rec,
                              req.get("id") or req.get("name"),
                              f"http_{e.status}")
        return {"status": "error", **e.body}
    except Exception as e:  # never leak a traceback to the wire
        _audit_admin_mutation(api_ctx, action, admin_rec,
                              req.get("id") or req.get("name"), "error")
        logger.exception("admin api action %s failed", action)
        return {"status": "error", "msg": f"{type(e).__name__}"}
    _audit_admin_mutation(api_ctx, action, admin_rec,
                          (resp.get("token") or resp.get("client")
                           or resp.get("webhook") or {}).get("id"), "ok")
    return resp


def _dispatch_admin(action, req, store, admin_rec=None, ctx=None,
                    api_ctx=None):
    """Admin action execution. ``ctx`` collects dispatch-side facts the
    wire response does not carry (policy diff, exact rejection reason,
    resolved uuid) for the audit event. The live policy is never mutated
    on a rejected reload (R2.7). ``admin_rec`` is the verified admin
    credential record (R2.4) consumed by the enrollment handlers.
    ``api_ctx`` enables the P5 credential actions (bootstrap authority
    over the admin-hmac channel)."""
    ctx = {} if ctx is None else ctx
    if action in ADMIN_API_ACTIONS:
        return _dispatch_admin_api(action, req, api_ctx, admin_rec)
    if action == "rotate_keys":
        rotated = store.rotate_keys()
        logger.info("Key rotation triggered: %d peers rotated", len(rotated))
        return {"status": "ok", "rotated_count": len(rotated)}
    if action == "reload_acls":
        if hasattr(store, "try_reload_acls"):
            ok, res = store.try_reload_acls()
            if ok:
                ctx["diff"] = res["diff"]
                ctx["policy_version"] = res["policy_version"]
                return {"status": "ok", "msg": "ACLs reloaded",
                        "policy_version": res["policy_version"]}
            ctx["reason"] = res["reason"]
            # "detail" kept for the R2.3 wire contract (precise rejection
            # path); "code" is the R2.7 machine-readable name.
            return {"status": "error", "code": "policy_rejected",
                    "msg": res["reason"], "detail": res["reason"]}
        store.reload_acls()  # backend without diff/reject flow (legacy)
        return {"status": "ok", "msg": "ACLs reloaded"}
    if action == "get_status":
        return {"status": "ok", "data": store.get_status()}
    if action in ("approve_route", "revoke_route", "list_routes",
                  "get_route_policy", "set_route_policy",
                  # S3-B exit node trio: same routes:admin authority, same
                  # JSON-store sidecar family as route approvals.
                  "approve_exit", "revoke_exit", "list_exits"):
        return _handle_route_admin(store, action, req, ctx)
    if action in ("revoke", "unrevoke"):
        engine = store.revoke_peer if action == "revoke" else store.unrevoke_peer
        ok, resp = engine(req.get("peer", ""))
        if ok:
            ctx["uuid"] = resp.get("uuid")
            # R6.2c: revocation drops the peer's relay-B allocations AND
            # its capability mark instantly — the surviving side's next
            # BIND/ANSWER meets ERR_REVOKED (grant_lookup is the live
            # authority), and its bridge demotes off RELAY_UDP.
            if action == "revoke" and _RELAYB_CP is not None:
                _RELAYB_CP.drop_uuid(str(resp.get("uuid")))
            # R10-FOLLOWUP-RELAYC: revoke also tears down TLS-relay
            # allocations and closes the revoked node's relay connections
            # (unregister_key is the relay's instant-disconnect revoke).
            if action == "revoke" and _RELAYC_CP is not None:
                _RELAYC_CP.drop_uuid(str(resp.get("uuid")))
            logger.info("%s by admin: %s", action, resp.get("name"))
        return resp
    if action in ("keys_create", "keys_list", "keys_revoke", "approve",
                  "unapprove", "pending_list", "set_approval"):
        return _handle_enrollment_admin(store, action, req, admin_rec)
    if action == "extend_key":
        # R2.5 rescue: push an expired/soon-expiring device's node-key
        # expiry out by N minutes (default 30, Tailscale-style).
        ok, resp = store.extend_key(req.get("peer", ""),
                                    minutes=req.get("minutes", 30))
        if ok:
            logger.info("Key extended by admin: %s (+%s min)",
                        resp.get("name"), req.get("minutes", 30))
        return resp
    if action == "set_expiry":
        ok, resp = store.set_key_expiry(req.get("peer", ""),
                                        days=req.get("days"),
                                        disable=req.get("disable"))
        if ok:
            logger.info("Key expiry policy set by admin: %s "
                        "(days=%s disable=%s)", resp.get("name"),
                        req.get("days"), req.get("disable"))
        return resp
    if action == "ssh_revoke":
        # R5.1: add id:/serial: directive + republish the unsigned KRL
        # (monotonic krl_version; ssh_krl_published audited by the admin
        # emitter with the version from ctx).
        return sshcert_mod.ssh_revoke_dispatch(store, req, ctx)
    if action == "get_dns_policy":
        if not hasattr(store, "get_dns_policy"):
            return {"status": "error",
                    "msg": "dns policy not supported by this backend"}
        return {"status": "ok", "policy": store.get_dns_policy()}
    if action == "set_dns_policy":
        if not hasattr(store, "set_dns_policy"):
            return {"status": "error",
                    "msg": "dns policy not supported by this backend"}
        ok, resp = store.set_dns_policy(
            req.get("policy") or {},
            actor=f"admin:{req.get('admin_id', 'unknown')}")
        if ok and resp.get("changed"):
            # The netmap changed (it carries the policy document): bump
            # the config epoch so epoch-tracking surfaces notice. The DNS
            # policy's OWN monotonic epoch is the authoritative ordering
            # for resolver convergence; this bump is certification only.
            resp["netmap_epoch"] = store.next_epoch()
        return resp
    if action == "get_dns_audit":
        if not hasattr(store, "dns_audit"):
            return {"status": "error",
                    "msg": "dns policy not supported by this backend"}
        limit = req.get("limit") or 50
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not (1 <= limit <= 200):
            return {"status": "error", "msg": "limit must be int 1..200"}
        return {"status": "ok", "audit": store.dns_audit(limit)}
    return {"status": "error", "msg": f"Unknown action: {action}"}


def _handle_enrollment_admin(store, action, req, admin_rec):
    """R2.4 admin surface: auth keys + device approval (scope
    enroll:manage).

    Auth-key SECRETS appear exactly ONCE, in the keys_create response;
    every persisted artifact (keys.json, audit.jsonl, logs) carries ids
    and capabilities only. The minting PRINCIPAL is the authenticated
    admin credential name — a client-claimed created_by is never
    consulted."""
    if not hasattr(store, "auth_keys"):
        return {"status": "error", "code": "not_supported",
                "msg": "enrollment admin unsupported by this backend"}
    actor = str((admin_rec or {}).get("name", "")).strip() or "admin"
    if action == "keys_create":
        tags = [str(t) for t in (req.get("tags") or [])]
        # tagOwners gate (S16), fail-closed: no policy engine (or a
        # legacy acls.json without tagOwners) cannot mint tagged keys.
        if tags:
            can_mint = getattr(store.acls, "can_mint_tag", None)
            if can_mint is None:
                return {"status": "error", "code": "policy_required",
                        "msg": "tagged auth keys require a policy-v3 "
                               "file with tagOwners (fail-closed)"}
            for t in tags:
                ok_tag, why = can_mint(actor, t)
                if not ok_tag:
                    logger.warning("tag minting refused: %s (%s)", actor, why)
                    return {"status": "error", "code": "forbidden_tag",
                            "msg": "may not mint tag %r: %s" % (t, why)}
        try:
            key_id, secret = store.auth_keys.create(
                name=req.get("name", ""), reusable=bool(req.get("reusable")),
                max_uses=req.get("max_uses", 1),
                expiry_days=req.get("expiry_days"),
                ephemeral=bool(req.get("ephemeral")),
                preapproved=bool(req.get("preapproved")),
                tags=tags, created_by="admin:" + actor)
        except ValueError as e:
            return {"status": "error", "code": "bad_caps", "msg": str(e)}
        store.append_audit_event(
            "auth_key_created", id=key_id, name=req.get("name", ""),
            style="reusable" if req.get("reusable") else "one_off",
            tags=tags, ephemeral=bool(req.get("ephemeral")),
            preapproved=bool(req.get("preapproved")), actor=actor)
        logger.info("auth key %s created by %r (tags=%s)", key_id, actor,
                    tags)
        return {"status": "ok", "id": key_id, "secret": secret,
                "msg": "SECRET IS SHOWN ONCE — store it now; the server "
                       "keeps only its sha256."}
    if action == "keys_list":
        return {"status": "ok", "keys": store.auth_keys.list()}
    if action == "keys_revoke":
        key_id = str(req.get("key_id", ""))
        if not store.auth_keys.revoke(key_id):
            return {"status": "error", "msg": "Unknown key id"}
        store.append_audit_event("auth_key_revoked", id=key_id, actor=actor)
        return {"status": "ok", "id": key_id,
                "msg": "future enrollment refused; already-enrolled "
                       "devices stay enrolled (S5)"}
    if action == "approve":
        return store.approve_device(req.get("device", ""), actor=actor)[1]
    if action == "unapprove":
        return store.unapprove_device(req.get("device", ""), actor=actor)[1]
    if action == "pending_list":
        return {"status": "ok", "devices": store.pending_devices()}
    if action == "set_approval":
        return store.set_require_approval(bool(req.get("enabled")),
                                          actor=actor)


# ---------------------------------------------------------------------------
# Bounded connection handling
# ---------------------------------------------------------------------------

class ConnLimiter:
    """Semaphore-based hard cap on concurrently handled connections.

    try_acquire() is non-blocking: when the cap is reached the accept loop
    rejects the connection immediately instead of queueing unbounded threads.
    """

    def __init__(self, limit):
        if limit < 1:
            raise ValueError("connection limit must be >= 1")
        self.limit = limit
        self._sem = threading.BoundedSemaphore(limit)

    def try_acquire(self):
        return self._sem.acquire(blocking=False)

    def release(self):
        self._sem.release()


def connection_worker(conn, addr, api_or_store, limiter, admins=None,
                      observer_token=None, server_ctx=None,
                      allow_plaintext=False, api_ctx=None, audit=None):
    """Run one bounded handler session.

    `api_or_store` is the HA ApiFront (a raw store still works via
    handle_client's back-compat wrap).

    P5 route-group dispatch (R4 decision — ONE TLS listener, two route
    groups): after the TLS gate, ALPN decides the handler.
    ``shomescale-api/1`` connections are served by the /api/v1 HTTP route
    group (shomescale_api.handle_api_connection, which enforces Bearer
    auth on every non-public route); ``shomescale/2`` keeps the
    coordination protocol. Plaintext connections NEVER reach the API
    route group: there is no non-TLS API path (acceptance G4).

    NOTE: `limiter` here is the ConnLimiter concurrency semaphore; it is
    deliberately NOT passed to handle_client, whose `limiter` parameter is
    the auth rate-limiter (_AUTH_LIMITER default). Conflating the two would
    make every semaphore release look like an auth-counter clear.
    """
    try:
        plaintext = False
        if server_ctx is not None:
            # R2.1 TLS gate: first byte decides TLS vs (deprecated)
            # plaintext. Rejections are policy events, logged once, never a
            # crash: a failed handshake must not take the listener down.
            try:
                conn, plaintext = transport.wrap_server_connection(
                    conn, server_ctx, allow_plaintext, addr,
                    handshake_timeout=shared.SOCKET_TIMEOUT)
            except transport.TransportError as e:
                logger.info("Rejected connection %s:%s [%s]: %s",
                            addr[0], addr[1], e.code, e)
                return
            selected = getattr(conn, "selected_alpn_protocol", None)
            if (not plaintext and selected is not None
                    and selected() == transport.ALPN_API_PROTOCOL):
                if api_ctx is None:
                    # Listener without the API route group: close silently,
                    # never answer coordination framing on an API ALPN.
                    conn.close()
                    return
                shomescale_api.handle_api_connection(conn, api_ctx, addr)
                return
        handle_client(conn, addr, api_or_store, admins=admins,
                      observer_token=observer_token, plaintext=plaintext,
                      api_ctx=api_ctx, audit=audit)
    finally:
        limiter.release()


def accept_loop(server, api_or_store, limiter, admins=None,
                observer_token=None, server_ctx=None,
                allow_plaintext=False, api_ctx=None, audit=None):
    """Accept connections and dispatch bounded handler threads.

    `server_ctx` (an ssl.SSLContext) turns the port into the R2.1 TLS
    listener; with it set, plaintext is refused unless `allow_plaintext`
    (plaintext migration hatch, removed at shared.PLAINTEXT_HATCH_REMOVAL;
    deprecation-logged per connection).
    server_ctx=None keeps the legacy plaintext behaviour used by unit
    tests that drive handle_client/connection_worker directly.

    Returns when the listening socket is closed (OSError). KeyboardInterrupt
    propagates to the caller.
    """
    while True:
        try:
            conn, addr = server.accept()
        except OSError:
            break
        # Slowloris bound (t_7ff6ab5e): the accepted socket gets its read
        # deadline the moment it exists, BEFORE any handler, TLS wrap, or
        # API route-group code can read from it. Every later read path is
        # therefore bounded even if a future dispatch branch forgets to
        # set its own timeout. See shared.SOCKET_READ_TIMEOUT_SECONDS for
        # the per-recv (not idle-kill) semantics.
        try:
            conn.settimeout(shared.SOCKET_READ_TIMEOUT_SECONDS)
        except OSError:
            conn.close()
            continue
        if not limiter.try_acquire():
            logger.warning(
                "Connection limit (%d) reached; rejecting %s:%s",
                limiter.limit, addr[0], addr[1],
            )
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
            continue
        threading.Thread(
            target=connection_worker,
            args=(conn, addr, api_or_store, limiter, admins,
                  observer_token, server_ctx, allow_plaintext, api_ctx,
                  audit),
            daemon=True,
        ).start()


# ---------------------------------------------------------------------------
# Timeout checker + store reconnect probe
# ---------------------------------------------------------------------------

def run_timeout_checker(api):
    while True:
        store = api.get_store()
        if store is not None:
            try:
                store.timeout_check()
            except StoreUnavailable as e:
                logger.warning("timeout_check: store unavailable: %s", e)
        time.sleep(shared.CHECK_INTERVAL)


def run_store_reconnect(api, interval=5.0, audit=None):
    """Degraded replica: probe for the store; on success adopt ITS epoch.

    Never resurrects a local epoch (§4.6.6): the swap-in store object
    carries the authoritative epoch; this process has none of its own.

    Review-D2: the adopted store NEVER went through the startup wiring,
    so the sidecar anchors (lifecycle/policy raw trails → audit chain)
    are attached here too. With no audit available the swap is refused-
    loudly (the store is still adopted for serving, but the operator is
    told the sidecars run unanchored — docs/audit-logging.md promises
    per-front anchoring, silence would be a lie).
    """
    if api.probe is None:
        return
    while True:
        store = api.probe()
        if store is not None:
            try:
                epoch = store.current_epoch()
                logger.error(
                    "HA: store RECONNECTED; adopting store epoch %d "
                    "(this replica serves no epoch of its own)", epoch)
                api.store = store
            except StoreUnavailable:
                pass
            else:
                # Review-D2: re-wire sidecar anchors on the adopted store.
                # Idempotent per (store, audit), so a later failover swap
                # back to an already-anchored store cannot duplicate the
                # baseline anchor or reset the per-line seq.
                if audit is None:
                    logger.critical(
                        "HA: store adopted WITHOUT an audit chain — "
                        "lifecycle/policy sidecars will run UNANCHORED. "
                        "Restart with the audit subsystem enabled.")
                else:
                    try:
                        wire_sidecar_anchors(store, audit)
                    except Exception:
                        # The chain itself may be the failing component;
                        # the CRITICAL log is the loud, dependency-free
                        # signal (mirrors _emit_audit's failure path).
                        logger.critical(
                            "HA: sidecar anchor wiring FAILED on the "
                            "adopted store — lifecycle/policy sidecars "
                            "run UNANCHORED until fixed", exc_info=True)
                return
        time.sleep(interval)


# ---------------------------------------------------------------------------
# Daemon helpers
# ---------------------------------------------------------------------------

def check_stale_pid(pid_file):
    if not os.path.exists(pid_file):
        return False
    try:
        with open(pid_file, "r") as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        try:
            os.remove(pid_file)
        except OSError:
            pass
        return False


def create_pid(pid_file):
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))


def daemonize(log_file, pid_file):
    try:
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
    except OSError as e:
        print(f"Fork #1 failed: {e}")
        sys.exit(1)

    os.chdir("/")
    os.setsid()
    os.umask(0)

    try:
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
    except OSError as e:
        print(f"Fork #2 failed: {e}")
        sys.exit(1)

    sys.stdout.flush()
    sys.stderr.flush()

    with open("/dev/null", "r") as dev_null:
        os.dup2(dev_null.fileno(), sys.stdin.fileno())

    with open(log_file, "a") as log:
        os.dup2(log.fileno(), sys.stdout.fileno())
        os.dup2(log.fileno(), sys.stderr.fileno())

    create_pid(pid_file)


# ---------------------------------------------------------------------------
# Server commands
# ---------------------------------------------------------------------------

class _LiveDnsStore:
    """DNS-facing store view that follows HA reconnect/failover per query.

    The DNS thread is started once; ``api.get_store()`` may be None while
    degraded and may swap on reconnect, so the resolver must not pin the
    construction-time store.
    """

    def __init__(self, api):
        self._api = api

    def get_dns_records(self):
        store = self._api.get_store()
        return store.get_dns_records() if store is not None else {}


def run_stun_responder(port, host="0.0.0.0"):
    """Tiny RFC 5389 binding responder (classification helper, S4).

    NOT the beacon observer: this one answers, on its own port, so clients
    can classify their NAT against >= 2 independent responders. Recommended
    split: --stun-port 3478, --observe-port 3479.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    logger.info("STUN responder on %s:%d", host, port)
    while True:
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            break
        resp = build_stun_response(data, addr)
        if resp:
            try:
                sock.sendto(resp, addr)
            except OSError:
                pass


def build_stun_response(request, addr):
    """Binding Success carrying XOR-MAPPED-ADDRESS for ``addr``, or None."""
    import struct
    if len(request) < 20:
        return None
    msg_type, _length, cookie = struct.unpack("!HHI", request[:8])
    if msg_type != 0x0001 or cookie != 0x2112A442:
        return None
    tid = request[8:20]
    import ipaddress
    ip = ipaddress.ip_address(addr[0])
    xor_port = addr[1] ^ (0x2112A442 >> 16)
    value = struct.pack("!BBHI", 0, 0x01, xor_port,
                        int.from_bytes(ip.packed, "big") ^ 0x2112A442)
    attr = struct.pack("!HH", 0x0020, len(value)) + value
    return struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr


def start_observer(store, ledger_host, observe_port, observer_token,
                   report_interval=10.0):
    """Passive tuple recorder + periodic attribution into the store (S4).

    Same-process observer: attribute directly to the store as observations
    arrive; ``report_observed`` remains for out-of-process relays holding
    the observer token.
    """
    from shomescale_nat_observer import ObservationLedger, PassiveObserver

    ledger = ObservationLedger()

    def on_obs(pubkey, observed):
        store.record_observed(pubkey, observed)

    obs = PassiveObserver(ledger, host=ledger_host, port=observe_port,
                          on_observation=on_obs)
    obs.start()
    return obs, ledger


def run_audit_retention(audit, interval=86400.0):
    """Daily retention pass: events past the window are ARCHIVED (moved
    into audit-archive.jsonl with an anchor), never silently dropped,
    and the head is re-checkpointed so truncation stays detectable."""
    while True:
        time.sleep(interval)
        try:
            n = audit.apply_retention()
            if n:
                logger.warning("audit retention: archived %d expired events",
                               n)
            audit.checkpoint()
        except Exception:
            logger.exception("audit retention pass failed")


def start_server(host, port, bg, log_file, pid_file, peers_file, web_port, dns_port, acls_file,
                 web_host=shared.DEFAULT_WEB_HOST,
                 web_allow_public=False, web_token=None,
                 web_allowed_hosts=None, web_use_tls=False,
                 observe_port=0, observer_token=None, stun_port=0,
                 backend="json", dsn=None,
                 read_only=False,
                 tls_cert=None, tls_key=None, allow_plaintext=False,
                 server_name=None, audit_retention_days=None,
                 allow_directory_server_exit=False,
                 dns_bind="127.0.0.1", dns_allow="",
                 metrics_port=0, metrics_bind="127.0.0.1",
                 relay_b=False, relay_b_port=42042, relay_b_state=None,
                 relay_b_advertise=None,
                 relay_tls=False, relay_tls_port=443, relay_tls_cert=None,
                 relay_tls_key=None, relay_tls_state=None,
                 relay_tls_advertise=None):
    if stun_port > 0 and observe_port > 0 and stun_port == observe_port:
        print("--stun-port and --observe-port cannot use the same UDP port "
              "(recommended: --stun-port 3478 --observe-port 3479)")
        sys.exit(2)
    # R11-Q9: a configured relay map is a startup-time contract. Refuse
    # to boot a routing-deciding object that cannot load (exit 2 =
    # usage/config error, the documented CLI convention).
    try:
        validate_relay_map_config()
    except RelayMapConfigError as e:
        print(f"startup refused: {e}")
        sys.exit(2)
    if backend == "pg":
        if not dsn:
            print("--pg requires --dsn")
            sys.exit(2)

        def make_store():
            try:
                return PgStore(dsn, acls_file=acls_file)
            except StoreUnavailable as e:
                logger.warning("HA store unavailable: %s", e)
                return None

        store = None if read_only else make_store()
        if store is None:
            logger.error(
                "Starting DEGRADED: no store; every request is answered "
                "with 503 store_unavailable until the store returns "
                "(peers keep their cached, epoch-certified peer set). "
                "Reconnect probe every 5 s; on success the STORE's epoch "
                "is adopted — never a local one.")
            api = ApiFront(store=None, reconnect_probe=make_store)
        else:
            api = ApiFront(store=store)
    else:
        api = ApiFront(store=PeersStore(peers_file, acls_file))

    if pid_file and check_stale_pid(pid_file):
        print(f"Server already running (check {pid_file})")
        sys.exit(1)

    if bg:
        daemonize(log_file, pid_file)
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
            handlers=[logging.FileHandler(log_file)],
        )
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        if pid_file:
            create_pid(pid_file)

    logger.info("Starting shomescale server on %s:%d", host, port)

    # R2.1: TLS server identity for the coordination plane. Certificate is
    # SAN'd with the server node name AND its tailnet DNS name; generated
    # self-signed on first start (0600 key) unless --tls-cert/--tls-key are
    # supplied. The fingerprint printed here is what clients pin.
    node_name = server_name or socket.gethostname() or "shomescale-server"
    # S3-B: the directory server is never an exit node by default. The
    # store needs the server's OWN identity to enforce this in approval
    # validation; the only config path to override is the explicit operator
    # flag below (default False — keep it that way, S3 card Q2 ruling).
    _exit_store = api.get_store() if hasattr(api, "get_store") else None
    if _exit_store is not None:
        _exit_store.directory_server_name = node_name
        _exit_store.allow_directory_server_exit = bool(
            allow_directory_server_exit)
    tailnet_dns = f"{node_name}.{shared.DNS_DOMAIN}"
    try:
        cert_path, key_path, tls_fingerprint = transport.ensure_server_cert(
            tls_cert, tls_key,
            data_dir=os.path.dirname(peers_file),
            dns_names=[node_name, tailnet_dns, "localhost"],
            ip_addrs=["127.0.0.1"])
        server_ctx = transport.server_context(cert_path, key_path)
    except transport.TransportError as e:
        print(f"TLS setup failed [{e.code}]: {e}")
        sys.exit(2)
    logger.info("TLS: coordination port %d requires TLS 1.3+, ALPN %s "
                "(cert=%s, SAN=%s/%s)", port, transport.ALPN_PROTOCOL,
                cert_path, node_name, tailnet_dns)
    logger.info("TLS server certificate fingerprint (sha256): %s",
                tls_fingerprint)
    print(f"Server TLS fingerprint (pin this on clients): sha256:{tls_fingerprint}")
    if allow_plaintext:
        logger.warning(
            "--allow-plaintext ENABLED on port %d: legacy plaintext clients "
            "are accepted until shared.PLAINTEXT_HATCH_REMOVAL and every "
            "such connection is logged as DEPRECATED. Turn this flag off "
            "once all nodes are on the TLS transport.", port)
    # ------------------------------------------------------------------
    # R2.7: configuration audit chain. ALWAYS ON — there is no flag to
    # disable it. A broken chain refuses startup: appending to evidence
    # that cannot vouch for its own past is worse than not starting.
    # ------------------------------------------------------------------
    audit_path = audit_mod.audit_path_for(peers_file)
    try:
        audit = audit_mod.AuditLog(
            audit_path,
            retention_days=(audit_retention_days
                            if audit_retention_days else
                            audit_mod.RETENTION_DAYS))
    except audit_mod.ChainBroken as e:
        for line in e.problems:
            logger.error("AUDIT CHAIN BROKEN: %s", line)
        print(f"Refusing to start: audit chain at {audit_path} does not "
              f"verify ({len(e.problems)} problem(s)). Run "
              f"'server.py audit verify' for details; restore from "
              f"backup or archive — do NOT edit the log.")
        sys.exit(1)
    except OSError as e:
        print(f"Refusing to start: cannot open audit log {audit_path}: {e}")
        sys.exit(1)
    try:
        ckpt = audit.checkpoint()
        logger.info("Audit chain OK (%d events, checkpoint at seq %d); "
                    "retention %d days",
                    ckpt["seq"], ckpt["seq"], audit.retention_days)
    except audit_mod.AuditError:
        logger.info("Audit chain OK (empty log); retention %d days",
                    audit.retention_days)
    threading.Thread(target=run_audit_retention, args=(audit,),
                     daemon=True).start()

    # t_52940d6f: bind the RAW event sidecars (R2.5
    # lifecycle-events.jsonl, R2.3 policy-events.jsonl) into the chain.
    # They cannot share audit.jsonl, so every line appended from now on
    # is anchored as one `sidecar_anchored` chain event and the
    # pre-existing history gets one whole-file digest anchor. A backend
    # without sidecar writers (PgStore HA) is a no-op here.
    wire_sidecar_anchors(api.store, audit)
    if api.store is None:
        # Review-D2: degraded start — there is nothing to anchor yet. The
        # reconnect probe wires the adopted store (run_store_reconnect).
        logger.warning("HA degraded start: no store to anchor sidecars "
                       "into; anchoring will be wired on store adoption")

    # DNS on port 53 requires setcap or root
    if dns_port > 0 and dns_port < 1024 and os.geteuid() != 0:
        logger.info("DNS port %d (privileged). Ensure cap_net_bind_service is set.", dns_port)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    logger.info("Coordination server listening on %s:%d", host, port)

    # Admin credentials colocate with the peers/keystore directory.
    # (peers_file works for BOTH backends: the pg keystore has no
    # store_file path to colocate from.)
    admins = auth.AdminEngine(
        os.path.join(os.path.dirname(os.path.abspath(peers_file)),
                     auth.ADMINS_FILE))
    logger.info("Admin credentials: %s (%d configured)", admins.path,
                len(admins.list()))
    if auth.enroll_token_required() is None:
        logger.warning("%s not set: registration is OPEN to anyone who can "
                       "reach the port (bootstrap trust anchor).",
                       auth.ENROLL_TOKEN_ENV)

    threading.Thread(target=run_timeout_checker, args=(api,), daemon=True).start()
    if api.probe is not None:
        threading.Thread(target=run_store_reconnect, args=(api, 5.0, audit),
                         daemon=True).start()

    if dns_port > 0:
        dns = DNSServer(_LiveDnsStore(api), port=dns_port,
                        bind=dns_bind, allow_clients=dns_allow)
        threading.Thread(target=dns.run, daemon=True).start()

    if metrics_port > 0:
        # P7: /metrics scrape surface. The bind guard inside refuses every
        # address outside loopback + the CGNAT reserved range (G4) — there
        # is no flag to override it. Gauges refresh per scrape.
        import shomescale_health
        import shomescale_metrics
        server_metrics = shomescale_metrics.get_default_registry()
        server_health = shomescale_health.HealthRegistry()

        def _server_collector(registry):
            srv_store = api.get_store()
            if srv_store is not None:
                server_health.clear_code("store_unavailable")
                shomescale_metrics.collect_server_gauges(registry, srv_store)
            else:
                server_health.add("store_unavailable")
            server_health.publish_to(registry)

        shomescale_metrics.MetricsHTTPServer(
            server_metrics, host=metrics_bind, port=metrics_port,
            collector=_server_collector).serve_in_thread()

    # P5 /api/v1: the HTTP route group of the SAME TLS listener. It is not
    # a second listener and has no separate port — connection_worker routes
    # ALPN shomescale-api/1 connections here after the R2.1 TLS gate, so
    # G4 (no unauthenticated non-loopback surface) holds by construction.
    # Credential stores colocate with peers.json / the keystore.
    api_ctx = shomescale_api.ApiContext(
        get_store=api.get_store,
        data_dir=os.path.dirname(os.path.abspath(peers_file)))
    api_ctx.dispatcher.start()
    logger.info("API: /api/v1 route group ready (ALPN %s over the TLS "
                "listener; API keys, OAuth client-credential tokens, "
                "signed webhooks, audit chain %s)",
                transport.ALPN_API_PROTOCOL, api_ctx.audit.path)

    # P6 console: native TLS on the console listener when asked (the R2.1
    # server cert/key pair; point --tls-cert/--tls-key at a real pair for
    # production). Public binds without TLS are refused by make_server.
    web_tls = (cert_path, key_path) if web_use_tls else None

    if web_port > 0:
        threading.Thread(
            target=run_web_server,
            args=(api.get_store(), web_port),
            kwargs={"host": web_host, "allow_public": web_allow_public,
                    "token": web_token,
                    "api_ctx": api_ctx,
                    "allowed_hosts": web_allowed_hosts,
                    "tls": web_tls,
                    "audit": audit},
            daemon=True,
        ).start()

    store = api.get_store()
    if observe_port > 0 and store is not None:
        # Passive tuple recorder (S4). Never replies; attributes directly.
        # A degraded replica has no store to attribute into.
        start_observer(store, host, observe_port, observer_token)

    if stun_port > 0:
        threading.Thread(target=run_stun_responder, args=(stun_port,),
                         daemon=True).start()

    # R10-IMPL-RELAY: co-located option-B UDP relay (decision D4). Loud
    # either way — a deployment without the tier must say so, and an
    # enabled tier prints its firewall port for the operator gate.
    relay_b_server = None
    if relay_b:
        try:
            relay_b_server, _rb_cp = start_relay_b(
                host, relay_b_port, state_path=relay_b_state,
                advertise=relay_b_advertise)
            threading.Thread(
                target=run_relay_b_gc,
                args=(_rb_cp, lambda: api.get_store()),
                name="relayb-gc", daemon=True).start()
        except ValueError as e:
            print(e)
            sys.exit(2)
    else:
        logger.warning("RELAY_UDP tier DISABLED: this directory runs no "
                       "option-B relay (--relay-b). Peers that cannot "
                       "hole-punch settle on lower rungs or BLOCKED.")

    # R10-FOLLOWUP-RELAYC (v1.1.x): co-located TLS relay (RELAY_TLS tier,
    # the ladder's bottom rung, for networks that block UDP entirely).
    # Loud either way; --relay-tls-cert/--relay-tls-key are mandatory.
    relay_tls_server = None
    if relay_tls:
        try:
            relay_tls_server, _rc_cp = start_relay_tls(
                host, relay_tls_port, cert_path=relay_tls_cert,
                key_path=relay_tls_key, state_path=relay_tls_state,
                advertise=relay_tls_advertise)
            threading.Thread(
                target=run_relayc_gc,
                args=(_rc_cp, lambda: api.get_store()),
                name="relayc-gc", daemon=True).start()
        except ValueError as e:
            print(e)
            sys.exit(2)
    else:
        logger.warning("RELAY_TLS tier DISABLED: this directory runs no "
                       "TLS relay (--relay-tls). Networks that block UDP "
                       "have no relay path and settle on BLOCKED.")

    try:
        # P1-5 wiring: the ONLY accept path is the bounded loop — capped
        # concurrent handler threads (ConnLimiter), the read deadline set
        # on every accepted socket (shared.SOCKET_READ_TIMEOUT_SECONDS,
        # applied in accept_loop), and the per-connection re-assert inside
        # handle_client. Inline `accept(); Thread(...)` here would silently
        # orphan the limiter.
        accept_loop(server, api,
                    ConnLimiter(shared.MAX_CONCURRENT_CLIENTS),
                    admins=admins, observer_token=observer_token,
                    server_ctx=server_ctx, allow_plaintext=allow_plaintext,
                    api_ctx=api_ctx, audit=audit)
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
        if relay_b_server is not None:
            relay_b_server.stop()
            set_relayb_control_plane(None)
            set_relay_b_advertise(None)
        if relay_tls_server is not None:
            # Graceful drain: Restarting frames tell every connected node
            # when/how long to retry (the tier may come back on restart).
            relay_tls_server.restart(re_listen=False)
            relay_tls_server.stop()
            set_relayc_control_plane(None)
            set_relay_tls_advertise(None)
        api_ctx.dispatcher.stop()
        server.close()
        if pid_file and os.path.exists(pid_file):
            os.remove(pid_file)


def show_status(pid_file, peers_file):
    running = check_stale_pid(pid_file)
    print(f"Server running: {running}")
    if os.path.exists(peers_file):
        with open(peers_file) as f:
            peers_data = json.load(f)
        print("Registered peers:")
        for uid_or_name, info in peers_data.items():
            name = info.get("name", uid_or_name)
            uid = info.get("uuid", uid_or_name)
            online_str = "Online" if info.get("online") else "Offline"
            short_uuid = uid[:8] if len(uid) > 8 else uid
            print(f"  - {name} ({short_uuid}): {info['internal_ip']} [{online_str}]  Endpoint: {info.get('endpoint', 'N/A')}")
    else:
        print("No peers registered.")


def stop_server(pid_file):
    if not check_stale_pid(pid_file):
        print("Server not running.")
        return
    with open(pid_file) as f:
        pid = int(f.read().strip())
    try:
        os.kill(pid, 15)
        print(f"Sent SIGTERM to {pid}.")
    except OSError as e:
        print(f"Failed to stop: {e}")
    if os.path.exists(pid_file):
        os.remove(pid_file)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_server_parser() -> argparse.ArgumentParser:
    """Build the coordinator CLI surface (`server.py`). O1: same rationale
    as client.build_client_parser — tests/test_cli_parity.py cross-checks
    these verbs against docs/CLI.md."""
    parser = argparse.ArgumentParser(
        prog="shomescale-server",
        description="shomescale server (coordinator)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sp = subparsers.add_parser("start", help="Start the server")
    sp.add_argument("--bg", action="store_true", help="Background mode (daemon)")
    sp.add_argument("--host", default="0.0.0.0")
    sp.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    sp.add_argument("--web-port", type=int, default=0, help="Web dashboard port (0=disabled)")
    sp.add_argument("--web-host", default=shared.DEFAULT_WEB_HOST,
                    help="Dashboard bind address (default: 127.0.0.1 loopback only)")
    sp.add_argument("--web-allow-public", action="store_true",
                    help="Allow binding the dashboard to a non-loopback address (requires a token)")
    sp.add_argument("--web-token", default=None,
                    help=f"Dashboard access token (or set ${shared.WEB_TOKEN_ENV_VAR}; "
                         "mandatory for public binds)")
    sp.add_argument("--web-allowed-host", action="append",
                    metavar="NAME",
                    help="extra Host name the console allowlist accepts "
                         "(repeat for more; DNS-rebinding defence)")
    sp.add_argument("--web-tls", action="store_true",
                    help="serve the web console over TLS using the "
                         "server cert/key (required for public binds)")
    sp.add_argument("--dns-port", type=int, default=0, help="DNS server port (0=disabled)")
    sp.add_argument("--dns-bind", default="127.0.0.1",
                    help="DNS listen address (loopback default; wildcard refused)")
    sp.add_argument("--dns-allow", default="",
                    help="Comma-separated client sources allowed to query DNS (hosts/CIDRs)")
    sp.add_argument("--metrics-port", type=int, default=0,
                    help="Prometheus /metrics port (0=disabled; loopback "
                         "or reserved CGNAT bind only — G4)")
    sp.add_argument("--metrics-bind", default="127.0.0.1",
                    help="/metrics bind address: loopback or 100.64.0.0/10 "
                         "only; a public address is refused at startup (G4)")
    sp.add_argument("--acls", default=None, help="Path to acls.json")
    sp.add_argument("--observe-port", type=int, default=0,
                    help="Passive NAT tuple recorder (UDP, 0=disabled; "
                         "recommended 3479 when STUN uses 3478)")
    sp.add_argument("--observer-token", default=None,
                    help="Shared token for out-of-process relays posting report_observed")
    sp.add_argument("--stun-port", type=int, default=0,
                    help="STUN binding responder for NAT classification (0=disabled)")
    # R10-IMPL-RELAY: co-located option-B UDP relay (RELAY_UDP tier).
    sp.add_argument("--relay-b", action="store_true",
                    help="Run the co-located option-B UDP relay "
                         "(RELAY_UDP fallback tier) in this process")
    sp.add_argument("--relay-b-port", type=int, default=42042,
                    help="UDP port the option-B relay listens on "
                         "(operator: open inbound UDP 42042 to this host)")
    sp.add_argument("--relay-b-state", default=None,
                    help="JSON state file for relay grants/bindings; the "
                         "directory allocation table persists alongside "
                         "at <state>.cp (without it grants do not survive "
                         "a restart)")
    sp.add_argument("--relay-b-advertise", default=None,
                    metavar="HOST:PORT",
                    help="Client-facing dial address distributed in the "
                         "netmap (public FQDN when bind != advertise; "
                         "REQUIRED with a wildcard bind)")
    # R10-FOLLOWUP-RELAYC (v1.1.x): co-located TLS relay (RELAY_TLS tier).
    sp.add_argument("--relay-tls", action="store_true",
                    help="Run the co-located TLS relay (RELAY_TLS tier "
                         "for UDP-blocked networks) in this process; "
                         "requires --relay-tls-cert/--relay-tls-key")
    sp.add_argument("--relay-tls-port", type=int, default=443,
                    help="TCP port the TLS relay listens on (operator: "
                         "open inbound TCP 443 to this host; the framed "
                         "protocol switches INSIDE TLS like DERP)")
    sp.add_argument("--relay-tls-cert", default=None,
                    help="TLS certificate (PEM) the relay serves; its "
                         "SHA256 pin is computed and published to clients "
                         "in the netmap")
    sp.add_argument("--relay-tls-key", default=None,
                    help="TLS private key (PEM) for --relay-tls-cert")
    sp.add_argument("--relay-tls-state", default=None,
                    help="JSON file for the directory-side TLS-relay pair "
                         "table (paired at <state>.cp layout; without it "
                         "pairs do not survive a restart)")
    sp.add_argument("--relay-tls-advertise", default=None,
                    metavar="HOST:PORT",
                    help="Client-facing TLS relay dial address distributed "
                         "in the netmap with the certificate pin (public "
                         "FQDN when bind != advertise; REQUIRED with a "
                         "wildcard bind)")
    sp.add_argument("--pg", action="store_true",
                    help="Use the Postgres HA store (requires --dsn)")
    sp.add_argument("--dsn", default=None,
                    help="Postgres DSN, e.g. host=10.0.0.2 dbname=shomescale")
    sp.add_argument("--read-only", action="store_true",
                    help="Start degraded: reads only, wait for the store "
                         "(with --pg)")
    sp.add_argument("--tls-cert", default=None,
                    help="Operator-supplied TLS certificate (PEM). Default: "
                         "self-signed server.crt generated in the data dir")
    sp.add_argument("--tls-key", default=None,
                    help="Private key for --tls-cert (default: server.key "
                         "in the data dir)")
    sp.add_argument("--server-name", default=None,
                    help="Server node name for the TLS certificate SAN "
                         "(default: hostname; tailnet DNS name "
                         "<name>.%s is added automatically)" % shared.DNS_DOMAIN)
    sp.add_argument("--allow-directory-server-exit", action="store_true",
                    help="S3-B: permit approving the DIRECTORY SERVER "
                         "itself as an exit node. OFF by default and it "
                         "must stay that way for ordinary deployments: an "
                         "exit node forwards+NATs other devices' traffic, "
                         "which is exactly what the coordination plane "
                         "must never do (approval validation refuses it "
                         "server-side).")
    sp.add_argument("--allow-plaintext", action="store_true",
                    help="DEPRECATED plaintext hatch, removed at "
                         "shared.PLAINTEXT_HATCH_REMOVAL: also accept legacy "
                         "plaintext clients on this port (logged loudly). "
                         "Off by default; TLS 1.3 is mandatory.")

    cp = subparsers.add_parser(
        "cert", help="TLS server identity (R2.1): show/manage the "
                     "coordination-plane certificate clients pin")
    cert_sub = cp.add_subparsers(dest="cert_command", required=True)
    c_show = cert_sub.add_parser(
        "show", help="Print the server certificate fingerprint (pin)")
    c_show.add_argument("--cert", default=None,
                        help="Certificate path (default: server.crt in the "
                             "data dir next to peers.json)")
    c_show.add_argument("--key", default=None,
                        help="Key path for existence reporting (default: "
                             "server.key next to the certificate)")
    sp.add_argument("--audit-retention-days", type=int, default=0,
                    help=f"Audit window in days before events are "
                         f"ARCHIVED (default "
                         f"{audit_mod.RETENTION_DAYS}; archival is "
                         f"explicit, never a silent drop)")

    subparsers.add_parser("status", help="Check server status")
    subparsers.add_parser("stop", help="Stop the server")

    for cmd, help_text in (("revoke", "Revoke a peer (name or uuid)"),
                           ("unrevoke", "Lift a peer's revocation")):
        rp = subparsers.add_parser(cmd, help=help_text)
        rp.add_argument("peer", help="Peer name or uuid")
        rp.add_argument("--host", default="127.0.0.1")
        rp.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
        rp.add_argument("--admin-id", default=os.environ.get(shared.ADMIN_ID_ENV),
                        help=f"Admin credential id (or ${shared.ADMIN_ID_ENV})")
        rp.add_argument("--admin-secret",
                        default=os.environ.get(shared.ADMIN_SECRET_ENV),
                        help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV}); "
                             "needs the keys:revoke scope")
        rp.add_argument("--server-fingerprint",
                        default=os.environ.get(shared.SERVER_FINGERPRINT_ENV),
                        help=f"sha256 pin of the server TLS certificate "
                             f"(or ${shared.SERVER_FINGERPRINT_ENV}); the "
                             "connection is TLS 1.3 with pinned identity")
        rp.add_argument("--insecure-plaintext", action="store_true",
                        help="DEPRECATED, removed at "
                             "shared.PLAINTEXT_HATCH_REMOVAL: talk plaintext "
                             "instead of TLS (logged loudly)")

    def _admin_cli_args(sp_):
        sp_.add_argument("--host", default="127.0.0.1")
        sp_.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
        sp_.add_argument("--admin-id",
                         default=os.environ.get(shared.ADMIN_ID_ENV),
                         help=f"Admin credential id (or ${shared.ADMIN_ID_ENV})")
        sp_.add_argument("--admin-secret",
                         default=os.environ.get(shared.ADMIN_SECRET_ENV),
                         help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV}); "
                              "needs the enroll:manage scope")

    kp = subparsers.add_parser(
        "keys", help="Manage enrollment auth keys (R2.4; scope enroll:manage)")
    ksub = kp.add_subparsers(dest="keys_command", required=True)
    kc = ksub.add_parser("create", help="Mint an auth key (secret shown ONCE)")
    kc.add_argument("--name", default="", help="purpose label")
    kc.add_argument("--reusable", action="store_true",
                    help="reusable key (default: ONE-OFF)")
    kc.add_argument("--max-uses", type=int, default=1,
                    help="usage cap for a reusable key (0 = unlimited)")
    kc.add_argument("--expiry-days", type=int, default=90,
                    help="validity in days, 1..90 (default 90)")
    kc.add_argument("--ephemeral", action="store_true",
                    help="enrolled node is memory-only and expires (S6)")
    kc.add_argument("--preapproved", action="store_true",
                    help="enrolled device skips the approval gate")
    kc.add_argument("--tag", action="append", dest="tags", default=[],
                    help="tag identity the enrolled device assumes "
                         "(repeatable; gated by policy tagOwners)")
    _admin_cli_args(kc)
    kl = ksub.add_parser("list",
                         help="List auth keys (capabilities, never secrets)")
    _admin_cli_args(kl)
    kr = ksub.add_parser("revoke",
                         help="Revoke a key (kills FUTURE use only, S5)")
    kr.add_argument("key_id", help="key id from keys create/list")
    _admin_cli_args(kr)

    for cmd, hlp in (("approve", "Approve a pending device"),
                     ("unapprove", "Revoke a device's approval")):
        cp = subparsers.add_parser(cmd, help=hlp)
        cp.add_argument("device", help="device_id (or name) from `pending`")
        _admin_cli_args(cp)
    pn = subparsers.add_parser("pending",
                               help="List devices awaiting approval")
    _admin_cli_args(pn)
    am = subparsers.add_parser("approval",
                               help="Toggle the device-approval gate")
    am.add_argument("state", choices=("on", "off"))
    _admin_cli_args(am)
    # -- R2.5 key-lifecycle operator commands --
    xp = subparsers.add_parser(
        "extend",
        help="Rescue a stranded/expired device: push its node-key expiry "
             "out by N minutes (default 30) so it can reconnect")
    xp.add_argument("peer", help="Peer name or uuid")
    xp.add_argument("--minutes", type=int, default=30,
                    help="Extension window in minutes (1..1440, default 30)")
    xp.add_argument("--host", default="127.0.0.1")
    xp.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    xp.add_argument("--admin-id", default=os.environ.get(shared.ADMIN_ID_ENV),
                    help=f"Admin credential id (or ${shared.ADMIN_ID_ENV})")
    xp.add_argument("--admin-secret",
                    default=os.environ.get(shared.ADMIN_SECRET_ENV),
                    help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV}); "
                         "needs the keys:rotate scope")

    ep = subparsers.add_parser(
        "expiry",
        help="Per-device node-key expiry policy (R2.5): set days "
             "(1..180) or disable expiry entirely (long-lived infra)")
    ep.add_argument("peer", help="Peer name or uuid")
    eg = ep.add_mutually_exclusive_group(required=True)
    eg.add_argument("--days", type=int,
                    help="New node-key lifetime, 1..180 days")
    eg.add_argument("--disable", action="store_true",
                    help="Disable expiry for this device (tagged-infra "
                         "pattern: subway/router/pvellm-class boxes)")
    eg.add_argument("--enable", action="store_true",
                    help="Re-enable expiry with the stored/default policy")
    ep.add_argument("--host", default="127.0.0.1")
    ep.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    ep.add_argument("--admin-id", default=os.environ.get(shared.ADMIN_ID_ENV),
                    help=f"Admin credential id (or ${shared.ADMIN_ID_ENV})")
    ep.add_argument("--admin-secret",
                    default=os.environ.get(shared.ADMIN_SECRET_ENV),
                    help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV}); "
                         "needs the keys:rotate scope")

    ap = subparsers.add_parser(
        "admin", help="Manage scoped admin credentials (server-side hashes only)")
    admin_sub = ap.add_subparsers(dest="admin_command", required=True)
    a_create = admin_sub.add_parser("create", help="Create an admin credential")
    a_create.add_argument("--name", required=True)
    a_create.add_argument("--scopes", default=",".join(auth.ALL_SCOPES),
                          help=f"Comma list from: {','.join(auth.ALL_SCOPES)}")
    admin_sub.add_parser("list", help="List admin credentials (no secrets)")
    a_revoke = admin_sub.add_parser("revoke", help="Revoke an admin credential")
    a_revoke.add_argument("--id", required=True)

    # R5.1: SSH cert revocation client (drives the admin action against a
    # running coordinator, like revoke/unrevoke do for device keys).
    srp = subparsers.add_parser(
        "ssh_revoke",
        help="Revoke SSH certs by device (whole cert history via key-id) or "
             "by serial; republishes the unsigned monotonic KRL")
    grp = srp.add_mutually_exclusive_group(required=True)
    grp.add_argument("--device", default=None,
                     help="device_id: revokes EVERY cert ever minted for "
                          "the device (key_id is per-device)")
    grp.add_argument("--serial", type=int, default=None,
                     help="certificate serial number: revokes ONE cert")
    srp.add_argument("--host", default="127.0.0.1")
    srp.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    srp.add_argument("--admin-id", default=os.environ.get(shared.ADMIN_ID_ENV),
                     help=f"Admin credential id (or ${shared.ADMIN_ID_ENV})")
    srp.add_argument("--admin-secret",
                     default=os.environ.get(shared.ADMIN_SECRET_ENV),
                     help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV}); "
                          "needs the keys:revoke scope")

    cp = subparsers.add_parser(
        "ca", help="Internal certificate authority (R2.8 Serve)")
    ca_sub = cp.add_subparsers(dest="ca_command", required=True)
    c_init = ca_sub.add_parser("init", help="Create the CA (idempotent)")
    c_init.add_argument(
        "--kind", choices=sorted(shomescale_ca.CA_KINDS),
        default=shomescale_ca.CA_KIND_TLS,
        help="tls = mesh node certs (R2.8); ssh = OpenSSH user-cert CA "
             "(R5.1). SEPARATE key pairs by design (drift D3): different "
             "lifetimes/principals/revocation (a KRL is not a CRL).")
    ca_sub.add_parser(
        "ssh-init",
        help="Create the R5.1 OpenSSH user-cert CA: TWO ed25519 keys "
             "(active + standby, rotation-overlap by design); idempotent")
    c_status = ca_sub.add_parser("status", help="CA status + fingerprint")
    c_status.add_argument("--kind", choices=sorted(shomescale_ca.CA_KINDS),
                          default=shomescale_ca.CA_KIND_TLS)
    c_issue = ca_sub.add_parser("issue",
                                help="Sign a node TLS cert for --name")
    c_issue.add_argument("--name", required=True,
                         help="Registered peer name (canonical, on the CA host)")
    c_issue.add_argument("--tls-pub", default=None,
                         help="base64 ed25519 TLS public key; defaults to "
                              "the tls_pub the node sent at enrollment")
    c_issue.add_argument("--out", default=None,
                         help="Write the cert PEM to this file (default: "
                              "stdout)")

    # R2.7: audit chain inspection.
    ap = subparsers.add_parser(
        "audit", help="Inspect the configuration audit chain "
                      "(hash-verified, append-only)")
    audit_sub = ap.add_subparsers(dest="audit_command", required=True)

    def _audit_common(sp):
        sp.add_argument("--audit-log", default=None,
                        help=f"Audit log path (default: <peers dir>/"
                             f"{audit_mod.AUDIT_FILE})")

    _audit_common(audit_sub.add_parser(
        "verify", help="Verify the hash chain + checkpoints "
                       "(exit 0 clean, 1 broken)"))
    ax = audit_sub.add_parser("export",
                              help="Export events (verbatim JSONL)")
    ax.add_argument("--since", default=None,
                    help="Lower bound: ISO date/datetime or epoch seconds")
    ax.add_argument("--until", default=None, help="Upper bound (same forms)")
    ax.add_argument("--format", default="jsonl", choices=("jsonl",),
                    help="Export format (only jsonl is, and always has "
                         "been, supported — records are canonical JSONL)")
    ax.add_argument("--out", default=None,
                    help="Write to this file instead of stdout")
    _audit_common(ax)
    _audit_common(audit_sub.add_parser(
        "archive", help="Run the retention pass now: move expired events "
                        "to the archive (explicit; never a silent drop)"))
    _audit_common(audit_sub.add_parser(
        "checkpoint", help="Sign the chain head so tail truncation is "
                           "detectable"))

    # P5 credential management CLI. These talk to the RUNNING server over
    # the admin-hmac channel (api:admin scope) so changes land in the live
    # process immediately (revocation effective on the next request).
    net = argparse.ArgumentParser(add_help=False)
    net.add_argument("--host", default="127.0.0.1")
    net.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    net.add_argument("--admin-id", default=os.environ.get(shared.ADMIN_ID_ENV),
                     help=f"Admin credential id (or ${shared.ADMIN_ID_ENV}); "
                          f"needs the {auth.SCOPE_API_ADMIN} scope")
    net.add_argument("--admin-secret",
                     default=os.environ.get(shared.ADMIN_SECRET_ENV),
                     help=f"Admin secret (or ${shared.ADMIN_SECRET_ENV})")
    net.add_argument("--server-fingerprint",
                     default=os.environ.get(shared.SERVER_FINGERPRINT_ENV),
                     help="sha256 pin of the server TLS certificate")
    net.add_argument("--insecure-plaintext", action="store_true",
                     help="DEPRECATED, removed at "
                          "shared.PLAINTEXT_HATCH_REMOVAL: talk plaintext "
                          "instead of TLS")

    tp = subparsers.add_parser(
        "token", help="Manage /api/v1 API keys (admin channel, api:admin scope)")
    token_sub = tp.add_subparsers(dest="cred_command", required=True)
    t_create = token_sub.add_parser("create", parents=[net],
                                    help="Create an API key (shown once)")
    t_create.add_argument("--name", required=True)
    t_create.add_argument("--scopes", required=True,
                          help="Comma list from devices|dns|policy|logs|"
                               "metrics : read|write, e.g. devices:read")
    t_create.add_argument("--days", type=int, default=30,
                          help=f"Lifetime {shomescale_api.API_KEY_MIN_DAYS}-"
                               f"{shomescale_api.API_KEY_MAX_DAYS} days")
    token_sub.add_parser("list", parents=[net],
                         help="List API keys incl. expired/revoked")
    t_revoke = token_sub.add_parser("revoke", parents=[net],
                                    help="Revoke an API key (immediate)")
    t_revoke.add_argument("--id", required=True)

    op = subparsers.add_parser(
        "oauth", help="Manage OAuth clients (admin channel, api:admin scope)")
    oauth_sub = op.add_subparsers(dest="cred_command", required=True)
    o_create = oauth_sub.add_parser("create", parents=[net],
                                    help="Create an OAuth client "
                                         "(secret shown once)")
    o_create.add_argument("--name", required=True)
    o_create.add_argument("--scopes", required=True,
                          help="Comma list of API scopes")
    oauth_sub.add_parser("list", parents=[net], help="List OAuth clients")
    o_revoke = oauth_sub.add_parser("revoke", parents=[net],
                                    help="Revoke an OAuth client")
    o_revoke.add_argument("--id", required=True)

    wp = subparsers.add_parser(
        "webhook", help="Manage webhooks (admin channel, api:admin scope)")
    webhook_sub = wp.add_subparsers(dest="cred_command", required=True)
    w_add = webhook_sub.add_parser("add", parents=[net],
                                   help="Register a webhook (secret once)")
    w_add.add_argument("--url", required=True)
    w_add.add_argument("--events", required=True,
                       help="Comma list of event types/prefixes, e.g. "
                            "device.*,policy.put")
    w_add.add_argument("--name", default="")
    webhook_sub.add_parser("list", parents=[net], help="List webhooks")
    w_rm = webhook_sub.add_parser("remove", parents=[net],
                                  help="Remove a webhook")
    w_rm.add_argument("--id", required=True)
    return parser


def main():
    parser = build_server_parser()
    args = parser.parse_args()

    pid_file = os.path.abspath("server.pid")
    log_file = os.path.abspath("server.log")
    peers_file = os.path.abspath("peers.json")

    if args.command == "admin":
        admins = auth.AdminEngine(
            os.path.join(os.path.dirname(peers_file), auth.ADMINS_FILE))
        cli_actor = audit_mod.Actor.server(
            f"cli@{os.uname().nodename}")
        audit = audit_mod.AuditLog(
            audit_mod.audit_path_for(peers_file), require_valid=False)
        if args.admin_command == "create":
            scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
            admin_id, secret = admins.create(args.name, scopes)
            _emit_audit(audit, "admin_created", cli_actor,
                        target={"type": "admin", "id": admin_id},
                        details={"ok": True, "scopes": scopes})
            print(f"admin_id: {admin_id}")
            print(f"secret:   {secret}")
            print("NOTE: the secret is shown ONCE and is not recoverable. "
                  "Store it in your secrets manager.")
        elif args.admin_command == "list":
            for r in admins.list():
                state = "REVOKED" if r["revoked"] else "active"
                print(f"{r['id']}  {state:8s} {r['name']:20s} "
                      f"{','.join(r['scopes'])}")
        elif args.admin_command == "revoke":
            ok = admins.revoke(args.id)
            _emit_audit(audit, "admin_revoked", cli_actor,
                        target={"type": "admin", "id": args.id},
                        details={"ok": ok,
                                 "error": None if ok else "unknown_admin"})
            print("Revoked." if ok else "Unknown admin id.")
    elif args.command == "ca":
        state_dir = os.path.dirname(peers_file)
        # `ca issue` has no --kind flag (it always signs TLS leaves); default
        # it there instead of crashing on the missing attribute.
        kind = getattr(args, "kind", shomescale_ca.CA_KIND_TLS)
        ca = shomescale_ca.CertAuthority(state_dir, kind=kind)

        def _fp():
            der = shomescale_ca.pem_decode(ca.ca_cert_pem(), "CERTIFICATE")
            return hashlib.sha256(der).hexdigest()

        if args.ca_command == "init":
            ca.init()
            print("CA kind:      %s" % args.kind)
            print("cert file:    %s" % ca.cert_file)
            print("key file:     %s (0600, coordinator-only)" % ca.key_file)
            print("fingerprint:  sha256:%s" % _fp())
            print("Nodes pin THIS cert, never individual node leaves.")
        elif args.ca_command == "ssh-init":
            ssh_ca = shomescale_ca.SshCaAuthority(state_dir)
            out = ssh_ca.init()
            print("SSH CA keys:  %s / %s (both 0600, coordinator-only)"
                  % (ssh_ca.active_key, ssh_ca.standby_key))
            print("Hosts trust BOTH .pub lines (TrustedUserCAKeys glob); "
                  "the standby key signs nothing until rotated in (D1 "
                  "overlap).")
            print("active:  %s" % out["active_pub"])
            print("standby: %s" % out["standby_pub"])
        elif args.ca_command == "status":
            if not ca.initialized:
                print("CA (%s) not initialized — run: server ca init"
                      % args.kind)
                sys.exit(1)
            nb, na = shomescale_ca.parse_validity(
                shomescale_ca.pem_decode(ca.ca_cert_pem(), "CERTIFICATE"))
            print("CA kind:      %s" % args.kind)
            print("initialized:  yes")
            print("fingerprint:  sha256:%s" % _fp())
            print("valid until:  %s"
                  % time.strftime("%Y-%m-%d", time.gmtime(na)))
            _ = nb
        elif args.ca_command == "issue":
            tls_pub = args.tls_pub
            store = PeersStore(peers_file)  # read-only: name/tls_pub lookup
            with store.lock:
                uid = store.name_index.get(args.name)
                stored = store.peers.get(uid or "", {}).get("tls_pub")
            if uid is None:
                print("Unknown peer name %r on this coordinator."
                      % args.name)
                sys.exit(2)
            tls_pub = tls_pub or stored
            if not tls_pub:
                print("No tls_pub stored for %r and none passed via "
                      "--tls-pub. The node's TLS private key never leaves "
                      "the node; give its public half to the CA host "
                      "(state/node_tls key), or re-run enrollment so "
                      "register can carry it." % args.name)
                sys.exit(2)
            ok, resp = _issue_node_cert(store, uid, tls_pub)
            if not ok:
                print("Issue failed: %s" % resp.get("msg"))
                sys.exit(1)
            if args.out:
                with open(args.out, "w") as f:
                    f.write(resp["cert_pem"])
                print("wrote %s" % args.out)
            else:
                print(resp["cert_pem"], end="")
            print("subject:     %s" % resp["subject"], file=sys.stderr)
            print("valid until: %s" % time.strftime(
                "%Y-%m-%d", time.gmtime(resp["not_after"])), file=sys.stderr)
    elif args.command == "audit":
        path = args.audit_log or audit_mod.audit_path_for(peers_file)
        if args.audit_command == "verify":
            sys.exit(audit_mod.cli_verify(path))
        elif args.audit_command == "export":
            sys.exit(audit_mod.cli_export(path, args.since, args.until,
                                          args.out))
        elif args.audit_command == "archive":
            sys.exit(audit_mod.cli_archive(path))
        elif args.audit_command == "checkpoint":
            sys.exit(audit_mod.cli_checkpoint(path))
    elif args.command == "start":
        start_server(
            args.host, args.port, args.bg,
            log_file, pid_file, peers_file,
            getattr(args, "web_port", 0), getattr(args, "dns_port", 0), args.acls,
            getattr(args, "web_host", shared.DEFAULT_WEB_HOST),
            getattr(args, "web_allow_public", False),
            getattr(args, "web_token", None),
            web_allowed_hosts=getattr(args, "web_allowed_host", None),
            web_use_tls=getattr(args, "web_tls", False),
            observe_port=getattr(args, "observe_port", 0),
            observer_token=getattr(args, "observer_token", None),
            stun_port=getattr(args, "stun_port", 0),
            backend="pg" if getattr(args, "pg", False) else "json",
            dsn=getattr(args, "dsn", None),
            read_only=getattr(args, "read_only", False),
            tls_cert=args.tls_cert, tls_key=args.tls_key,
            allow_plaintext=args.allow_plaintext,
            server_name=args.server_name,
            allow_directory_server_exit=getattr(
                args, "allow_directory_server_exit", False),
            audit_retention_days=getattr(args, "audit_retention_days", 0),
            dns_bind=getattr(args, "dns_bind", "127.0.0.1"),
            dns_allow=getattr(args, "dns_allow", ""),
            metrics_port=getattr(args, "metrics_port", 0),
            metrics_bind=getattr(args, "metrics_bind", "127.0.0.1"),
            relay_b=getattr(args, "relay_b", False),
            relay_b_port=getattr(args, "relay_b_port", 42042),
            relay_b_state=getattr(args, "relay_b_state", None),
            relay_b_advertise=getattr(args, "relay_b_advertise", None),
            relay_tls=getattr(args, "relay_tls", False),
            relay_tls_port=getattr(args, "relay_tls_port", 443),
            relay_tls_cert=getattr(args, "relay_tls_cert", None),
            relay_tls_key=getattr(args, "relay_tls_key", None),
            relay_tls_state=getattr(args, "relay_tls_state", None),
            relay_tls_advertise=getattr(args, "relay_tls_advertise", None),
        )
    elif args.command == "cert":
        cert_path = args.cert or os.path.join(
            os.path.dirname(peers_file), transport.CERT_FILENAME)
        key_path = args.key or os.path.join(
            os.path.dirname(cert_path), transport.KEY_FILENAME)
        if not os.path.exists(cert_path):
            print(f"No server certificate at {cert_path}. Start the server "
                  f"(it self-generates one) or pass --cert.")
            sys.exit(1)
        fp = transport.fingerprint_of_cert(cert_path)
        print(f"certificate: {cert_path}")
        print(f"key:         {key_path}"
              + ("" if os.path.exists(key_path) else "  (MISSING)"))
        print(f"fingerprint: sha256:{fp}")
        print(f"client pin:  --server-fingerprint {fp}")
    elif args.command == "status":
        show_status(pid_file, peers_file)
    elif args.command == "stop":
        stop_server(pid_file)
    elif args.command in ("token", "oauth", "webhook"):
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/--admin-secret "
                  f"or set ${shared.ADMIN_ID_ENV}/${shared.ADMIN_SECRET_ENV} "
                  f"(create one with: server admin create --name ops "
                  f"--scopes {auth.SCOPE_API_ADMIN})")
            sys.exit(2)
        kind = args.command
        cmd = args.cred_command
        scopes = ([s.strip() for s in args.scopes.split(",") if s.strip()]
                  if hasattr(args, "scopes") else [])
        if kind == "token":
            action = {"create": "api_token_create",
                      "list": "api_token_list",
                      "revoke": "api_token_revoke"}[cmd]
            req: "dict" = {"action": action}  # R11-Q5 mixed CLI payload
            if cmd == "create":
                req.update(name=args.name, scopes=scopes, days=args.days)
            elif cmd == "revoke":
                req["id"] = args.id
        elif kind == "oauth":
            action = {"create": "oauth_client_create",
                      "list": "oauth_client_list",
                      "revoke": "oauth_client_revoke"}[cmd]
            req = {"action": action}
            if cmd == "create":
                req.update(name=args.name, scopes=scopes)
            elif cmd == "revoke":
                req["id"] = args.id
        else:  # webhook
            action = {"add": "webhook_add", "list": "webhook_list",
                      "remove": "webhook_remove"}[cmd]
            req = {"action": action}
            if cmd == "add":
                req.update(url=args.url,
                           events=[e.strip() for e in
                                   args.events.split(",") if e.strip()],
                           name=args.name)
            elif cmd == "remove":
                req["id"] = args.id
        try:
            resp = auth.authed_request(
                args.host, args.port, req,
                admin={"admin_id": args.admin_id, "secret": args.admin_secret},
                server_fingerprint=args.server_fingerprint,
                insecure_plaintext=args.insecure_plaintext,
                tls=not args.insecure_plaintext)
        except transport.TransportError as e:
            print(f"Transport error [{e.code}]: {e}")
            sys.exit(1)
        print(json.dumps(resp, indent=2))
        sys.exit(0 if resp.get("status") == "ok" else 1)
    elif args.command in ("revoke", "unrevoke", "ssh_revoke"):
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/--admin-secret "
                  f"or set ${shared.ADMIN_ID_ENV}/${shared.ADMIN_SECRET_ENV} "
                  f"(create one with: server admin create --name ops "
                  f"--scopes {auth.SCOPE_KEYS_REVOKE})")
            sys.exit(2)
        if args.command == "ssh_revoke":
            rev_req = {"action": "ssh_revoke",
                       "device": args.device, "serial": args.serial}
        else:
            rev_req = {"action": args.command, "peer": args.peer}
        try:
            resp = auth.authed_request(
                args.host, args.port, rev_req,
                admin={"admin_id": args.admin_id, "secret": args.admin_secret},
                server_fingerprint=args.server_fingerprint,
                insecure_plaintext=args.insecure_plaintext,
                tls=not args.insecure_plaintext)
        except transport.TransportError as e:
            # Pin mismatch / ALPN / plaintext refusal: fail LOUD and non-zero.
            print(f"Transport error [{e.code}]: {e}")
            sys.exit(1)
        print(json.dumps(resp, indent=2))
        sys.exit(0 if resp.get("status") == "ok" else 1)
    elif args.command in ("keys", "approve", "unapprove", "pending",
                          "approval"):
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/"
                  f"--admin-secret or set ${shared.ADMIN_ID_ENV}/"
                  f"${shared.ADMIN_SECRET_ENV} (scope: "
                  f"{auth.SCOPE_ENROLL_MANAGE})")
            sys.exit(2)
        cred = {"admin_id": args.admin_id, "secret": args.admin_secret}
        if args.command == "keys":
            if args.keys_command == "create":
                req = {"action": "keys_create", "name": args.name,
                       "reusable": args.reusable, "max_uses": args.max_uses,
                       "expiry_days": args.expiry_days,
                       "ephemeral": args.ephemeral,
                       "preapproved": args.preapproved,
                       "tags": args.tags}
            elif args.keys_command == "list":
                req = {"action": "keys_list"}
            else:
                req = {"action": "keys_revoke", "key_id": args.key_id}
        elif args.command in ("approve", "unapprove"):
            req = {"action": args.command, "device": args.device}
        elif args.command == "pending":
            req = {"action": "pending_list"}
        else:
            req = {"action": "set_approval", "enabled": args.state == "on"}
        resp = auth.authed_request(args.host, args.port, req, admin=cred)
        print(json.dumps({k: v for k, v in resp.items()
                          if k != "secret"}, indent=2))
        if resp.get("secret"):
            print("\nAUTH KEY (shown ONCE — not recoverable):\n  %s"
                  % resp["secret"])
    elif args.command == "extend":
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/--admin-secret "
                  f"or set ${shared.ADMIN_ID_ENV}/${shared.ADMIN_SECRET_ENV} "
                  f"(create one with: server admin create --name ops "
                  f"--scopes {auth.SCOPE_KEYS_ROTATE})")
            sys.exit(2)
        resp = auth.authed_request(
            args.host, args.port,
            {"action": "extend_key", "peer": args.peer,
             "minutes": args.minutes},
            admin={"admin_id": args.admin_id, "secret": args.admin_secret})
        print(json.dumps(resp, indent=2))
        sys.exit(0 if resp.get("status") == "ok" else 1)
    elif args.command == "expiry":
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/--admin-secret "
                  f"or set ${shared.ADMIN_ID_ENV}/${shared.ADMIN_SECRET_ENV} "
                  f"(create one with: server admin create --name ops "
                  f"--scopes {auth.SCOPE_KEYS_ROTATE})")
            sys.exit(2)
        req = {"action": "set_expiry", "peer": args.peer}
        if args.days is not None:
            req["days"] = args.days
        elif args.disable:
            req["disable"] = True
        elif args.enable:
            req["disable"] = False
        resp = auth.authed_request(
            args.host, args.port, req,
            admin={"admin_id": args.admin_id, "secret": args.admin_secret})
        print(json.dumps(resp, indent=2))
        sys.exit(0 if resp.get("status") == "ok" else 1)


if __name__ == "__main__":
    main()
