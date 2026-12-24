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
import hashlib
import hmac
import json
import logging
import os
import socket
import sys
import threading
import time

import shared
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore
from shomescale_ha import StoreUnavailable
from shomescale_store_pg import PgStore, PoolExhaustedError
from shomescale_dns import DNSServer
from shomescale_web import run_web_server
import shomescale_auth as auth
import shomescale_transport as transport

logger = logging.getLogger("shomescale-server")

# Shared rate limiter for failed authentications (per source address).
_AUTH_LIMITER = auth.AuthRateLimiter()


def _default_admins(store):
    """AdminEngine colocated with peers.json / keystore.json."""
    base_dir = os.path.dirname(os.path.abspath(store.keys.store_file))
    return auth.AdminEngine(os.path.join(base_dir, auth.ADMINS_FILE))


# ---------------------------------------------------------------------------
# Route admin (design §4.2.2 step 4 — authenticated admin action, S2 gate)
# ---------------------------------------------------------------------------

def _handle_route_admin(store, action, req):
    # NOTE (network train): the legacy `store.check_admin_token` gate was
    # removed here — approve/revoke/list route now ride the unified
    # admin-hmac ADMIN_ACTIONS gate in handle_client (one admin authority).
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
        return resp
    if action == "revoke_route":
        _, resp = store.revoke_route(
            req.get("uuid") or req.get("name", ""), req.get("cidr", ""))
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
                  observer_token=None, plaintext=False):
    # Back-compat: callers (and older tests) may pass a raw store object.
    api = (api_or_store if isinstance(api_or_store, ApiFront)
           else ApiFront(store=api_or_store))
    limiter = limiter or _AUTH_LIMITER
    try:
        # Read/write deadline so stalled clients cannot hold a worker forever.
        conn.settimeout(shared.SOCKET_TIMEOUT)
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

        if action in auth.PEER_ACTIONS:
            ident, eff_req = _auth_peer(req, addr, store, limiter, conn)
            response = _dispatch_peer(action, eff_req, ident, addr, store)
        elif action in auth.ADMIN_ACTIONS:
            admin_rec = _auth_admin(req, addr, store, limiter, conn,
                                    admins, auth.ADMIN_ACTIONS[action])
            response = _dispatch_admin(action, req, store, admin_rec)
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
                # S2: registration may carry first route advertisement.
                adv = req.get("advertised_routes")
                uid = response.get("uuid")
                if uid and adv is not None and hasattr(store, "advertise"):
                    _, adv_resp = store.advertise(uid, adv)
                    response["routes"] = adv_resp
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
        except Exception:
            pass
    except PoolExhaustedError as e:
        # Explicit pool-exhaustion contract (T10), not a generic error.
        logger.error("IP pool exhausted for %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "code": 409,
                             "reason": "pool_exhausted", "msg": str(e)})
        except Exception:
            pass
    except StoreUnavailable as e:
        logger.error("Store unavailable handling %s from %s: %s",
                     req.get("action") if isinstance(req, dict) else "?",
                     addr, e)
        try:
            send_json(conn, {"status": "error", "code": 503,
                             "msg": "store_unavailable"})
        except Exception:
            pass
    except KeyError as e:
        logger.warning("Missing key in request from %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "msg": f"Missing field: {e}"})
        except Exception:
            pass
    except Exception:
        logger.exception("Error handling client %s", addr)
        try:
            # Error contract §5.3: do not leak internal exception text.
            send_json(conn, {"status": "error", "code": 500,
                             "msg": "internal_error"})
        except Exception:
            pass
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
            # P2-9 parity: unknown uuid. Run the full X25519 + HMAC against
            # a fixed dummy u-coordinate so this path has the same crypto
            # cost (timing) as the known-peer path. The HMAC key is still
            # the server's ephemeral secret, which the caller cannot know,
            # so the comparison can never succeed: falls through to
            # invalid_proof, exactly like a wrong proof.
            client_pub = bytes([9]) + bytes(31)
        else:
            client_pub = auth._b64d(registered_pub_b64)
        shared = auth.x25519(eph_priv, client_pub)
    except auth.AuthError:
        # Any malformed/absent registered pubkey cannot produce a
        # possession proof: fail identically (no oracle on why). Migrated
        # legacy peers keep a real pubkey in the keystore (privkey is
        # None until first rotation - F2), so they authenticate fine.
        raise auth.AuthError("invalid_proof", "possession proof failed") from None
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
    return rec


def _dispatch_peer(action, req, ident, addr, store):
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
        port = auth.require_port(req["port"])
        local_endpoint = req.get("local_endpoint")
        if local_endpoint is not None:
            local_endpoint = auth.require_ipv4_endpoint(local_endpoint)
        ok, response = store.hello(uid, f"{addr[0]}:{port}",
                                   local_endpoint=local_endpoint,
                                   nat_type=req.get("nat_type"),
                                   observed_udp_endpoint=req.get(
                                       "observed_udp_endpoint"))
        response["epoch"] = store.epoch
        # S2: heartbeat may carry/refresh route ADVERTISEMENTS (T3: the
        # admin approve gate makes them effective, never the client).
        adv = req.get("advertised_routes")
        if adv is not None and hasattr(store, "advertise"):
            ok_a, adv_resp = store.advertise(uid, adv)
            if ok_a and (adv_resp.get("accepted")
                         or adv_resp.get("rejected")):
                response["routes"] = adv_resp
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
        resp = {"status": "ok", "peers": peers, "epoch": epoch}
        # R2.5: lifecycle/config-change counter, distinct from the HA
        # wire epoch; only backends that track it advertise it.
        if hasattr(store, "config_epoch"):
            resp["config_epoch"] = store.config_epoch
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
        return resp
    if action == "report_path":
        # S4: per-peer path state for the dashboard ("why relayed?").
        # Identity is the AUTHENTICATED uuid — the client-claimed
        # uuid/name in the payload is ignored. Path telemetry has no
        # Postgres HA table yet: ack as a no-op rather than crash.
        if not hasattr(store, "record_path"):
            return {"status": "ok", "msg": "path telemetry not stored "
                    "by this backend"}
        if store.record_path(uid, req.get("paths") or {}):
            return {"status": "ok"}
        return {"status": "error", "msg": "Unknown node"}
    if action == "logout":
        # R2.4 (S6): an EPHEMERAL node removes itself from the tailnet
        # immediately; a persistent node merely goes offline.
        if not hasattr(store, "logout"):
            return {"status": "error",
                    "msg": "logout unsupported by this store backend"}
        return store.logout(uid)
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
            return {"status": "error", "code": "not_supported",
                    "msg": "tailnet lock relay unsupported by this "
                           "store backend"}
        if action == "lock_aum_publish":
            return store.lock_publish_aum(str(req.get("aum", "")))
        if action == "lock_aum_since":
            # `head` is accepted for forward compatibility; an opaque
            # carrier cannot compute "since", so it replays EVERYTHING
            # (bounded by MAX_CHANGELOG) and the node's replay is
            # idempotent over AUMs it already holds.
            return store.lock_chain()
        return store.lock_publish_sig(str(req.get("node_pub", "")),
                                      str(req.get("tlpub", "")),
                                      str(req.get("sig", "")))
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
    return {"status": "error", "msg": f"Unknown action: {action}"}


def _dispatch_admin(action, req, store, admin_rec=None):
    if action == "rotate_keys":
        rotated = store.rotate_keys()
        logger.info("Key rotation triggered: %d peers rotated", len(rotated))
        return {"status": "ok", "rotated_count": len(rotated)}
    if action == "reload_acls":
        applied = store.reload_acls()
        if applied is False:
            mgr = getattr(store, "policy_manager", None)
            detail = getattr(mgr, "last_error", None) or "policy rejected"
            return {"status": "error",
                    "msg": "policy rejected; previous policy keeps serving",
                    "detail": detail}
        return {"status": "ok", "msg": "ACLs reloaded"}
    if action == "get_status":
        return {"status": "ok", "data": store.get_status()}
    if action in ("approve_route", "revoke_route", "list_routes"):
        return _handle_route_admin(store, action, req)
    if action in ("revoke", "unrevoke"):
        engine = store.revoke_peer if action == "revoke" else store.unrevoke_peer
        ok, resp = engine(req.get("peer", ""))
        if ok:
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
                      allow_plaintext=False):
    """Run one bounded handler session.

    `api_or_store` is the HA ApiFront (a raw store still works via
    handle_client's back-compat wrap).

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
        handle_client(conn, addr, api_or_store, admins=admins,
                      observer_token=observer_token, plaintext=plaintext)
    finally:
        limiter.release()


def accept_loop(server, api_or_store, limiter, admins=None,
                observer_token=None, server_ctx=None, allow_plaintext=False):
    """Accept connections and dispatch bounded handler threads.

    `server_ctx` (an ssl.SSLContext) turns the port into the R2.1 TLS
    listener; with it set, plaintext is refused unless `allow_plaintext`
    (one-release migration hatch, deprecation-logged per connection).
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
                  observer_token, server_ctx, allow_plaintext),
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


def run_store_reconnect(api, interval=5.0):
    """Degraded replica: probe for the store; on success adopt ITS epoch.

    Never resurrects a local epoch (§4.6.6): the swap-in store object
    carries the authoritative epoch; this process has none of its own.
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

def run_stun_responder(port, host="0.0.0.0"):
    """Tiny RFC 5389 binding responder (classification helper, S4).

    NOT the beacon observer: this one answers, on its own port, so clients
    can classify their NAT against >= 2 independent responders. Never runs
    on the observer's 3478 by default.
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


def start_server(host, port, bg, log_file, pid_file, peers_file, web_port, dns_port, acls_file,
                 web_host=shared.DEFAULT_WEB_HOST,
                 web_allow_public=False, web_token=None,
                 observe_port=0, observer_token=None, stun_port=0,
                 backend="json", dsn=None,
                 read_only=False,
                 tls_cert=None, tls_key=None, allow_plaintext=False,
                 server_name=None):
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
            "are accepted for ONE RELEASE and every such connection is "
            "logged as DEPRECATED. Turn this flag off once all nodes are "
            "on the TLS transport.", port)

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
        threading.Thread(target=run_store_reconnect, args=(api,),
                         daemon=True).start()

    if dns_port > 0:
        dns = DNSServer(api.get_store(), port=dns_port)
        threading.Thread(target=dns.run, daemon=True).start()

    if web_port > 0:
        threading.Thread(
            target=run_web_server,
            args=(api.get_store(), web_port),
            kwargs={"host": web_host, "allow_public": web_allow_public,
                    "token": web_token},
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

    try:
        # P1-5 wiring: the ONLY accept path is the bounded loop — capped
        # concurrent handler threads (ConnLimiter) plus the per-connection
        # SOCKET_TIMEOUT applied inside handle_client. Inline
        # `accept(); Thread(...)` here would silently orphan the limiter.
        accept_loop(server, api,
                    ConnLimiter(shared.MAX_CONCURRENT_CLIENTS),
                    admins=admins, observer_token=observer_token,
                    server_ctx=server_ctx, allow_plaintext=allow_plaintext)
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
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

def main():
    parser = argparse.ArgumentParser(description="shomescale server")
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
    sp.add_argument("--dns-port", type=int, default=0, help="DNS server port (0=disabled)")
    sp.add_argument("--acls", default=None, help="Path to acls.json")
    sp.add_argument("--observe-port", type=int, default=0,
                    help="Passive NAT tuple recorder (UDP, 0=disabled; use 3478)")
    sp.add_argument("--observer-token", default=None,
                    help="Shared token for out-of-process relays posting report_observed")
    sp.add_argument("--stun-port", type=int, default=0,
                    help="STUN binding responder for NAT classification (0=disabled)")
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
    sp.add_argument("--allow-plaintext", action="store_true",
                    help="DEPRECATED one-release hatch: also accept legacy "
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
                        help="DEPRECATED: talk plaintext instead of TLS "
                             "(one-release migration only; logged loudly)")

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

    args = parser.parse_args()

    pid_file = os.path.abspath("server.pid")
    log_file = os.path.abspath("server.log")
    peers_file = os.path.abspath("peers.json")

    if args.command == "admin":
        admins = auth.AdminEngine(
            os.path.join(os.path.dirname(peers_file), auth.ADMINS_FILE))
        if args.admin_command == "create":
            scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
            admin_id, secret = admins.create(args.name, scopes)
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
            print("Revoked." if ok else "Unknown admin id.")
    elif args.command == "start":
        start_server(
            args.host, args.port, args.bg,
            log_file, pid_file, peers_file,
            getattr(args, "web_port", 0), getattr(args, "dns_port", 0), args.acls,
            getattr(args, "web_host", shared.DEFAULT_WEB_HOST),
            getattr(args, "web_allow_public", False),
            getattr(args, "web_token", None),
            observe_port=getattr(args, "observe_port", 0),
            observer_token=getattr(args, "observer_token", None),
            stun_port=getattr(args, "stun_port", 0),
            backend="pg" if getattr(args, "pg", False) else "json",
            dsn=getattr(args, "dsn", None),
            read_only=getattr(args, "read_only", False),
            tls_cert=args.tls_cert, tls_key=args.tls_key,
            allow_plaintext=args.allow_plaintext,
            server_name=args.server_name,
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
    elif args.command in ("revoke", "unrevoke"):
        if not args.admin_id or not args.admin_secret:
            print(f"Admin credentials required: pass --admin-id/--admin-secret "
                  f"or set ${shared.ADMIN_ID_ENV}/${shared.ADMIN_SECRET_ENV} "
                  f"(create one with: server admin create --name ops "
                  f"--scopes {auth.SCOPE_KEYS_REVOKE})")
            sys.exit(2)
        try:
            resp = auth.authed_request(
                args.host, args.port,
                {"action": args.command, "peer": args.peer},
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
