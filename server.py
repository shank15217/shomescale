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
from shomescale_dns import DNSServer
from shomescale_web import run_web_server
import shomescale_auth as auth

logger = logging.getLogger("shomescale-server")

# Shared rate limiter for failed authentications (per source address).
_AUTH_LIMITER = auth.AuthRateLimiter()


def _default_admins(store):
    """AdminEngine colocated with peers.json / keystore.json."""
    base_dir = os.path.dirname(os.path.abspath(store.keys.store_file))
    return auth.AdminEngine(os.path.join(base_dir, auth.ADMINS_FILE))


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def handle_client(conn, addr, store, admins=None, limiter=None):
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

        if action in auth.PEER_ACTIONS:
            ident, eff_req = _auth_peer(req, addr, store, limiter, conn)
            response = _dispatch_peer(action, eff_req, ident, addr, store)
        elif action in auth.ADMIN_ACTIONS:
            _auth_admin(req, addr, store, limiter, conn, admins,
                        auth.ADMIN_ACTIONS[action])
            response = _dispatch_admin(action, req, store)
        elif action == "register":
            # Bootstrap trust anchor. Optional enrollment token gate.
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
                        privkey, _, gen = store.keys.get_keypair(uid)
                        if privkey:
                            response["privkey"] = privkey
                            response["legacy_escrow"] = True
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
    except KeyError as e:
        logger.warning("Missing key in request from %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "msg": f"Missing field: {e}"})
        except Exception:
            pass
    except Exception as e:
        logger.exception("Error handling client %s", addr)
        try:
            send_json(conn, {"status": "error", "msg": str(e)})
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
                                   local_endpoint=local_endpoint)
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
        # ACL filtering is bound to the AUTHENTICATED identity. Anonymous
        # or self-claimed names can no longer bypass ACL filtering.
        # NOTE: AclEngine matches on peer NAMES, so resolve the
        # authenticated uuid -> name here; passing the uuid silently
        # bypasses name-based isolation groups.
        with store.lock:
            name = store.peers.get(uid, {}).get("name")
        if name is None:
            return {"status": "error", "msg": "Unknown peer"}
        peers = store.get_peers(source_name=name)
        if peers is None:
            # Fail-closed store denial for a revoked identity: never
            # serialize as {"status":"ok","peers":null}. Convert to the
            # unified revoked signal (code + boolean) so the daemon's
            # teardown trigger fires on the boolean field.
            raise auth.AuthError("revoked", "peer key material revoked")
        return {"status": "ok", "peers": peers,
                "config_epoch": store.config_epoch}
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


def _dispatch_admin(action, req, store):
    if action == "rotate_keys":
        rotated = store.rotate_keys()
        logger.info("Key rotation triggered: %d peers rotated", len(rotated))
        return {"status": "ok", "rotated_count": len(rotated)}
    if action == "reload_acls":
        store.reload_acls()
        return {"status": "ok", "msg": "ACLs reloaded"}
    if action == "get_status":
        return {"status": "ok", "data": store.get_status()}
    if action in ("revoke", "unrevoke"):
        engine = store.revoke_peer if action == "revoke" else store.unrevoke_peer
        ok, resp = engine(req.get("peer", ""))
        if ok:
            logger.info("%s by admin: %s", action, resp.get("name"))
        return resp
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


def connection_worker(conn, addr, store, limiter, admins=None):
    """Run one bounded handler session.

    NOTE: `limiter` here is the ConnLimiter concurrency semaphore; it is
    deliberately NOT passed to handle_client, whose `limiter` parameter is
    the auth rate-limiter (_AUTH_LIMITER default). Conflating the two would
    make every semaphore release look like an auth-counter clear.
    """
    try:
        handle_client(conn, addr, store, admins=admins)
    finally:
        limiter.release()


def accept_loop(server, store, limiter, admins=None):
    """Accept connections and dispatch bounded handler threads.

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
            args=(conn, addr, store, limiter, admins),
            daemon=True,
        ).start()


# ---------------------------------------------------------------------------
# Timeout checker
# ---------------------------------------------------------------------------

def run_timeout_checker(store):
    while True:
        store.timeout_check()
        time.sleep(shared.CHECK_INTERVAL)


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

def start_server(host, port, bg, log_file, pid_file, peers_file, web_port, dns_port, acls_file,
                 web_host=shared.DEFAULT_WEB_HOST,
                 web_allow_public=False, web_token=None):
    store = PeersStore(peers_file, acls_file)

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

    # DNS on port 53 requires setcap or root
    if dns_port > 0 and dns_port < 1024 and os.geteuid() != 0:
        logger.info("DNS port %d (privileged). Ensure cap_net_bind_service is set.", dns_port)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    logger.info("Coordination server listening on %s:%d", host, port)

    admins = _default_admins(store)
    logger.info("Admin credentials: %s (%d configured)", admins.path,
                len(admins.list()))
    if auth.enroll_token_required() is None:
        logger.warning("%s not set: registration is OPEN to anyone who can "
                       "reach the port (bootstrap trust anchor).",
                       auth.ENROLL_TOKEN_ENV)

    threading.Thread(target=run_timeout_checker, args=(store,), daemon=True).start()

    if dns_port > 0:
        dns = DNSServer(store, port=dns_port)
        threading.Thread(target=dns.run, daemon=True).start()

    if web_port > 0:
        threading.Thread(
            target=run_web_server,
            args=(store, web_port),
            kwargs={"host": web_host, "allow_public": web_allow_public,
                    "token": web_token},
            daemon=True,
        ).start()

    try:
        # P1-5 wiring: the ONLY accept path is the bounded loop — capped
        # concurrent handler threads (ConnLimiter) plus the per-connection
        # SOCKET_TIMEOUT applied inside handle_client. Inline
        # `accept(); Thread(...)` here would silently orphan the limiter.
        accept_loop(server, store,
                    ConnLimiter(shared.MAX_CONCURRENT_CLIENTS),
                    admins=admins)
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
        )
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
        resp = auth.authed_request(
            args.host, args.port,
            {"action": args.command, "peer": args.peer},
            admin={"admin_id": args.admin_id, "secret": args.admin_secret})
        print(json.dumps(resp, indent=2))
        sys.exit(0 if resp.get("status") == "ok" else 1)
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
