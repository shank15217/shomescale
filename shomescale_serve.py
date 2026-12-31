"""shomescale_serve — tailnet-only HTTPS publisher with proven identity (R2.8).

Tailscale-serve analogue (design t_31943e6b §11.1, reference S13): a node
publishes a LOCAL service to the tailnet over HTTPS. The proxy

* listens on the node's TAILNET IP only — never 0.0.0.0, never a LAN IP;
* terminates TLS with the node's internal-CA cert (SAN
  ``<name>.<tailnet>.shomescale``; clients pin the CA, not the leaf);
* refuses to start when the backend listens on a wildcard address
  (``--allow-public-backend`` overrides deliberately), because a directly
  reachable backend makes the identity headers forgeable (S13 trap);
* ALWAYS strips inbound ``Shomescale-*`` headers before proxying;
* injects identity headers derived from the WireGuard peer identity:
  ``Shomescale-User-Id`` + ``Shomescale-Device-Id`` for user devices,
  ``Shomescale-Device-Tags`` ONLY for tagged devices (no user exists);
* consults the policy v3 evaluator for ``src device -> dst device,
  tcp:<tailnet_port>`` BEFORE any bytes reach the backend; denial is a
  403 with a machine-readable reason; decisions are cached per
  (src, dst, port, policy_hash) for at most 5 seconds.

Identity binding — the exact chain (card item 2). The Serve listener
binds the tailnet IP, which lives on the WireGuard interface, so every
packet that reaches it was already authenticated by the kernel: WireGuard
maps source-tailnet-IP <-> peer-pubkey one-to-one via allowed_ips
(/32 routes in the netmap). The pubkey -> device_id step comes from the
coordinator's SIGNED device record (R2.2, ``sig`` over
device_id/node_pub/device_pub/name/tags/owner/… with the server signing
key), distributed to every node inside its peer entry. The Serve node
verifies ``sig`` against ``server_pub`` (learned at register, pinned in
config.json) before trusting tags/owner; an unverifiable record yields NO
identity headers and an anonymous (refused) ACL check — fail-closed.
A stale netmap is not an escape: even if the L1 filter lets a connection
through, the edge re-check here evaluates the current policy (design
§11.4: two enforcement layers, one policy file).

Anti-smuggling: inbound ``Transfer-Encoding`` is refused with 400 (the
proxy re-frames requests with an exact ``Content-Length`` it computed
itself; ambiguous framing is rejected, never normalized). Bodies above
1 MiB are refused with 413 before forwarding. Responses are relayed
verbatim (redirects are NOT followed by the proxy).
"""
from __future__ import annotations

import http.client
import http.server
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

import shomescale_ca
import shared

SERVE_FILE = "serve.json"
NODE_TLS_KEY_FILE = "node_tls.key"
NODE_TLS_CRT_FILE = "node_tls.crt"
NODE_TLS_META_FILE = "node_tls.meta.json"
CA_CRT_FILE = "ca.crt"
CA_PIN_FILE = "ca_pin.json"

HEADER_PREFIX = "shomescale-"
HDR_USER = "Shomescale-User-Id"
HDR_DEVICE = "Shomescale-Device-Id"
HDR_TAGS = "Shomescale-Device-Tags"

MAX_BODY = 1024 * 1024          # 1 MiB request cap (card item 6)
DECISION_CACHE_TTL = 5.0        # per card item 4: 5 s MAX

_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate",
               "proxy-authorization", "te", "trailer", "trailers",
               "transfer-encoding", "upgrade", "content-length"}


class ServeError(Exception):
    pass


# ---------------------------------------------------------------------------
# node TLS material (client side)
# ---------------------------------------------------------------------------

def load_or_create_node_tls_key(state_dir: str) -> Tuple[str, str]:
    """(seed_b64, pub_b64) for the node's Ed25519 TLS keypair, 0600."""
    from shomescale_identity import ed25519_pub_from_seed, _write_key_file
    path = os.path.join(state_dir, NODE_TLS_KEY_FILE)
    import base64
    import secrets
    if os.path.exists(path):
        with open(path) as f:
            seed_b64 = f.read().strip()
    else:
        seed_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
        _write_key_file(path, seed_b64)
    pub = ed25519_pub_from_seed(base64.b64decode(seed_b64))
    return seed_b64, base64.b64encode(pub).decode()


def install_node_cert(state_dir: str, cert_pem: str,
                      not_before: float, not_after: float) -> None:
    crt = os.path.join(state_dir, NODE_TLS_CRT_FILE)
    with open(crt, "w") as f:
        f.write(cert_pem)
    os.chmod(crt, 0o644)
    shared.write_private_json(
        os.path.join(state_dir, NODE_TLS_META_FILE),
        {"not_before": not_before, "not_after": not_after,
         "installed_at": time.time()})


def install_ca_cert(state_dir: str, ca_pem: str) -> str:
    """Install the CA cert clients pin (TOFU: the first fingerprint wins).

    Returns the CA fingerprint. Raises ServeError on pin mismatch — a
    swapped CA must be a loud, operator-visible event, not a silent
    downgrade.
    """
    import hashlib
    der = shomescale_ca.pem_decode(ca_pem, "CERTIFICATE")
    fp = hashlib.sha256(der).hexdigest()
    pin_file = os.path.join(state_dir, CA_PIN_FILE)
    if os.path.exists(pin_file):
        with open(pin_file) as f:
            pinned = json.load(f).get("ca_fingerprint")
        if pinned and pinned != fp:
            raise ServeError(
                "CA pin MISMATCH: installed CA changed (pinned %s…, got %s…). "
                "If the CA was intentionally re-initialized, delete %s and "
                "re-run `shomescale up`." % (pinned[:12], fp[:12], pin_file))
    else:
        shared.write_private_json(pin_file, {"ca_fingerprint": fp,
                                             "pinned_at": time.time()})
    path = os.path.join(state_dir, CA_CRT_FILE)
    with open(path, "w") as f:
        f.write(ca_pem)
    os.chmod(path, 0o644)
    return fp


def build_server_ssl_context(state_dir: str) -> ssl.SSLContext:
    key = os.path.join(state_dir, NODE_TLS_KEY_FILE)
    crt = os.path.join(state_dir, NODE_TLS_CRT_FILE)
    if not (os.path.exists(key) and os.path.exists(crt)):
        raise ServeError(
            "no node TLS material in %s — enroll with `shomescale up` "
            "(the CA issues the node cert automatically)" % state_dir)
    seed_b64, _ = load_or_create_node_tls_key(state_dir)
    import base64
    key_pem = shomescale_ca.pkcs8_ed25519_key_pem(base64.b64decode(seed_b64))
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(key_pem)
        key_pem_path = f.name
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key_pem_path)
    finally:
        os.unlink(key_pem_path)
    return ctx


# ---------------------------------------------------------------------------
# backend bind audit (S13 header-spoofing trap)
# ---------------------------------------------------------------------------

def wildcard_listeners_for(port: int) -> List[str]:
    """LISTEN sockets bound to 0.0.0.0/:: on ``port`` (via /proc)."""
    hits: List[str] = []
    for proto, wildcard in (("tcp", "00000000"), ("tcp6", "0" * 32)):
        path = "/proc/net/%s" % proto
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "0A":   # LISTEN
                        continue
                    local = parts[1]
                    addr, _, hexport = local.rpartition(":")
                    if addr.upper() == wildcard.upper() and \
                            int(hexport, 16) == port:
                        hits.append("%s:%s" % (proto, local))
        except OSError:
            continue  # platform without /proc: cannot audit
    return hits


def check_backend(local_port: int, allow_public: bool,
                  host: str = "127.0.0.1") -> None:
    """Fail startup unless the backend is reachable AND loopback-pinned."""
    try:
        with socket.create_connection((host, local_port), timeout=2.0):
            pass
    except OSError as e:
        raise ServeError(
            "backend not reachable at %s:%d (%s). `shomescale serve` "
            "proxies to a LOCAL service; start it first." % (host,
                                                             local_port, e)
        ) from e
    wild = wildcard_listeners_for(local_port)
    if wild and not allow_public:
        raise ServeError(
            "backend on port %d is listening on a WILDCARD address (%s). "
            "Anyone who can reach it directly bypasses TLS and forges "
            "identity headers — bind the backend to 127.0.0.1, or pass "
            "--allow-public-backend if you accept that." %
            (local_port, ", ".join(wild)))


# ---------------------------------------------------------------------------
# identity + policy
# ---------------------------------------------------------------------------

class PeerIdentity:
    __slots__ = ("name", "device_id", "tags", "owner", "proven")

    def __init__(self, name, device_id, tags, owner, proven):
        self.name = name
        self.device_id = device_id
        self.tags = list(tags or [])
        self.owner = owner or ""
        self.proven = bool(proven)


def build_identity_table(peers: List[dict],
                         server_pub: Optional[str]) -> Dict[str, PeerIdentity]:
    """tailnet-IP -> PeerIdentity, from a netmap + signed device records."""
    table: Dict[str, PeerIdentity] = {}
    for p in peers:
        ip = p.get("internal_ip")
        if not ip:
            continue
        rec = p.get("device_record") or {}
        proven = False
        if rec.get("sig") and server_pub and rec.get("device_pub"):
            # sig was produced via ServerSigningKey.sign("device-record", …)
            # — _verify_record mirrors that exact canonical payload. An
            # unverifiable record fails closed: proven=False -> the edge
            # treats the source as anonymous (no headers, refused).
            try:
                proven = _verify_record(rec, server_pub)
            except Exception:
                proven = False
        table[ip] = PeerIdentity(
            name=rec.get("name") or p.get("name", ""),
            device_id=rec.get("device_id") or p.get("device_id", ""),
            tags=rec.get("tags", []),
            owner=rec.get("owner", ""),
            proven=proven)
    return table


def _server_sig_msg(body: dict) -> bytes:
    # Mirror ServerSigningKey.sign(): canonical_bytes("device-record", payload)
    # lives in shomescale_identity; keep ONE implementation there.
    from shomescale_identity import canonical_bytes
    return canonical_bytes("device-record", body)


def _verify_record(rec: dict, server_pub_b64: str) -> bool:
    from shomescale_identity import ed25519_verify
    # EXACT payload set DeviceEngine._sign covers (binding fields only;
    # NOT uid/created_at churn) — keep in lockstep with shomescale_identity.
    body = {
        "device_id": rec.get("device_id", ""),
        "node_pub": rec.get("node_pub", ""),
        "device_pub": rec.get("device_pub", ""),
        "name": rec.get("name", ""),
        "tags": rec.get("tags", []),
        "owner": rec.get("owner", ""),
        "not_before": rec.get("not_before", 0),
        "not_after": rec.get("not_after", 0),
    }
    return ed25519_verify(server_pub_b64, _server_sig_msg(body),
                          rec.get("sig", ""))


class Decision:
    __slots__ = ("allowed", "reason", "detail")

    def __init__(self, allowed, reason, detail=""):
        self.allowed = allowed
        self.reason = reason
        self.detail = detail


class PolicyGate:
    """Edge authorization for Serve: policy v3, evaluated at the node.

    ``policy_provider()`` returns ``(policy_text, policy_hash, devices)``
    (coordinator fetch in production; injected in tests). ``dst_name`` is
    this node's policy-visible name. Decisions cache per
    (src_name, port, policy_hash) for DECISION_CACHE_TTL seconds.
    """

    def __init__(self, dst_name: str,
                 policy_provider: Callable[[], Tuple[str, str, List[dict]]]):
        self.dst_name = dst_name
        self.policy_provider = policy_provider
        self._engine: Optional[Any] = None
        self._engine_hash: Optional[str] = None
        self._cache: Dict[Tuple[str, int, str], Tuple[float, Decision]] = {}
        self._lock = threading.Lock()

    def _current_engine(self, policy_text: str, policy_hash: str,
                        devices: List[dict]):
        with self._lock:
            if self._engine is not None and self._engine_hash == policy_hash:
                return self._engine
        # compile_policy accepts raw policy TEXT (not only a path): the
        # edge gets its policy from the coordinator wire, not a local file.
        from shomescale_policy import compile_policy
        engine = compile_policy(policy_text, devices=list(devices))
        with self._lock:
            self._engine = engine
            self._engine_hash = policy_hash
        return engine

    def check(self, src: Optional[PeerIdentity], port: int) -> Decision:
        try:
            text, phash, devices = self.policy_provider()
        except Exception as e:
            return Decision(False, "policy_unavailable", str(e))
        src_name = src.name if (src and src.proven) else None
        key = (src_name or "", port, phash)
        now = time.time()
        with self._lock:
            hit = self._cache.get(key)
            if hit and hit[0] > now:
                return hit[1]
        try:
            engine = self._current_engine(text, phash, devices)
        except Exception as e:
            return Decision(False, "policy_invalid", str(e))
        got = engine.check(src_name, self.dst_name, port=port, proto="tcp")
        d = Decision(bool(got.allowed), got.reason, got.detail)
        with self._lock:
            if len(self._cache) > 4096:
                self._cache.clear()
            self._cache[key] = (now + DECISION_CACHE_TTL, d)
        return d


def identity_headers(src: Optional[PeerIdentity]) -> Dict[str, str]:
    """The ONLY headers we ever inject; empty for anonymous/unproven."""
    if src is None or not src.proven:
        return {}
    if src.tags:
        # Tagged device (S13): a device, not a user — tags ONLY.
        return {HDR_TAGS: ",".join(src.tags)}
    out = {}
    if src.owner or src.name:
        out[HDR_USER] = src.owner or src.name
    if src.device_id:
        out[HDR_DEVICE] = src.device_id
    return out


# ---------------------------------------------------------------------------
# serve.json
# ---------------------------------------------------------------------------

def validate_service(svc: dict) -> dict:
    name = svc.get("name")
    if not isinstance(name, str) or not name or len(name) > 63 or \
            any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-"
                for c in name):
        raise ServeError("service name %r invalid (lowercase/digits/dash)"
                         % (name,))
    for field in ("local_port", "tailnet_port"):
        p = svc.get(field)
        if not isinstance(p, int) or not 1 <= p <= 65535:
            raise ServeError("%s %r invalid" % (field, p))
    out = {
        "name": name,
        "local_port": svc["local_port"],
        "tailnet_port": svc["tailnet_port"],
        "policy_app": str(svc.get("policy_app") or name),
        "tags": [str(t) for t in svc.get("tags", [])],
    }
    return out


def load_serve_config(state_dir: str) -> dict:
    path = os.path.join(state_dir, SERVE_FILE)
    if not os.path.exists(path):
        return {"services": []}
    with open(path) as f:
        data = json.load(f)
    return {"services": [validate_service(s) for s in data.get("services",
                                                               [])]}


def save_serve_config(state_dir: str, cfg: dict) -> None:
    path = os.path.join(state_dir, SERVE_FILE)
    shared.write_private_json(path, {"services":
                                     [validate_service(s)
                                      for s in cfg.get("services", [])]})


def upsert_service(state_dir: str, svc: dict) -> dict:
    cfg = load_serve_config(state_dir)
    svc = validate_service(svc)
    cfg["services"] = [s for s in cfg["services"] if s["name"] != svc["name"]]
    cfg["services"].append(svc)
    save_serve_config(state_dir, cfg)
    return svc


# ---------------------------------------------------------------------------
# the proxy
# ---------------------------------------------------------------------------

class _ServeHandler(http.server.BaseHTTPRequestHandler):
    server_version = "shomescale-serve/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence per-request stderr spam
        pass

    # -- helpers -------------------------------------------------------------

    def _deny(self, code: int, error: str, reason: str, detail: str = ""):
        payload = json.dumps({"error": error, "reason": reason,
                              "detail": detail}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def _identity(self) -> Optional[PeerIdentity]:
        table = self.server.identity_table()  # type: ignore[attr-defined]
        return table.get(self.client_address[0])

    def _proxy(self):
        srv: ServeProxy = self.server  # type: ignore[assignment]
        # 1. Framing hygiene BEFORE any policy work: ambiguous requests
        #    are refused outright (anti-smuggling; card item 3/6).
        if "Transfer-Encoding" in self.headers:
            return self._deny(400, "bad_framing", "transfer_encoding_refused",
                              "proxy requires an exact Content-Length")
        cl_raw = self.headers.get("Content-Length")
        body: Optional[bytes] = None
        if cl_raw is not None:
            try:
                cl = int(cl_raw)
            except ValueError:
                return self._deny(400, "bad_framing", "content_length_invalid")
            if cl < 0:
                return self._deny(400, "bad_framing",
                                  "content_length_invalid")
            if cl > MAX_BODY:
                return self._deny(413, "body_too_large", "exceeds_1mib_cap",
                                  "limit=%d" % MAX_BODY)
            body = self.rfile.read(cl) if cl else b""
        # 2. Resolve identity from the proven WG-peer binding.
        src = self._identity()
        # 3. Edge ACL BEFORE any bytes reach the backend.
        decision = srv.gate.check(src, srv.spec["tailnet_port"])
        if not decision.allowed:
            return self._deny(403, "acl_denied", decision.reason,
                              decision.detail)
        # 4. Strip inbound Shomescale-* ALWAYS (then inject our own).
        forged = [k for k in self.headers
                  if k.lower().startswith(HEADER_PREFIX)]
        for k in forged:
            del self.headers[k]
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "connection")}
        headers.update(identity_headers(src))
        headers["Host"] = "%s:%d" % ("127.0.0.1", srv.spec["local_port"])
        headers["X-Forwarded-Proto"] = "https"
        headers["Connection"] = "close"
        # 5. Forward on loopback; never follow redirects.
        try:
            conn = http.client.HTTPConnection("127.0.0.1",
                                              srv.spec["local_port"],
                                              timeout=15)
            conn.request(self.command, self.path, body=body,
                         headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_BODY + 1)
            truncated = len(data) > MAX_BODY
            status, reason = resp.status, resp.reason
            resp_headers = [(k, v) for k, v in resp.getheaders()
                            if k.lower() not in _HOP_BY_HOP]
            conn.close()
        except (OSError, http.client.HTTPException) as e:
            return self._deny(502, "backend_unreachable", "proxy_error",
                              str(e))
        if truncated:
            return self._deny(502, "backend_response_too_large",
                              "response_exceeds_1mib_cap")
        self.send_response(status, reason)
        for k, v in resp_headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = \
        do_PATCH = _proxy


class ServeProxy:
    """One published service: TLS on tailnet_ip:tailnet_port -> 127.0.0.1:local_port."""

    def __init__(self, spec: dict, tailnet_ip: str, state_dir: str,
                 identity_table: Callable[[], Dict[str, PeerIdentity]],
                 gate: PolicyGate,
                 ssl_ctx: Optional[ssl.SSLContext] = None):
        self.spec = validate_service(spec)
        self.tailnet_ip = tailnet_ip
        self.state_dir = state_dir
        self._identity_table = identity_table
        self.gate = gate
        self.ssl_ctx = ssl_ctx or build_server_ssl_context(state_dir)
        self.httpd: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # bind policy: tailnet IP ONLY. Tests inject a fake tailnet IP that is
    # a loopback alias/127.0.0.x; 0.0.0.0 is structurally impossible here.
    def _assert_bind_allowed(self) -> None:
        if self.tailnet_ip in ("0.0.0.0", "::", ""):
            raise ServeError(
                "refusing to bind %r: Serve listens on the node's tailnet "
                "IP only (identity headers are forgeable off-tailnet)"
                % self.tailnet_ip)

    def start(self) -> None:
        self._assert_bind_allowed()
        httpd = http.server.ThreadingHTTPServer(
            (self.tailnet_ip, self.spec["tailnet_port"]), _ServeHandler,
            bind_and_activate=False)
        httpd.daemon_threads = True
        httpd.request_queue_size = 64
        httpd.server_bind()
        httpd.server_activate()
        httpd.socket = self.ssl_ctx.wrap_socket(httpd.socket,
                                                server_side=True)
        httpd.identity_table = self._identity_table  # type: ignore[attr-defined]
        httpd.spec = self.spec                       # type: ignore[attr-defined]
        httpd.gate = self.gate                       # type: ignore[attr-defined]
        self.httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever,
                                        name="shomescale-serve", daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        if self.httpd is None:
            raise ServeError("not started")
        return self.httpd.server_address[1]

    def stop(self, timeout: float = 5.0) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout)
            if self._thread.is_alive():
                raise ServeError("serve thread did not stop within %ss"
                                 % timeout)
        self.httpd = None
        self._thread = None


# ---------------------------------------------------------------------------
# coordinator glue (used by the CLI; injected/mocked in tests)
# ---------------------------------------------------------------------------

def make_coordinator_policy_provider(
        server_host: "Union[str, Callable[[], Tuple[str, int]]]",
        server_port: int, peer_auth: dict) -> Callable:
    """get_policy -> (text, hash, devices) with its own 5 s cache.

    ``server_host`` may be a callable returning ``(host, port)``: the
    daemon passes its FailoverManager resolver so policy fetches follow
    the ACTIVE coordinator after a failover, never the stale CLI-start
    address the gate was built with (R8-P1C). A plain str keeps the
    CLI/tests behaviour byte-for-byte.
    """
    cache: Dict[str, object] = {"at": 0.0}
    value: List = []

    def provider():
        from shomescale_auth import authed_request
        now = time.time()
        if value and now - cache["at"] < DECISION_CACHE_TTL:
            return value[0], value[1], value[2]
        host, port = (server_host() if callable(server_host)
                      else (server_host, server_port))
        resp = authed_request(host, port,
                              {"action": "get_policy"}, peer=peer_auth,
                              timeout=10)
        if resp.get("status") != "ok":
            raise ServeError("get_policy refused: %s" % resp.get("msg"))
        value[:] = [resp.get("policy_text", ""), resp.get("policy_hash", ""),
                    resp.get("devices", [])]
        cache["at"] = now
        return value[0], value[1], value[2]
    return provider


def load_identity_table_from_state(state_dir: str
                                   ) -> Callable[[], Dict[str, PeerIdentity]]:
    """Fresh table per request from the daemon's peer cache + config."""
    def provider():
        cfg = {}
        cfg_path = os.path.join(state_dir, "config.json")
        if os.path.exists(cfg_path):
            with open(cfg_path) as f:
                cfg = json.load(f)
        peers: List[dict] = []
        cache_path = os.path.join(state_dir, "peers_cache.json")
        if os.path.exists(cache_path):
            with open(cache_path) as f:
                peers = json.load(f).get("peers", [])
        return build_identity_table(peers, cfg.get("server_pub"))
    return provider


# ---------------------------------------------------------------------------
# cert lifecycle over the coordinator wire (client side; daemon-driven)
# ---------------------------------------------------------------------------

SERVE_STATUS_FILE = "serve_status.json"


def fetch_ca(state_dir: str, server_host: str, server_port: int,
             peer_auth: dict) -> Optional[str]:
    """Pull + install (TOFU-pin) the CA cert. Returns the fingerprint.

    None when the coordinator has no CA yet (ca_uninitialized): that is a
    normal pre-`ca init` state, not an error. A PIN MISMATCH is loud and
    fatal by design (install_ca_cert raises ServeError).
    """
    from shomescale_auth import authed_request
    resp = authed_request(server_host, server_port, {"action": "get_ca"},
                          peer=peer_auth, timeout=10)
    if resp.get("code") in ("ca_uninitialized", "ca_unavailable"):
        return None
    if resp.get("status") != "ok":
        raise ServeError("get_ca refused: %s" % resp.get("msg"))
    return install_ca_cert(state_dir, resp["ca_cert"])


def request_node_cert(state_dir: str, name: str, server_host: str,
                      server_port: int, peer_auth: dict) -> dict:
    """(Re)issue the node TLS cert via the authenticated ca_issue action.

    The subject name is chosen by the SERVER from the authenticated uuid;
    the local `name` is only used to pre-validate we hold the matching TLS
    keypair. Returns the issue response (cert_pem, not_before, not_after).
    """
    from shomescale_auth import authed_request
    _, tls_pub = load_or_create_node_tls_key(state_dir)
    resp = authed_request(server_host, server_port,
                          {"action": "ca_issue", "tls_pub": tls_pub},
                          peer=peer_auth, timeout=15)
    if resp.get("status") != "ok":
        raise ServeError("ca_issue refused: %s"
                         % (resp.get("msg") or resp.get("code")))
    install_node_cert(state_dir, resp["cert_pem"],
                      float(resp["not_before"]), float(resp["not_after"]))
    if resp.get("ca_cert"):
        install_ca_cert(state_dir, resp["ca_cert"])
    return resp


def renew_node_cert_if_needed(state_dir: str, server_host: str,
                              server_port: int, peer_auth: dict
                              ) -> Optional[dict]:
    """Renew at 2/3 lifetime (card item 1). No material/no cert -> None."""
    meta_path = os.path.join(state_dir, NODE_TLS_META_FILE)
    if not os.path.exists(meta_path):
        return None
    with open(meta_path) as f:
        meta = json.load(f)
    if not _needs_renewal(meta.get("not_before", 0),
                          meta.get("not_after", 0)):
        return None
    return request_node_cert(state_dir, "", server_host, server_port,
                             peer_auth)


def _needs_renewal(not_before: float, not_after: float) -> bool:
    """Renewal predicate: >= 2/3 of the cert lifetime elapsed."""
    return shomescale_ca.CertAuthority.needs_renewal(not_before, not_after)


def node_cert_status(state_dir: str) -> dict:
    """For `serve status`: installed cert window + renewal urgency."""
    meta_path = os.path.join(state_dir, NODE_TLS_META_FILE)
    if not os.path.exists(meta_path):
        return {"installed": False}
    with open(meta_path) as f:
        meta = json.load(f)
    import time as _t
    return {"installed": True,
            "not_before": meta.get("not_before"),
            "not_after": meta.get("not_after"),
            "expires_in_days": round(
                (meta.get("not_after", 0) - _t.time()) / 86400, 1),
            "renew_due": _needs_renewal(meta.get("not_before", 0),
                                        meta.get("not_after", 0))}


# ---------------------------------------------------------------------------
# ServeManager: keep live proxies in sync with serve.json (daemon-side)
# ---------------------------------------------------------------------------

class ServeManager:
    """Reconciles ServeProxy instances against serve.json on every tick.

    * bind address comes ONLY from ``tailnet_ip_provider`` — the daemon
      feeds it config['internal_ip'], i.e. the tailnet IP the coordinator
      allocated in the netmap. A LAN/wildcard bind is structurally
      impossible here (ServeProxy._assert_bind_allowed is the hard stop).
    * per-service failures are isolated: one bad backend never takes the
      manager down; the error lands in serve_status.json and the service
      is retried on the next tick.
    * identity/policy refresh per request via the injected providers.
    """

    def __init__(self, state_dir: str, tailnet_ip_provider: Callable[[], str],
                 policy_provider_factory: Callable[[Dict[str, Any]],
                                                   PolicyGate],
                 ssl_ctx_factory: Optional[
                     Callable[[], ssl.SSLContext]] = None):
        self.state_dir = state_dir
        self.tailnet_ip_provider = tailnet_ip_provider
        self._gate_factory = policy_provider_factory
        self._ssl_factory = (ssl_ctx_factory
                             if ssl_ctx_factory is not None
                             else lambda: build_server_ssl_context(state_dir))
        self._proxies: Dict[str, ServeProxy] = {}
        self._errors: Dict[str, str] = {}
        self._stamp: Optional[str] = None

    # -- reconciliation ------------------------------------------------------

    def _desired(self) -> Tuple[str, List[dict]]:
        raw = ""
        path = os.path.join(self.state_dir, SERVE_FILE)
        if os.path.exists(path):
            with open(path) as f:
                raw = f.read()
        try:
            services = load_serve_config(self.state_dir)["services"]
        except (ServeError, ValueError) as e:
            return "invalid:" + raw, [{"__invalid__": str(e)}]
        # Cert meta is part of the stamp: a renewal restarts listeners so
        # they serve the fresh chain.
        meta_path = os.path.join(self.state_dir, NODE_TLS_META_FILE)
        meta = ""
        if os.path.exists(meta_path):
            with open(meta_path) as f:
                meta = f.read()
        import hashlib
        return hashlib.sha256((raw + "\0" + meta).encode()).hexdigest(), \
            services

    def tick(self) -> None:
        stamp, desired = self._desired()
        if desired and "__invalid__" in (desired[0] if desired else {}):
            self._stamp = stamp
            self._errors = {"serve.json": desired[0]["__invalid__"]}
            self.stop_all()
            self._write_status(desired)
            return
        wanted = {s["name"]: s for s in desired}
        healthy = (stamp == self._stamp and not self._errors
                   and set(self._proxies) == set(wanted)
                   and all(p.httpd is not None
                           for p in self._proxies.values()))
        if healthy:
            self._write_status(desired)
            return
        self._stamp = stamp
        # Stop removed/renamed services.
        for name in list(self._proxies):
            if name not in wanted:
                try:
                    self._proxies.pop(name).stop()
                except ServeError as e:
                    self._errors[name] = "stop failed: %s" % e
        # Start (or RETRY failed/dead) services: a backend that comes up
        # after the config lands must be picked up on a later tick.
        for name, spec in wanted.items():
            proxy = self._proxies.get(name)
            if proxy is not None and proxy.httpd is not None:
                continue
            if proxy is not None:  # dead listener: drop and re-create
                self._proxies.pop(name)
            try:
                proxy = ServeProxy(spec, self.tailnet_ip_provider(),
                                   self.state_dir,
                                   load_identity_table_from_state(
                                       self.state_dir),
                                   self._gate_factory(spec),
                                   ssl_ctx=self._ssl_factory())
                proxy.start()
                self._proxies[name] = proxy
                self._errors.pop(name, None)
            except (ServeError, OSError, ssl.SSLError) as e:
                self._errors[name] = str(e)
        self._write_status(desired)

    # -- status ---------------------------------------------------------------

    def status(self) -> List[dict]:
        rows = []
        try:
            services = load_serve_config(self.state_dir)["services"]
        except (ServeError, ValueError):
            services = []
        for s in services:
            proxy = self._proxies.get(s["name"])
            running = proxy is not None and proxy.httpd is not None
            bound = ("%s:%d" % (proxy.tailnet_ip, proxy.port)
                     if proxy is not None and proxy.httpd is not None
                     else None)
            rows.append({
                "name": s["name"],
                "local_port": s["local_port"],
                "tailnet_port": s["tailnet_port"],
                "running": running,
                "bound": bound,
                "error": self._errors.get(s["name"]),
            })
        return rows

    def stop_all(self) -> None:
        for name, proxy in list(self._proxies.items()):
            try:
                proxy.stop()
            except ServeError as e:
                self._errors[name] = "stop failed: %s" % e
        self._proxies.clear()
        self._stamp = None

    def _write_status(self, desired: List[dict]) -> None:
        shared.write_private_json(
            os.path.join(self.state_dir, SERVE_STATUS_FILE),
            {"updated_at": time.time(), "services": self.status(),
             "cert": node_cert_status(self.state_dir)})
