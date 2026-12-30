"""shomescale admin console (P6): authenticated, audited, /api/v1-only.

Security model (see docs/dashboard-security.md):
  * Auth is ALWAYS required. There is no auth-disabled mode any more:
    every route except /login and the two static assets the login page
    needs (/login.js, /style.css) returns 401 (or 302 -> /login for
    browser navigations). Anonymous requests never see data.
  * The console is a pure /api/v1 CLIENT. The legacy private read
    endpoints (/api/status, /api/topology) are gone; the console proxies
    /api/v1/* in-process through shomescale_api.dispatch_request, so it
    rides the SAME router, scopes, redaction and audit chain as any API
    token. There is deliberately no private mutation path.
  * The console session principal holds every scope EXCEPT
    ``devices:keys`` — WireGuard pubkey material never enters the default
    console payload.
  * Host-header allowlist + rebinding defence on EVERY served path:
    a request whose Host is not the bind address (with the bind port) or
    an explicitly allowed name is rejected before routing — that is the
    DNS-rebinding defence (R3 §4.7, §8 R-d). Absolute-form request
    targets ("GET http://evil/") are rejected too, cookie-authenticated
    mutations must carry X-Shomescale-Console, and there is no CORS.
  * TLS: native TLS is provided when a cert/key pair is supplied, and a
    non-loopback bind WITHOUT TLS is refused at startup. Loopback HTTP
    is allowed for local use and reverse-proxy deployments (the proxy
    terminates TLS and forwards to loopback with the public Host in the
    allowlist).
  * All responses carry CSP / nosniff / anti-framing / no-store headers;
    every dynamic value renders via textContent (no innerHTML sink).
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import ssl
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import shared
import shomescale_api as api
import shomescale_auth as auth
import shomescale_audit as audit_mod

logger = logging.getLogger("shomescale-web")

DEFAULT_WEB_HOST = "127.0.0.1"
SESSION_TTL_SECONDS = 7 * 24 * 3600
COOKIE_NAME = "shomescale_session"

# P2-11: /login throttle. Reuses the coordination-side AuthRateLimiter
# pattern: sliding window of failures per source address; once over the
# limit the token is NOT compared at all and the client gets 429 until
# old failures expire.
LOGIN_MAX_FAILS = 10
LOGIN_WINDOW_SECONDS = 300

# Token accepted from the environment so operators need not put secrets in
# shell history / argv.
TOKEN_ENV_VAR = shared.WEB_TOKEN_ENV_VAR

# The console session principal: everything the operator actions in the
# console need, and NOT devices:keys (pubkey stays out of every payload
# that reaches a browser).
CONSOLE_SCOPES = frozenset(api.ALL_SCOPES) - {api.KEYS_SCOPE}

# Paths served WITHOUT auth (static login assets only — they contain no
# data, only markup).
PUBLIC_PATHS = frozenset({"/login", "/login.js", "/style.css"})

# CSRF belt for cookie-authenticated mutations: cross-origin fetch cannot
# set custom headers without a CORS preflight, and we never answer
# OPTIONS.
CONSOLE_HEADER = "X-Shomescale-Console"

SECURITY_HEADERS = {
    # No inline script/style: assets are separate files loaded from origin only.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


# ---------------------------------------------------------------------------
# Host allowlist / rebinding defence
# ---------------------------------------------------------------------------

def split_host_port(value):
    """Split a Host header into (hostname, port|None). Handles IPv6
    literals. Returns (None, None) on any malformed input."""
    if not value:
        return None, None
    h = value.strip()
    port = None
    if h.startswith("["):
        host, sep, rest = h.partition("]")
        if not sep:
            return None, None
        host = host[1:]
        rest = rest.lstrip(":")
        if rest:
            if not rest.isdigit():
                return None, None
            port = int(rest)
    else:
        # Only treat a ':' as a port separator when the rest is numeric;
        # a bare IPv6 host without brackets ('::1') contains colons.
        host, sep, rest = h.rpartition(":")
        if not sep or ":" in host:
            host = h                 # no port part, or bare IPv6 literal
        elif not rest.isdigit():
            host = h.rstrip(":")     # e.g. 'foo:bar' — treat whole as host
            if not host:
                return None, None
        else:
            port = int(rest)
    host = host.strip().lower().rstrip(".")
    if not host:
        return None, None
    return host, port


def is_loopback(host):
    """True for addresses that only accept local connections."""
    if host in ("127.0.0.1", "localhost", "::1") or host.startswith("127."):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_allowed_hosts(bind_host, extra=None):
    """Default allowlist: localhost, the bind address itself (when it is
    a concrete address), plus any operator-supplied names."""
    allowed = {"localhost"}
    if bind_host and bind_host not in ("0.0.0.0", "::", ""):
        allowed.add(bind_host.strip().lower().rstrip("."))
    for name in (extra or []):
        name = str(name).strip().lower().rstrip(".")
        if name:
            allowed.add(name)
    return allowed


def host_allowed(host_header, bound_host, bound_port, allowed_hosts):
    """Rebinding defence: accept ONLY Host values the operator declared.

    An allowlisted NAME matches on any port (a TLS-terminating proxy
    forwards Host: mesh.example.com while we listen on 8443). The BIND
    ADDRESS matches only with the bind port. Anything else — including
    an attacker domain rebounded to 127.0.0.1 — is rejected."""
    host, port = split_host_port(host_header)
    if host is None:
        return False
    bound = (bound_host or "").strip().lower().rstrip(".")
    if host == bound or (is_loopback(host) and is_loopback(bound)):
        # The bind ADDRESS only matches with the bind port.
        return port is None or port == bound_port
    if host in allowed_hosts:
        # A declared NAME matches on any port (reverse-proxy Host).
        return True
    return False


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def _session_mac(token, expiry):
    return hmac.new(token.encode(), str(expiry).encode(),
                    hashlib.sha256).hexdigest()


def make_session_cookie(token):
    expiry = int(time.time()) + SESSION_TTL_SECONDS
    return f"{expiry}.{_session_mac(token, expiry)}"


def session_cookie_valid(token, value):
    if not token or not value:
        return False
    try:
        expiry_s, mac = value.rsplit(".", 1)
        expiry = int(expiry_s)
    except (ValueError, AttributeError):
        return False
    if expiry < time.time():
        return False
    return hmac.compare_digest(mac, _session_mac(token, expiry))


def bearer_authorized(token, auth_header):
    if not token or not auth_header:
        return False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    # Compare as bytes: compare_digest rejects non-ASCII str inputs.
    return hmac.compare_digest(parts[1].encode("utf-8", "surrogateescape"),
                               token.encode())


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class ConsoleHandler(BaseHTTPRequestHandler):
    store = None
    token = None            # P6: ALWAYS set (make_server enforces)
    login_limiter = None    # AuthRateLimiter for /login (set by make_server)
    api_ctx = None          # shomescale_api.ApiContext (console proxy path)
    audit = None            # shomescale_audit.AuditLog or None (R2.7)
    allowed_hosts = frozenset({"localhost"})
    bound_port = 0
    tls_active = False
    protocol_version = "HTTP/1.1"
    server_version = "shomescale-console"

    # -- plumbing ----------------------------------------------------------

    def _security_headers(self):
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)

    def _send(self, code, body, content_type, extra_headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, code, data, extra_headers=None):
        self._send(code, json.dumps(data, indent=2), "application/json",
                   extra_headers)

    def _send_html(self, code, html, extra_headers=None):
        self._send(code, html, "text/html; charset=utf-8", extra_headers)

    def _send_401(self, www_authenticate='Bearer realm="shomescale-console"'):
        self._send_json(
            401, {"error": "Unauthorized"},
            {"WWW-Authenticate": www_authenticate},
        )

    def _cookie(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            c = SimpleCookie()
            c.load(raw)
            m = c.get(COOKIE_NAME)
            return m.value if m else None
        except Exception:
            return None

    def _authorized(self):
        # P6: auth is unconditional — self.token always exists (startup
        # refuses to build a tokenless console).
        if bearer_authorized(self.token, self.headers.get("Authorization")):
            return True
        if session_cookie_valid(self.token, self._cookie()):
            return True
        return self._live_api_key_bearer()

    def _live_api_key_bearer(self):
        """Gate-pass for a live API-key Bearer on /api/v1 routes ONLY.

        This merely lets the request reach the API router; privileges and
        scopes are decided by the API's own authenticate(). A dead/rotated
        key fails here (401 from the gate) exactly as it would 401 from
        the router."""
        path = urlsplit(self.path).path
        if self.api_ctx is None or not path.startswith(api.API_PREFIX):
            return False
        authz = (self.headers.get("Authorization") or "").strip()
        if not authz.lower().startswith("bearer "):
            return False
        token = authz[7:].strip()
        if not token.startswith(api.API_KEY_PREFIX):
            return False
        try:
            key_id, secret = self.api_ctx.tokens.parse_api_key(token)
            self.api_ctx.tokens.check(key_id, secret)
            return True
        except Exception:
            return False

    def _wants_html(self):
        accept = (self.headers.get("Accept") or "").lower()
        return self.command == "GET" and "text/html" in accept

    def _reject_host(self):
        """Host-header / rebinding defence run BEFORE routing. Returns
        True (response already sent) when the request must be refused."""
        target = self.path
        if target.startswith(("http://", "https://", "HTTP/")) or \
                target.startswith("//"):
            # Absolute-form request target: a rebinding/proxy artefact.
            self._send_json(400, {"error": "bad_request_target"})
            return True
        if not host_allowed(self.headers.get("Host"),
                            self.server.server_address[0],
                            self.bound_port, self.allowed_hosts):
            logger.warning("Console rejected Host %r from %s",
                           self.headers.get("Host"),
                           self.client_address[0] if self.client_address
                           else "?")
            self._send_json(400, {
                "error": "bad_host",
                "msg": "Host header not in the console allowlist "
                       "(DNS-rebinding defence)",
            })
            return True
        return False

    # -- routes ------------------------------------------------------------

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if self._reject_host():
            return
        if path == "/login":
            self._handle_login(parsed.query)
            return
        if path in ("/app.js",):
            # Console app bundle: auth required (it reveals the whole API
            # shape, so it is NOT a login asset).
            if not self._authorized():
                self._unauth(path)
                return
            self._send(200, CONSOLE_JS,
                       "application/javascript; charset=utf-8")
            return
        if path in PUBLIC_PATHS:
            # Static login assets — markup only, never data.
            if path == "/style.css":
                self._send(200, CONSOLE_CSS, "text/css; charset=utf-8")
            else:
                self._send(200, LOGIN_JS,
                           "application/javascript; charset=utf-8")
            return
        if not self._authorized():
            self._unauth(path)
            return
        if path == "/":
            self._send_html(200, CONSOLE_HTML)
        elif path == "/api/audit":
            self._handle_audit_events(parse_qs(parsed.query))
        elif path == "/api/audit/verify":
            self._handle_audit_verify()
        elif path.startswith(api.API_PREFIX):
            self._proxy_api()
        elif path in ("/api/status", "/api/topology"):
            # P6: the private read endpoints are retired. Gone means GONE:
            # a data-free 404 pointing at the sanctioned surface.
            self._send_json(404, {
                "error": "gone",
                "msg": "the legacy dashboard endpoints were removed; "
                       "use /api/v1/devices, /api/v1/policy, /api/v1/logs",
            })
        else:
            self._send_json(404, {"error": "Not found"})

    def do_HEAD(self):
        self.do_GET()

    # -- audit (R2.7, READ-ONLY) -------------------------------------------
    # GET-only by construction: the console's do_POST only proxies to the
    # scoped /api/v1 router; no audit mutation path exists here, and the
    # event bytes are served verbatim from the verified chain.

    def _handle_audit_events(self, query):
        if self.audit is None:
            self._send_json(404, {"error": "audit log not available"})
            return
        try:
            limit = int((query.get("limit") or ["200"])[0])
        except ValueError:
            limit = 200
        limit = max(1, min(limit, 1000))
        action = (query.get("action") or [None])[0]
        since = audit_mod.resolve_time((query.get("since") or [None])[0])
        until = audit_mod.resolve_time((query.get("until") or [None])[0])
        events = []
        for ev in self.audit.iter_events():
            if action and ev.get("action") != action:
                continue
            try:
                ts = audit_mod.iso_to_epoch(ev.get("ts", ""))
            except audit_mod.AuditError:
                ts = None
            if ts is not None and ((since is not None and ts < since)
                                   or (until is not None and ts > until)):
                continue
            events.append(ev)
        self._send_json(200, {"events": events[-limit:], "total": len(events)})

    def _handle_audit_verify(self):
        if self.audit is None:
            self._send_json(404, {"error": "audit log not available"})
            return
        res = self.audit.verify()
        self._send_json(200, res.to_dict())

    # -- P6 console proxy --------------------------------------------------

    def do_POST(self):
        parsed = urlsplit(self.path)
        if self._reject_host():
            return
        if not self._authorized():
            self._unauth(parsed.path)
            return
        if parsed.path.startswith(api.API_PREFIX):
            self._proxy_api()
        else:
            # No private mutation path exists — full stop.
            self._send_json(405, {
                "error": "method_not_allowed",
                "msg": "mutations live ONLY under /api/v1",
            })

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST

    def do_OPTIONS(self):
        # Never answer a CORS preflight: cross-origin console access is
        # dead by construction.
        if self._reject_host():
            return
        self._send_json(405, {"error": "method_not_allowed"})

    def _unauth(self, path):
        if self._wants_html():
            self._send(302, "", "text/plain", {"Location": "/login"})
        else:
            self._send_401()

    # -- /api/v1 in-process proxy ------------------------------------------

    def _proxy_api(self):
        if self.api_ctx is None:
            self._send_json(503, {"error": "api_unavailable",
                                  "msg": "no /api/v1 context on this "
                                         "server"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(400, {"error": "bad_content_length"})
            return
        if length > api.MAX_BODY_BYTES:
            self._send_json(413, {"error": "body_too_large"})
            return
        body = self.rfile.read(length) if length > 0 else b""

        split = urlsplit(self.path)
        headers = {k.lower(): v for k, v in self.headers.items()}
        req = api.Request(self.command, split.path,
                          parse_qs(split.query), headers, body)

        authz = headers.get("authorization", "")
        if authz.lower().startswith("bearer "):
            # Explicit Bearer (API key / sat1 token): the API's OWN
            # authentication path, no console privileges implied.
            principal = None
        else:
            # Cookie-session console caller.
            if self.command not in ("GET", "HEAD") and \
                    headers.get(CONSOLE_HEADER.lower()) != "1":
                self._send_json(403, {
                    "error": "missing_console_header",
                    "msg": f"cookie-authenticated mutations must carry "
                           f"{CONSOLE_HEADER}: 1 (CSRF defence)",
                })
                return
            principal = {"type": "console", "id": "web-session",
                         "name": "dashboard token",
                         "scopes": set(CONSOLE_SCOPES)}
        addr = self.client_address or ("?", 0)
        try:
            status, payload = api.dispatch_request(req, self.api_ctx,
                                                   addr,
                                                   principal=principal)
        except Exception:
            logger.exception("console proxy dispatch failure")
            self._send_json(500, {"error": "internal_error"})
            return
        self._send_json(status, payload)

    # -- login ---------------------------------------------------------------

    def _handle_login(self, query):
        """Exchange the dashboard token for an HttpOnly session cookie.

        Without a token query, renders the login page (static markup).
        With one: wrong token => 401 and no cookie; throttled source =>
        429 without EVER comparing the token.

        P2-11: failed logins are throttled per source address
        (LOGIN_MAX_FAILS per sliding LOGIN_WINDOW_SECONDS window). Behind
        a reverse proxy every client shares the proxy's source address -
        ALSO enable proxy-side rate limiting (docs/dashboard-security.md
        §2).
        """
        supplied = (parse_qs(query).get("token") or [""])[0]
        if not supplied:
            self._send_html(200, LOGIN_HTML)
            return
        source = self.client_address[0] if self.client_address else "?"
        limiter = self.login_limiter
        if limiter is not None:
            try:
                limiter.check(source)
            except auth.AuthError:
                logger.warning("Console /login throttled for %s", source)
                self._send_json(429, {"error": "Too many failed logins"},
                                {"Retry-After": str(LOGIN_WINDOW_SECONDS)})
                return
        if not secrets.compare_digest(
                supplied.encode("utf-8", "surrogateescape"),
                self.token.encode()):
            if limiter is not None:
                limiter.fail(source)
            self._send_401()
            return
        if limiter is not None:
            # F-3 invariant: a success DECAYS (prunes only out-of-window
            # stamps), never clears — a legit admin behind a shared NAT
            # must not launder an attacker's in-window guessing history.
            limiter.decay(source)
        cookie = (
            f"{COOKIE_NAME}={make_session_cookie(self.token)}; "
            "Path=/; HttpOnly; SameSite=Strict; Max-Age="
            + str(SESSION_TTL_SECONDS)
        )
        if self.tls_active:
            cookie += "; Secure"
        self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})

    def log_message(self, fmt, *args):
        pass


# ---------------------------------------------------------------------------
# Console UI — static constants. NEVER interpolate peer data into HTML:
# every dynamic value renders through textContent in app.js.
# ---------------------------------------------------------------------------

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>shomescale console — sign in</title>
<link rel="stylesheet" href="/style.css">
<script src="/login.js" defer></script>
</head><body>
<div class="header"><h1>shomescale</h1><p>Admin console</p></div>
<div class="login-card">
<label for="tok">Console token</label>
<input id="tok" type="password" autocomplete="current-password">
<button id="go" type="button">Sign in</button>
<p id="msg" class="muted" role="status"></p>
</div>
<div class="footer">shomescale &middot; authenticated control plane</div>
</body></html>"""

LOGIN_JS = """"use strict";
function post(){var t=document.getElementById('tok').value;var m=document.getElementById('msg');
fetch('/login?token='+encodeURIComponent(t),{credentials:'same-origin'}).then(function(r){
if(r.ok){location.href='/';return}return r.json().catch(function(){return {}}).then(function(d){
m.textContent=(r.status===429?'Too many failed attempts — wait.':'Bad token.');});
}).catch(function(){m.textContent='Network error.'})}
document.getElementById('go').addEventListener('click',post);
document.getElementById('tok').addEventListener('keydown',function(e){if(e.key==='Enter')post()});
"""

CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>shomescale console</title>
<link rel="stylesheet" href="/style.css">
<script src="/app.js" defer></script>
</head><body>
<div class="header"><h1>shomescale console</h1><p id="sub">control plane &middot; /api/v1</p></div>
<div class="tabs">
<button class="tab-btn active" data-tab="devices" type="button">Devices</button>
<button class="tab-btn" data-tab="diag" type="button">Diagnostics</button>
<button class="tab-btn" data-tab="dns" type="button">DNS</button>
<button class="tab-btn" data-tab="policy" type="button">Policy</button>
<button class="tab-btn" data-tab="audit" type="button">Audit</button>
<button class="tab-btn" data-tab="tokens" type="button">Tokens</button>
</div>
<div id="msgbar" class="msgbar hidden"></div>
<div id="tab-devices" class="tab-panel active">
<div class="stats">
<div class="stat-card total"><div class="label">Total Peers</div><div class="value" id="totalPeers">&mdash;</div></div>
<div class="stat-card online"><div class="label">Online</div><div class="value" id="onlinePeers">&mdash;</div></div>
<div class="stat-card offline"><div class="label">Offline</div><div class="value" id="offlinePeers">&mdash;</div></div>
<div class="stat-card uptime"><div class="label">Uptime</div><div class="value" id="uptime">&mdash;</div></div>
</div>
<div class="toolbar">
<input id="devQ" type="search" placeholder="filter name / id / ip">
<select id="devOnline"><option value="">online: any</option><option value="true">online</option><option value="false">offline</option></select>
<select id="devRevoked"><option value="">state: any</option><option value="false">active</option><option value="true">removed</option></select>
<button id="devFilter" type="button">Apply</button>
<span id="devPage" class="muted"></span>
<button id="devPrev" type="button">&laquo; prev</button>
<button id="devNext" type="button">next &raquo;</button>
</div>
<table><thead><tr><th>Status</th><th>Name</th><th>UUID</th><th>IP</th><th>Endpoint</th><th>Tags</th><th>Last seen</th><th>Actions</th></tr></thead><tbody id="peerTable"></tbody></table>
</div>
<div id="tab-diag" class="tab-panel" role="region" aria-label="Relay diagnostics">
<h2>Why is this pair relayed?</h2>
<p class="muted" id="diagHelp">Self-reported telemetry from each device (connection-ladder tier + evidence, NAT/netcheck summary). Diagnostics only: the control plane never uses these values for path selection, and a client may misreport its NAT &mdash; check the last-update ages. Old clients that report nothing show <em>unknown</em>. <span id="diagCount" class="muted"></span></p>
<table aria-describedby="diagHelp"><caption class="diag-caption">Per-device relay overview &mdash; relayed and blocked devices are listed first</caption>
<thead><tr><th scope="col">Device</th><th scope="col">Status</th><th scope="col">Worst tier</th><th scope="col">Relayed / reported peers</th><th scope="col">NAT type</th><th scope="col">Telemetry</th><th scope="col">Paths updated</th><th scope="col">Netcheck updated</th><th scope="col">Actions</th></tr></thead><tbody id="diagTable"></tbody></table>
<div id="diagDetail" class="diag-detail hidden" aria-live="polite" role="status"></div>
</div>
<div id="tab-dns" class="tab-panel">
<h2>Global DNS policy</h2>
<textarea id="dnsDoc" rows="10" spellcheck="false"></textarea>
<div class="toolbar"><button id="dnsSave" type="button">Save (PUT /api/v1/dns)</button></div>
</div>
<div id="tab-policy" class="tab-panel">
<h2>Policy document</h2>
<textarea id="polDoc" rows="14" spellcheck="false"></textarea>
<div class="toolbar"><button id="polSave" type="button">Save (PUT /api/v1/policy)</button></div>
<h2>History &mdash; revert restores the stored bytes byte-exactly</h2>
<table><thead><tr><th>Version</th><th>Saved</th><th>Cause</th><th>Actor</th><th>Bytes</th><th></th></tr></thead><tbody id="polHistory"></tbody></table>
</div>
<div id="tab-audit" class="tab-panel">
<div class="toolbar">
<input id="logAction" type="search" placeholder="filter action, e.g. policy.put">
<button id="logFilter" type="button">Apply</button>
<button id="logVerify" type="button">Verify chain</button>
<button id="logOlder" type="button">Older &raquo;</button>
</div>
<table><thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th></th></tr></thead><tbody id="logTable"></tbody></table>
</div>
<div id="tab-tokens" class="tab-panel">
<h2>API tokens</h2>
<table><thead><tr><th>Name</th><th>ID</th><th>Scopes</th><th>Status</th><th>Expires</th><th>Actions</th></tr></thead><tbody id="tokTable"></tbody></table>
<h2>Create token</h2>
<div class="toolbar">
<input id="tokName" placeholder="name">
<input id="tokDays" type="number" value="30" min="1" max="90" style="width:5rem">
<button id="tokCreate" type="button">Create</button>
</div>
<div id="tokScopes" class="acl-members"></div>
<pre id="tokSecret" class="mono-sm hidden"></pre>
</div>
<div class="footer">shomescale console &middot; every mutation lands in the audit chain</div>
</body></html>"""

CONSOLE_CSS = """:root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--green:#238636;--red:#da3633;--accent:#58a6ff;--gold:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:var(--bg);color:var(--text);padding:20px}
.hidden{display:none}
.header{text-align:center;padding:20px 0 6px}
.header h1{font-size:2em;color:var(--accent);margin-bottom:4px}
.header p{color:var(--muted)}
.login-card{max-width:340px;margin:40px auto;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px;display:flex;flex-direction:column;gap:10px}
.login-card input{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px}
.stats{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin:16px 0}
.stat-card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px 24px;text-align:center;min-width:130px}
.stat-card .value{font-size:1.7em;font-weight:bold;margin:2px 0}
.stat-card .label{color:var(--muted);font-size:.85em}
.stat-card.online .value{color:var(--green)}
.stat-card.offline .value{color:var(--red)}
.stat-card.total .value{color:var(--accent)}
.stat-card.uptime .value{color:var(--muted);font-size:1.2em}
table{width:100%;border-collapse:collapse;margin-top:10px;background:var(--card);border-radius:12px;overflow:hidden}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{background:#1c2128;color:var(--muted);font-weight:600;font-size:.85em;text-transform:uppercase}
tr:hover{background:#1c2128}
.status-dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.status-dot.online{background:var(--green)}
.status-dot.offline{background:var(--red)}
.status-dot.revoked{background:var(--gold)}
.mono{font-family:'SF Mono',Consolas,monospace;font-size:.9em}
.mono-sm{font-family:'SF Mono',Consolas,monospace;font-size:.85em}
.mono-xs{font-family:'SF Mono',Consolas,monospace;font-size:.75em;color:#8b949e}
.ago{color:var(--muted);font-size:.85em}
.muted{color:var(--muted)}
.footer{text-align:center;margin-top:20px;color:var(--muted);font-size:.8em}
.tabs{display:flex;gap:4px;justify-content:center;margin:10px 0}
.tab-btn{background:var(--card);color:var(--muted);border:1px solid var(--border);border-radius:8px;padding:8px 20px;cursor:pointer;font-size:.95em}
.tab-btn.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.tab-panel{display:none}
.tab-panel.active{display:block}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0}
.toolbar input,.toolbar select{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:6px 8px}
button{background:var(--card);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:6px 12px;cursor:pointer}
button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
button.danger{background:var(--red);color:#fff;border-color:var(--red)}
textarea{width:100%;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px;font-family:'SF Mono',Consolas,monospace;font-size:.9em}
h2{font-size:1.05em;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin:18px 0 6px}
.msgbar{background:var(--card);border:1px solid var(--border);border-left:4px solid var(--accent);border-radius:8px;padding:10px 14px;margin:8px 0}
.msgbar.err{border-left-color:var(--red)}
.msgbar.ok{border-left-color:var(--green)}
.acl-members{display:flex;flex-wrap:wrap;gap:4px;margin:6px 0}
.acl-chip{background:var(--border);border-radius:6px;padding:2px 8px;font-size:12px;color:var(--accent)}
.acl-chip.sel{background:#1f6feb;color:#fff}
.badge{border-radius:6px;padding:2px 8px;font-size:12px}
.badge.valid{color:var(--green);border:1px solid var(--green)}
.badge.revoked,.badge.expired{color:var(--red);border:1px solid var(--red)}
.badge.tier-direct{color:var(--green);border:1px solid var(--green)}
.badge.tier-relay{color:var(--gold);border:1px solid var(--gold)}
.badge.tier-blocked{color:var(--red);border:1px solid var(--red)}
.badge.tier-unknown{color:var(--muted);border:1px solid var(--border)}
.diag-detail{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 16px;margin-top:14px}
.diag-detail ul{margin-left:18px}
.diag-detail table{margin-top:8px}
.diag-caption{caption-side:top;text-align:left;padding:6px 2px;color:var(--muted);font-size:.85em}
.diag-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:4px 22px;margin-top:6px}
.diag-kv{display:flex;justify-content:space-between;gap:10px;border-bottom:1px dashed var(--border);padding:3px 0;font-size:.9em}
"""

# NOTE: this file is served with CSP `script-src 'self'` and must never use
# innerHTML (or any other HTML sink). All dynamic values go through
# textContent / setAttribute so peer-controlled strings cannot execute.
CONSOLE_JS = """"use strict";
var PAGE=50, devOffset=0, logCursor=null;
function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e}
function ago(t){if(!t)return'--';var d=Math.round(Date.now()/1000-t);if(d<5)return'just now';if(d<60)return d+'s ago';if(d<3600)return Math.floor(d/60)+'m ago';return Math.floor(d/3600)+'h ago'}
function fmtU(s){if(!s||s<0)return'--';var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);if(d>0)return d+'d '+h+'h '+m+'m';if(h>0)return h+'h '+m+'m';return m+'m'}
function ts(t){return new Date(t*1000).toLocaleString()}
function msg(text,kind){var b=document.getElementById('msgbar');b.textContent=text;b.className='msgbar'+(kind?' '+kind:'');setTimeout(function(){b.classList.add('hidden')},6000)}
function api(method,path,body){var opt={method:method,credentials:'same-origin',headers:{}};
if(method!=='GET'&&method!=='HEAD'){opt.headers['Content-Type']='application/json';opt.headers['X-Shomescale-Console']='1';opt.body=JSON.stringify(body===undefined?{}:body)}
return fetch(path,opt).then(function(r){if(r.status===401){location.href='/login';throw new Error('unauthorized')}
return r.json().catch(function(){return {}}).then(function(d){if(!r.ok)throw new Error(d.error?('HTTP '+r.status+' '+d.error):('HTTP '+r.status));return d})})}
function showTab(n){document.querySelectorAll('.tab-panel').forEach(function(e){e.classList.remove('active')});
document.querySelectorAll('.tab-btn').forEach(function(e){e.classList.remove('active')});
var panel=document.getElementById('tab-'+n);if(panel)panel.classList.add('active');
var btn=document.querySelector('.tab-btn[data-tab="'+n+'"]');if(btn)btn.classList.add('active');
if(n==='devices'){loadDevices();loadMetrics()}if(n==='diag')loadDiag();if(n==='dns')loadDns();if(n==='policy'){loadPolicy();loadHistory()}
if(n==='audit')loadLogs(true);if(n==='tokens'){loadTokens();loadScopes()}}
// ---- overview ----
function loadMetrics(){api('GET','/api/v1/metrics').then(function(m){var p=m.peers||{};
document.getElementById('totalPeers').textContent=p.total==='undefined'?'--':p.total;
document.getElementById('onlinePeers').textContent=p.online==='undefined'?'--':p.online;
document.getElementById('offlinePeers').textContent=(p.total||0)-(p.online||0);
document.getElementById('uptime').textContent=fmtU(m.uptime_seconds)}).catch(function(){})}
// ---- devices ----
function deviceRow(d){var tr=document.createElement('tr');
var tdS=document.createElement('td');var cls=d.revoked?'revoked':(d.online?'online':'offline');
tdS.appendChild(el('span','status-dot '+cls));tdS.appendChild(document.createTextNode(d.revoked?'Removed':(d.online?'Online':'Offline')));tr.appendChild(tdS);
tr.appendChild(el('td',null,d.name||''));
tr.appendChild(el('td','mono-xs',String(d.id||'').substring(0,8)));
tr.appendChild(el('td','mono',d.internal_ip||''));
tr.appendChild(el('td','mono-sm',d.endpoint||'N/A'));
tr.appendChild(el('td',null,(d.tags||[]).join(', ')));
tr.appendChild(el('td','ago',ago(d.last_seen)));
var tdA=document.createElement('td');
function act(label,cls,fn){var b=el('button',cls,label);b.addEventListener('click',fn);tdA.appendChild(b);tdA.appendChild(document.createTextNode(' '))}
act('Rename','',function(){var n=window.prompt('Machine name for '+(d.name||d.id),d.name||'');if(n)api('PATCH','/api/v1/devices/'+encodeURIComponent(d.id),{name:n}).then(function(){msg('renamed','ok');loadDevices()}).catch(function(e){msg(e.message,'err')})});
act('Approve','primary',function(){api('POST','/api/v1/devices/'+encodeURIComponent(d.id)+'/approve',{}).then(function(r){msg('approved routes: '+(r.approved_routes.join(', ')||'none pending')+(r.unrevoked?' (un-revoked)':''),'ok');loadDevices()}).catch(function(e){msg(e.message,'err')})});
act('Remove','danger',function(){if(window.confirm('Remove device '+(d.name||d.id)+'? This revokes it on the mesh.'))api('DELETE','/api/v1/devices/'+encodeURIComponent(d.id),{}).then(function(){msg('device removed (revoked)','ok');loadDevices()}).catch(function(e){msg(e.message,'err')})});
tr.appendChild(tdA);return tr}
function loadDevices(){var qs='/api/v1/devices?limit='+PAGE+'&offset='+devOffset;
var q=document.getElementById('devQ').value;if(q)qs+='&q='+encodeURIComponent(q);
var o=document.getElementById('devOnline').value;if(o)qs+='&online='+o;
var rv=document.getElementById('devRevoked').value;if(rv)qs+='&revoked='+rv;
api('GET',qs).then(function(d){var tb=document.getElementById('peerTable');tb.textContent='';
(d.devices||[]).forEach(function(p){tb.appendChild(deviceRow(p))});
var pages=Math.max(1,Math.ceil((d.total||0)/PAGE)),cur=Math.floor(devOffset/PAGE)+1;
document.getElementById('devPage').textContent='page '+cur+' / '+pages+' ('+d.total+' devices)'}).catch(function(e){msg(e.message,'err')})}
// ---- diagnostics: R7-T3 "why is this pair relayed?" ---------------------
function dash(v){return(v===null||v===undefined||v==='')?'unknown':String(v)}
function yn(v){return v===true?'yes':(v===false?'no':'unknown')}
function ageText(a){if(a===null||a===undefined)return'never reported';return ago(Math.round(Date.now()/1000-a))}
function numText(v,suffix){return(v===null||v===undefined)?'unknown':String(typeof v==='number'?Math.round(v):v)+(suffix||'')}
function tierBadge(parent,state){var cls='tier-unknown';
if(state==='DIRECT_LAN'||state==='DIRECT_WAN')cls='tier-direct';
else if(state==='PEER_RELAY'||state==='DERP_RELAY')cls='tier-relay';
else if(state==='BLOCKED')cls='tier-blocked';
parent.appendChild(el('span','badge '+cls,dash(state)))}
function loadDiag(){api('GET','/api/v1/diagnostics').then(function(d){var tb=document.getElementById('diagTable');tb.textContent='';
(d.devices||[]).forEach(function(r){tb.appendChild(diagRow(r))});
document.getElementById('diagCount').textContent='('+(d.total||0)+' devices)'}).catch(function(e){msg(e.message,'err')})}
function diagRow(r){var tr=document.createElement('tr');
var tdN=document.createElement('td');tdN.appendChild(el('strong',null,r.name||r.id));
tdN.appendChild(el('div','mono-xs',String(r.id||'').substring(0,8)));tr.appendChild(tdN);
tr.appendChild(el('td',null,r.revoked?'Removed':(r.online?'Online':'Offline')));
var tdT=document.createElement('td');tierBadge(tdT,r.verdict);tr.appendChild(tdT);
tr.appendChild(el('td',null,(r.peers_relayed||0)+' / '+(r.peers_reported||0)+(r.peers_unknown?' (+'+r.peers_unknown+' unknown)':'')));
tr.appendChild(el('td',null,dash(r.nat_type)));
tr.appendChild(el('td',null,dash(r.telemetry)));
var ages=r.ages||{};
tr.appendChild(el('td','ago',ageText(ages.paths)));
tr.appendChild(el('td','ago',ageText(ages.netcheck)));
var tdA=document.createElement('td');var b=el('button',null,'Why?');
b.setAttribute('aria-label','Show relay diagnostics for '+(r.name||r.id));
b.addEventListener('click',function(){showDiagDetail(r.id)});tdA.appendChild(b);tr.appendChild(tdA);return tr}
function showDiagDetail(id){var host=document.getElementById('diagDetail');
host.classList.remove('hidden');host.textContent='';
host.appendChild(el('p','muted','Loading diagnostics…'));
api('GET','/api/v1/devices/'+encodeURIComponent(id)+'/diagnostics').then(function(d){
host.textContent='';renderDiagDetail(d,host)}).catch(function(e){host.textContent='';msg(e.message,'err')})}
function renderDiagDetail(d,host){
host.appendChild(el('h2',null,'Diagnostics — '+(d.name||d.id||'')));
var summary=el('p');
var vb=el('span','badge tier-'+dash(d.verdict),dash(d.verdict));
summary.appendChild(document.createTextNode('Overall: '));summary.appendChild(vb);
summary.appendChild(document.createTextNode(' · telemetry '+dash(d.telemetry)+' · paths updated '+
ageText((d.ages||{}).paths)+' · netcheck updated '+ageText((d.ages||{}).netcheck)+
' · last seen '+ageText((d.ages||{}).last_seen)));
host.appendChild(summary);
if(d.telemetry==='absent')host.appendChild(el('p','muted','This device reports no telemetry yet (old client?). The control plane cannot answer "why relayed" — nothing to show but unknowns.'));
var peers=d.peers||[];
if(peers.length){var t=el('table');t.appendChild(el('caption','diag-caption','Peer ladder tiers self-reported by this device'));
var thead=el('thead');var htr=el('tr');
['Peer','Tier','Aiming at','Aim endpoint','Last endpoint','Fails','Cooldown','Why'].forEach(function(h){
var th=el('th',null,h);th.setAttribute('scope','col');htr.appendChild(th)});
thead.appendChild(htr);t.appendChild(thead);
var tb=el('tbody');
peers.forEach(function(p){var tr=el('tr');
tr.appendChild(el('td',null,dash(p.peer)));
var tdT=el('td');tierBadge(tdT,p.state);tr.appendChild(tdT);
tr.appendChild(el('td',null,dash(p.aim)));
tr.appendChild(el('td','mono-sm',dash(p.aim_endpoint)));
tr.appendChild(el('td','mono-sm',dash(p.endpoint)));
tr.appendChild(el('td',null,numText(p.fails)));
tr.appendChild(el('td',null,numText(p.cooldown,'s')));
var tdW=el('td');var rs=p.reasons||[];
if(!rs.length){tdW.appendChild(document.createTextNode('Direct path healthy'))}
else{var ul=el('ul');rs.forEach(function(tx){ul.appendChild(el('li',null,tx))});tdW.appendChild(ul)}
tr.appendChild(tdW);tb.appendChild(tr)});
t.appendChild(tb);host.appendChild(t)}
host.appendChild(el('h2',null,'NAT / netcheck self-report'));
var n=d.nat||{};var g=el('div','diag-grid');
function kv(label,value){var cell=el('div','diag-kv');
cell.appendChild(el('span','muted',label));cell.appendChild(el('span',null,value));g.appendChild(cell)}
kv('NAT type',dash(n.nat_type));kv('Mapping varies by destination',yn(n.mapping_varies_by_dest));
kv('Hairpin (loopback)',yn(n.hairpin));kv('Port mapping',dash(n.port_mapping));
kv('UDP reachable',yn(n.udp));kv('UDP blocked',yn(n.udp_blocked));
kv('IPv6 supported',yn(n.ipv6_supported));kv('IPv4 address seen',dash(n.ipv4));kv('IPv6 address seen',dash(n.ipv6));
host.appendChild(g);
if(d.observed_endpoint)host.appendChild(el('p','muted','Control-plane observer saw endpoint '+d.observed_endpoint+' ('+ageText((d.ages||{}).observed)+')'))}
// ---- dns ----
function loadDns(){api('GET','/api/v1/dns').then(function(d){document.getElementById('dnsDoc').value=JSON.stringify(d,null,2)}).catch(function(e){msg(e.message,'err')})}
function saveDns(){var doc;try{doc=JSON.parse(document.getElementById('dnsDoc').value)}catch(e){msg('invalid JSON','err');return}
api('PUT','/api/v1/dns',{nameservers:doc.nameservers,search_paths:doc.search_paths}).then(function(){msg('DNS policy saved','ok')}).catch(function(e){msg(e.message,'err')})}
// ---- policy ----
function loadPolicy(){api('GET','/api/v1/policy').then(function(d){document.getElementById('polDoc').value=JSON.stringify(d.document,null,2);document.getElementById('polDoc').dataset.epoch=d.epoch}).catch(function(e){msg(e.message,'err')})}
function savePolicy(){var doc;try{doc=JSON.parse(document.getElementById('polDoc').value)}catch(e){msg('invalid JSON','err');return}
api('PUT','/api/v1/policy',doc).then(function(r){msg('policy saved; superseded '+(r.superseded_version||'(genesis)'),'ok');loadHistory()}).catch(function(e){msg(e.message,'err')})}
function revertTo(vid){if(!window.confirm('Revert policy to '+vid+'? The current document is kept in history first.'))return;
api('POST','/api/v1/policy/revert',{version:vid}).then(function(r){msg('reverted to '+r.reverted_to+' (sha '+String(r.sha256).substring(0,12)+')','ok');loadPolicy();loadHistory()}).catch(function(e){msg(e.message,'err')})}
function loadHistory(){api('GET','/api/v1/policy/history?limit=50').then(function(d){var tb=document.getElementById('polHistory');tb.textContent='';
(d.versions||[]).forEach(function(v){var tr=document.createElement('tr');
tr.appendChild(el('td','mono-xs',v.id));tr.appendChild(el('td','ago',ts(v.saved_at)));
tr.appendChild(el('td',null,v.cause));tr.appendChild(el('td',null,v.actor||''));
tr.appendChild(el('td',null,v.size+' B'));
var td=document.createElement('td');var b=el('button','primary','Revert');b.addEventListener('click',function(){revertTo(v.id)});td.appendChild(b);tr.appendChild(td);
tb.appendChild(tr)})}).catch(function(e){msg(e.message,'err')})}
// ---- audit ----
function loadLogs(reset){if(reset)logCursor=null;
var qs='/api/v1/logs?limit=50';if(logCursor)qs+='&before_seq='+logCursor;
var a=document.getElementById('logAction').value;if(a)qs+='&action='+encodeURIComponent(a);
api('GET',qs).then(function(d){var tb=document.getElementById('logTable');tb.textContent='';
(d.events||[]).forEach(function(ev){var tr=document.createElement('tr');
tr.appendChild(el('td',null,ev.seq));tr.appendChild(el('td','ago',ts(ev.ts)));
var actor=(ev.actor&&ev.actor.name)||(ev.actor&&ev.actor.id)||'';tr.appendChild(el('td',null,actor));
tr.appendChild(el('td','mono-xs',ev.action));tr.appendChild(el('td','mono-xs',ev.target));
tr.appendChild(el('td',null,ev.result));
var td=document.createElement('td');
var sv=ev.detail&&ev.detail.audit_detail&&ev.detail.audit_detail.superseded_version;
if(sv){var b=el('button','','Undo to here');b.addEventListener('click',function(){revertTo(sv)});td.appendChild(b)}
tr.appendChild(td);tb.appendChild(tr)});
logCursor=d.next_before_seq;
document.getElementById('logOlder').disabled=!logCursor}).catch(function(e){msg(e.message,'err')})}
// ---- tokens ----
var ALL_SCOPES=['devices:read','devices:write','devices:keys','dns:read','dns:write','policy:read','policy:write','logs:read','logs:write','metrics:read','metrics:write'];
function loadScopes(){var box=document.getElementById('tokScopes');if(box.childNodes.length)return;
ALL_SCOPES.forEach(function(s){var c=el('span','acl-chip',s);c.addEventListener('click',function(){c.classList.toggle('sel')});box.appendChild(c)})}
function loadTokens(){api('GET','/api/v1/tokens').then(function(d){var tb=document.getElementById('tokTable');tb.textContent='';
(d.tokens||[]).forEach(function(t){var tr=document.createElement('tr');
tr.appendChild(el('td',null,t.name||''));tr.appendChild(el('td','mono-xs',t.id));
tr.appendChild(el('td','mono-xs',(t.scopes||[]).join(' ')));
tr.appendChild(el('td','badge '+(t.status==='valid'?'valid':'revoked'),t.status));
tr.appendChild(el('td','ago',t.expires_at?ts(t.expires_at):''));
var td=document.createElement('td');
function act(label,cls,fn){var b=el('button',cls,label);b.addEventListener('click',fn);td.appendChild(b);td.appendChild(document.createTextNode(' '))}
if(t.status==='valid'){
act('Rotate','primary',function(){api('POST','/api/v1/tokens/'+encodeURIComponent(t.id)+'/rotate',{}).then(function(r){var pre=document.getElementById('tokSecret');pre.textContent='NEW KEY (shown once): '+r.api_key;pre.classList.remove('hidden');loadTokens()}).catch(function(e){msg(e.message,'err')})});
act('Revoke','danger',function(){api('POST','/api/v1/tokens/'+encodeURIComponent(t.id)+'/revoke',{}).then(function(){msg('token revoked','ok');loadTokens()}).catch(function(e){msg(e.message,'err')})})}
tr.appendChild(td);tb.appendChild(tr)})}).catch(function(e){msg(e.message,'err')})}
function createToken(){var scopes=[];document.querySelectorAll('#tokScopes .acl-chip.sel').forEach(function(c){scopes.push(c.textContent)});
if(!scopes.length){msg('select at least one scope','err');return}
api('POST','/api/v1/tokens',{name:document.getElementById('tokName').value||'console',scopes:scopes,days:parseInt(document.getElementById('tokDays').value||'30',10)}).then(function(r){
var pre=document.getElementById('tokSecret');pre.textContent='NEW KEY (shown once): '+r.api_key;pre.classList.remove('hidden');loadTokens()}).catch(function(e){msg(e.message,'err')})}
// ---- boot ----
document.addEventListener('DOMContentLoaded',function(){
document.querySelectorAll('.tab-btn').forEach(function(b){b.addEventListener('click',function(){showTab(b.getAttribute('data-tab'))})});
document.getElementById('devFilter').addEventListener('click',function(){devOffset=0;loadDevices()});
document.getElementById('devPrev').addEventListener('click',function(){devOffset=Math.max(0,devOffset-PAGE);loadDevices()});
document.getElementById('devNext').addEventListener('click',function(){devOffset+=PAGE;loadDevices()});
document.getElementById('dnsSave').addEventListener('click',saveDns);
document.getElementById('polSave').addEventListener('click',savePolicy);
document.getElementById('logFilter').addEventListener('click',function(){loadLogs(true)});
document.getElementById('logOlder').addEventListener('click',function(){loadLogs(false)});
document.getElementById('logVerify').addEventListener('click',function(){api('GET','/api/v1/logs/verify').then(function(v){msg(v.chain_ok?'audit chain OK':'CHAIN BROKEN at seq '+v.first_bad_seq,v.chain_ok?'ok':'err')}).catch(function(e){msg(e.message,'err')})});
document.getElementById('tokCreate').addEventListener('click',createToken);
showTab('devices')});
"""


# ---------------------------------------------------------------------------
# Server bootstrap
# ---------------------------------------------------------------------------

def make_server(store, port=shared.DEFAULT_WEB_PORT, host=DEFAULT_WEB_HOST,
                allow_public=False, token=None, api_ctx=None,
                allowed_hosts=None, tls=None, audit=None):
    """Build (but do not run) the console HTTPS/HTTPServer.

    Raises ValueError for insecure configurations:
      * no token (P6: the console always authenticates)
      * non-loopback bind without allow_public=True
      * non-loopback bind without TLS (TLS is in scope; a public
        cleartext console is refused, not merely warned about)

    ``tls``: optional (certfile, keyfile) pair. When supplied the socket
    is wrapped server-side (TLS 1.2+). Reverse-proxy deployments bind to
    loopback with TLS terminated upstream and list the public name(s) in
    ``allowed_hosts`` so the Host defence still applies.
    """
    if not token:
        raise ValueError(
            "the console requires a token: "
            f"set ${TOKEN_ENV_VAR} or pass --web-token"
        )
    if not is_loopback(host):
        if not allow_public:
            raise ValueError(
                f"refusing to bind console to public address {host}: "
                "pass --web-allow-public to expose it explicitly"
            )
        if not tls:
            raise ValueError(
                f"console bound to public address {host} requires TLS: "
                "pass --web-tls (or terminate TLS at a reverse proxy and "
                "bind to loopback with --web-allowed-host)"
            )

    handler = type("BoundConsoleHandler", (ConsoleHandler,),
                   {"store": store, "token": token,
                    "api_ctx": api_ctx,
                    "audit": audit,
                    "allowed_hosts": make_allowed_hosts(host, allowed_hosts),
                    "bound_port": port,
                    "tls_active": bool(tls),
                    "login_limiter": auth.AuthRateLimiter(
                        LOGIN_MAX_FAILS, LOGIN_WINDOW_SECONDS)})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=tls[0], keyfile=tls[1])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    bound_host, bound_port = srv.server_address[0], srv.server_address[1]
    handler.bound_port = bound_port
    if is_loopback(bound_host):
        logger.info(
            "Console listening on %s://%s:%d (loopback only); allowed "
            "Hosts: %s", "https" if tls else "http", bound_host, bound_port,
            ", ".join(sorted(handler.allowed_hosts)))
    else:
        logger.warning(
            "Console listening on https://%s:%d - PUBLIC bind with token "
            "auth over TLS. Allowed Hosts: %s (Host defence is mandatory; "
            "keep it enabled at any proxy too).", bound_host, bound_port,
            ", ".join(sorted(handler.allowed_hosts)))
    return srv


def run_web_server(store, port=shared.DEFAULT_WEB_PORT, host=DEFAULT_WEB_HOST,
                   allow_public=False, token=None, api_ctx=None,
                   allowed_hosts=None, tls=None, audit=None):
    if token is None:
        token = os.environ.get(TOKEN_ENV_VAR) or None
    srv = make_server(store, port=port, host=host,
                      allow_public=allow_public, token=token,
                      api_ctx=api_ctx, allowed_hosts=allowed_hosts,
                      tls=tls, audit=audit)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
