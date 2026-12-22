# Dashboard security model

Addresses the independent review finding at e5a0e174: *"web dashboard binds
publicly without auth/TLS and renders dynamic peer data with innerHTML,
creating disclosure and stored-XSS risk."*

## 1. Network exposure

| Setting | Default | How to change | Guard rails |
| --- | --- | --- | --- |
| Bind address | `127.0.0.1` (loopback only) | `--web-host <addr>` | Non-loopback bind **refused** unless `--web-allow-public` is passed |
| Public bind | impossible by default | `--web-allow-public` | Additionally **requires a token** (`--web-token` or `$SHOMESCALE_WEB_TOKEN`), otherwise startup fails |
| Dashboard enabled | disabled (`--web-port 0`) | `--web-port 8080` | unchanged |

A loopback bind with no token is the documented "local operator" mode:
anyone who can reach 127.0.0.1 already owns the machine. The moment the bind
leaves loopback, token authentication becomes mandatory at the code level
(`make_server()` raises `ValueError`), not by convention.

## 2. Authentication

The dashboard never trusts source addresses beyond the loopback check.
With a token configured, every route (`/`, `/app.js`, `/style.css`,
`/api/*`) requires one of:

* `Authorization: Bearer <token>` — API clients; constant-time compare.
* Session cookie from `GET /login?token=<token>` — browsers. The cookie
  (`shomescale_session`) is `HttpOnly`, `SameSite=Strict`, `Path=/`,
  `Max-Age=7d`, and its value is an HMAC-SHA256-signed expiry keyed by the
  token, so it cannot be forged without the token and expires on its own.
  Wrong token ⇒ `401`, no cookie.

**Login rate limiting (required defence-in-depth).** `/login` is throttled
per source address: after 10 failed attempts inside a 300 s sliding window
the server stops comparing tokens entirely and answers `429` with
`Retry-After` until the window drains. The throttle is per process and keyed
on the TCP source address — **behind a reverse proxy all clients share the
proxy's address, so also enable proxy-side rate limiting** (e.g. nginx
`limit_req zone=... burst=10 nodelay;` on `/login`). The throttle bounds the
rate; it does not replace a strong token (`$SHOMESCALE_WEB_TOKEN` is
256-bit random by default).

> Note: `/login?token=` puts the token in the URL. Keep the token out of
> shared links and configure your reverse proxy to **not log query strings**
> for `/login`, or use the `Authorization: Bearer` header instead.

TLS is intentionally **not** terminated in-process (no certificate
lifecycle management in a lab tool). Exposure beyond the local machine is
expected to happen behind a reverse proxy that terminates TLS — see §4.

## 3. Rendering (stored-XSS)

Peer `name`, `endpoint`, UUIDs and ACL group/member names are all
client-supplied. The dashboard client therefore:

* loads as a **separate JS file** (`/app.js`) — the HTML page is a static
  constant and never interpolates peer data server-side;
* builds every dynamic node with `document.createElement` /
  `createElementNS` and writes values **only via `textContent`**;
* contains no `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, or `eval` sink (asserted by tests);
* runs under a strict Content-Security-Policy that forbids inline script
  and any cross-origin fetch (see below). Even if a future change injected
  markup, CSP `script-src 'self'` blocks inline execution.

## 4. Security headers (all responses)

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
                         connect-src 'self'; base-uri 'none'; frame-ancestors 'none';
                         form-action 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

## 5. Recommended exposure: TLS reverse proxy on loopback

Keep shomescale bound to loopback and let nginx terminate TLS + (optionally)
add a second factor such as mTLS or basic auth:

```nginx
# In the http {} context (map is only valid there): skip access logging for
# /login so dashboard tokens never land in logs.
map $uri $loggable { /login 0; default 1; }

server {
    listen 443 ssl http2;
    server_name mesh.example.net;
    ssl_certificate     /etc/letsencrypt/live/mesh.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mesh.example.net/privkey.pem;

    access_log /var/log/nginx/mesh.access.log combined if=$loggable;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        # Cookie is SameSite=Strict; HttpOnly already set by the app.
    }
}
```

Run the server as:

```sh
SHOMESCALE_WEB_TOKEN=$(openssl rand -hex 24) \
  python3 server.py start --bg --dns-port 53 --web-port 8080 --acls acls.json
```

`--web-port` alone still binds **127.0.0.1 only** — exactly what the proxy
setup above needs. `--web-allow-public --web-host 0.0.0.0` is the explicit,
token-mandatory escape hatch for air-gapped LAN use where no proxy exists;
the server logs a warning on such binds.

## 6. Test coverage

`tests/test_web_security.py` (25 tests):

* bind policy (loopback default, public refused w/o flag, refused w/o token)
* unauthorized access: `/`, assets and both APIs return 401 + `WWW-Authenticate`
* bearer token grant/reject; login wrong-token no-cookie; cookie flags
  (HttpOnly/SameSite=Strict/Path); forged and expired cookie rejection
* security headers on 200/404/401 responses
* stored-XSS: no HTML sinks in the shipped JS, static page never embeds
  attacker payloads, API payloads stay `application/json`, non-ASCII
  credentials rejected without crashing the handler
