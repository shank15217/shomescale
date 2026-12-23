"""Per-device settings UI on the reserved stub address (P4, t_d5c2e80d).

Serves a small JSON + HTML surface for THIS device only, on the same
addresses as the stub resolver: ``127.0.0.1`` plus ``shared.STUB_ADDRESS``
(100.64.0.100) when the device-local address is placed (client_stub).
The mesh cannot reach it: the address is /32 on loopback and is never
programmed as a route off-host (docs/QUAD100-STUB.md), so a peer's
attempt to dial it dies on the peer's own local route.

Threat model: device-local surface, reachable by local users/processes
exactly like the config file it edits (config.json, 0600). No token —
same trust level as ``server.py`` dashboard on its loopback bind. If a
public bind is ever added, gate it with a token like the dashboard.

Endpoints:
  GET  /                  tiny HTML status page
  GET  /api/v1/status     daemon/DNS/stub state (read-only dict)
  POST /api/v1/settings   {"accept_dns": true|false} -> persists to
                          config.json; the daemon loop applies the flip
                          on its next pass.
Anything else: 404/405. Bodies are size-capped and strictly validated.
"""

import json
import logging
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer

import shared
import client_stub

logger = logging.getLogger("shomescale-stub-ui")

MAX_BODY = 64 * 1024
UI_PATH_STATUS = "/api/v1/status"
UI_PATH_SETTINGS = "/api/v1/settings"

_INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>shomescale — {name}</title>
<style>body{{font-family:system-ui;margin:2rem;max-width:40rem}}
pre{{background:#f4f4f4;padding:1rem;overflow:auto}}</style></head>
<body><h1>shomescale device settings</h1>
<p>Device-local surface on <code>{addr}</code>. This page is served only
on this host (loopback + reserved address); the mesh cannot reach it.</p>
<pre id="s">loading…</pre>
<script>fetch('/api/v1/status').then(r=>r.json()).then(d=>
  document.getElementById('s').textContent=JSON.stringify(d,null,2));
</script></body></html>
"""


def _json_response(handler, code, payload):
    body = json.dumps(payload, indent=2, sort_keys=True).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def make_handler(state_provider, config_file):
    """Handler class bound to a live state provider + config target.

    ``state_provider()`` must never raise (it is daemon glue); the
    handler defends anyway. ``config_file`` is updated atomically, 0600.
    """

    class StubUIHandler(BaseHTTPRequestHandler):
        server_version = "shomescale-stub/1"
        protocol_version = "HTTP/1.1"

        # -- GET ---------------------------------------------------------
        def do_GET(self):
            if self.path == "/":
                state = self._state()
                name = ((state.get("device") or {}).get("name")
                        or "this device")
                body = _INDEX_HTML.format(name=name,
                                          addr=shared.STUB_ADDRESS).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == UI_PATH_STATUS:
                _json_response(self, 200, self._state())
                return
            _json_response(self, 404, {"error": "not_found"})

        # -- POST --------------------------------------------------------
        def do_POST(self):
            if self.path != UI_PATH_SETTINGS:
                _json_response(self, 404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                _json_response(self, 400, {"error": "bad_content_length"})
                return
            if length <= 0 or length > MAX_BODY:
                _json_response(self, 400, {"error": "body_too_large_or_empty",
                                           "max_body": MAX_BODY})
                return
            try:
                doc = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                _json_response(self, 400, {"error": "invalid_json"})
                return
            if not isinstance(doc, dict) or set(doc) - {"accept_dns"}:
                _json_response(self, 400,
                               {"error": "unexpected_fields",
                                "allowed": ["accept_dns"]})
                return
            if "accept_dns" not in doc or not isinstance(
                    doc["accept_dns"], bool):
                _json_response(self, 400,
                               {"error": "accept_dns_must_be_boolean"})
                return
            ok, err = _persist_accept_dns(config_file, doc["accept_dns"])
            if not ok:
                _json_response(self, 500, {"error": err})
                return
            logger.info("settings UI: accept_dns -> %s", doc["accept_dns"])
            _json_response(self, 200, {"ok": True,
                                       "accept_dns": doc["accept_dns"]})

        # -- anything else ----------------------------------------------
        def do_PUT(self):
            _json_response(self, 405, {"error": "method_not_allowed"})

        do_DELETE = do_PUT
        do_PATCH = do_PUT

        # -- plumbing -----------------------------------------------------
        def _state(self):
            try:
                return state_provider() or {}
            except Exception:                # never leak a traceback
                logger.exception("settings UI state provider failed")
                return {"error": "state_unavailable"}

        def log_message(self, fmt, *args):
            logger.debug("stub-ui %s - %s", self.address_string(),
                         fmt % args)

    return StubUIHandler


def _persist_accept_dns(config_file, value):
    """Atomically set accept_dns in config.json (0600). Returns (ok, err)."""
    try:
        with open(config_file) as f:
            config = json.load(f)
    except (OSError, ValueError) as e:
        return False, "config_unreadable: %s" % e
    if not isinstance(config, dict):
        return False, "config_malformed"
    config["accept_dns"] = bool(value)
    try:
        shared.write_private_json(config_file, config)
        return True, None
    except OSError as e:
        return False, "config_write_failed: %s" % e


class _Server(ThreadingTCPServer):
    """One device-local listener; daemon threads so shutdown never hangs
    on a keep-alive connection."""
    daemon_threads = True
    allow_reuse_address = True


def bind_addresses(hosts=None, runner=None):
    """Host set the UI may bind: loopback first, reserved address only
    while it is actually placed. NEVER any other address."""
    if hosts is not None:
        wanted = list(hosts)
    else:
        wanted = client_stub.stub_listen_addresses(runner=runner)
    allowed = {"127.0.0.1", "::1", shared.STUB_ADDRESS}
    return [h for h in wanted if h in allowed]


def start(state_provider, config_file, hosts=None, port=None, runner=None):
    """Start the settings UI on every bindable device-local address.

    Returns {"servers": [...], "threads": [...], "bound": [hosts],
    "refused": [{"host", "reason"}]} or None when NOTHING could bind
    (explicit refusal — never a silent half-start). Callers keep the
    handle and invoke shutdown().
    """
    # port=0 is a legitimate request for an ephemeral port: check None,
    # never truthiness (0 is falsy and would silently become the default).
    port = shared.STUB_UI_PORT if port is None else port
    handler = make_handler(state_provider, config_file)
    servers, threads, bound, refused = [], [], [], []
    for host in bind_addresses(hosts, runner=runner):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Explicit bind (visible to the G4 listener gate): the line
            # below is why client_settings_ui.py is in the allow-list —
            # 100.64.0.100 is a CGNAT device-local address, never a
            # routable listener.
            sock.bind((host, port))
            srv = _Server((host, port), handler, bind_and_activate=False)
            srv.socket = sock
            srv.server_address = sock.getsockname()
            srv.server_activate()
        except (OSError, OverflowError) as e:
            if sock is not None:
                sock.close()
            # Reserved address not placed / port taken: degrade loudly,
            # the loopback surface is unaffected.
            refused.append({"host": host, "reason": str(e)})
            logger.warning("settings UI could not bind %s:%d: %s",
                           host, port, e)
            continue
        th = threading.Thread(target=srv.serve_forever,
                              kwargs={"poll_interval": 0.3},
                              name="stub-ui-%s" % host, daemon=True)
        th.start()
        servers.append(srv)
        threads.append(th)
        bound.append(host)
    if not servers:
        logger.error("settings UI refused: no device-local address could "
                     "bind on port %d (%s)", port, refused)
        return None
    logger.info("settings UI serving on %s:%d (device-local)", bound, port)
    return {"servers": servers, "threads": threads, "bound": bound,
            "refused": refused, "port": port}


def shutdown(handle):
    """Stop every listener. Idempotent, never raises."""
    if not handle:
        return
    for srv in handle.get("servers", []):
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            logger.debug("settings UI listener close failed", exc_info=True)
