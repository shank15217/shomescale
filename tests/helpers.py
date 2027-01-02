"""Shared test helpers for S6 HA integration tests.

Spawns REAL coordination-API front processes (server.handle_client over a
TCP socket) over the shared Postgres store, and speaks the real length-
prefixed protocol to them. No mocks on the wire path.
"""

import os
import socket
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port() -> int:
    """R11-Q11 canonical ephemeral port: bind(0) and read back.

    Tests must not hardcode a fixed port unless the test's PREMISE is
    that exact port (e.g. the SSDP-1900 non-probe assertion in
    test_portmap_s4c). New fixed literal binds fail
    tests/test_shim_and_ports_r11q11.py::test_no_unjustified_literal_port_binds.
    """
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


CHILD_BOOT = (
    "import sys, os, unittest.mock, itertools\n"
    f"sys.path.insert(0, {REPO!r})\n"
    "import shomescale_store_pg as _sp\n"
    "import base64, os\n"
    "from shomescale_auth import x25519_pub\n"
    "def _gen():\n"
    "    # REAL x25519 keypairs: the security-train wg-keyproof envelope\n"
    "    # verifies possession proofs against the registered pubkey.\n"
    "    priv = os.urandom(32)\n"
    "    return (base64.b64encode(priv).decode(),\n"
    "            base64.b64encode(x25519_pub(priv)).decode())\n"
    "_sp.generate_keypair = _gen\n"
    "import server, socket, threading, json\n"
    "from server import ApiFront, handle_client\n"
    "from shomescale_store_pg import PgStore\n"
    "from shomescale_ha import StoreUnavailable\n"
    "cfg = json.loads(sys.argv[1])\n"
    "store = None\n"
    "if not cfg.get('read_only'):\n"
    "    store = PgStore(cfg['dsn'])\n"
    "admins = None\n"
    "if cfg.get('admins_file'):\n"
    "    from shomescale_auth import AdminEngine\n"
    "    admins = AdminEngine(cfg['admins_file'])\n"
    "api = ApiFront(store=store)\n"
    "ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, "
    "socket.SO_REUSEADDR, 1)\n"
    "ls.bind(('127.0.0.1', cfg['port'])); ls.listen(16)\n"
    "print('READY', flush=True)\n"
    "while True:\n"
    "    c, a = ls.accept()\n"
    "    threading.Thread(target=handle_client, args=(c, a, api, admins), "
    "daemon=True).start()\n"
)


class ApiServer:
    """A coordination-API front process on 127.0.0.1:<port>.

    admins_file: optional path to an AdminEngine JSON (created by the
    test with AdminEngine). Without it no admin credential is configured
    and admin actions fail closed with `no_admins`.
    """

    def __init__(self, dsn, read_only=False, admins_file=None):
        import json
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        cfg = {"dsn": dsn, "port": self.port, "read_only": read_only,
               "admins_file": admins_file}
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "-c", CHILD_BOOT, json.dumps(cfg)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=REPO)
        line = self.proc.stdout.readline()
        if not line.startswith("READY"):
            err = self.proc.stderr.read()[:800]
            raise RuntimeError(f"api server failed to boot: {err}")
        self.host = "127.0.0.1"

    def kill(self):
        self.proc.kill()
        self.proc.wait(timeout=10)

    def stop(self):
        if self.proc.poll() is None:
            self.kill()

    def wait_dead(self, timeout=5):
        self.proc.wait(timeout=timeout)


def wire(host, port, req, timeout=5):
    """One request/response over the real framed protocol."""
    from shomescale_protocol import send_json, recv_json
    sock = socket.socket()
    sock.settimeout(timeout)
    sock.connect((host, port))
    try:
        send_json(sock, req)
        return recv_json(sock)
    finally:
        sock.close()


def wire_resilient(servers, req, deadline_s=25.0, retry_s=0.1):
    """Ordered retry across fronts (client failover model). Returns
    (resp, attempts, elapsed)."""
    import time
    t0 = time.time()
    attempts = 0
    last_err = None
    while time.time() - t0 < deadline_s:
        for s in servers:
            attempts += 1
            try:
                resp = wire(s[0], s[1], req)
            except (ConnectionError, OSError) as e:
                last_err = e
                time.sleep(retry_s)
                continue
            # S6b single writer: a standby front answers 503 while the
            # write lease is held elsewhere or the takeover window is
            # still open. A client treats that as "not serving yet" and
            # keeps trying (takeover fires once the lease lapses).
            if resp.get("status") == "error" and resp.get("code") == 503:
                last_err = RuntimeError("503 store_unavailable")
                time.sleep(retry_s)
                continue
            return resp, attempts, time.time() - t0
    raise TimeoutError(f"no server served {req.get('action')} in "
                       f"{deadline_s}s: {last_err}")


def wire_authed(host, port, req, peer, timeout=5):
    """One AUTHENTICATED request/response (shomescale-auth-v1 envelope).

    peer: {"uuid": ..., "privkey": ...} as returned by register.
    """
    import shomescale_auth
    return shomescale_auth.authed_request(host, port, req, peer=peer,
                                          timeout=timeout)


def wire_admin(host, port, req, admin, timeout=10):
    """One admin-scoped request/response (admin-hmac envelope).

    admin: {"admin_id": ..., "secret": ...} as returned by
    shomescale_auth.AdminEngine.create.
    """
    import shomescale_auth
    return shomescale_auth.authed_request(host, port, req, admin=admin,
                                          timeout=timeout)
