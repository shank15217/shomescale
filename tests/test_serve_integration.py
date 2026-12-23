"""R2.8 L2 integration: CLI/wire surface end-to-end (card t_fb16edb8).

The whole product loop on the REAL request path (server.handle_client via
tests.test_integration.start_server): enroll auto-issues a CA-signed node
cert, get_ca/get_policy/get_peers carry what the edge needs, renewal at
2/3 lifetime re-signs over the wire, ServeManager keeps listeners aligned
with serve.json, and the socket audit proves listeners exist ONLY on the
injected tailnet address — never wildcard.

Loopback alias note: 127.0.0.0/8 addresses stand in for tailnet IPs so
the kernel routing step (WG maps tailnet-IP <-> peer pubkey) can be
exercised without root/netns; every bind below is on the 127.0.0.1/8
subnet (see the per-line marker the G4 gate reads).
"""
import base64
import http.server
import json
import os
import socket
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

import client as client_mod
import shomescale_ca
import shomescale_identity as ident
import shomescale_serve as serve
from shomescale_auth import authed_request
from shomescale_store import PeersStore
from tests.test_integration import start_server

TAILNET = "home"


def _have_openssl() -> bool:
    try:
        return subprocess.run(["openssl", "version"],
                              capture_output=True).returncode == 0
    except OSError:
        return False


needs_openssl = pytest.mark.skipif(not _have_openssl(), reason="no openssl")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))  # loopback only (127.0.0.1/8)
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------------------
# harness: real server thread + real v2 enrollments with TLS pubs
# ---------------------------------------------------------------------------

class Net:
    """One coordinator + N enrolled nodes, all on the production path."""

    def __init__(self, tmp_path):
        self.dir = str(tmp_path / "srv")
        os.makedirs(self.dir)
        self.peers_file = os.path.join(self.dir, "peers.json")
        self.store = PeersStore(self.peers_file)  # acls unconfigured=None
        self.srv, self.port, _ = start_server(self.store)
        self.nodes = {}

    def close(self):
        self.srv.close()

    def enroll(self, name):
        state = os.path.join(str(os.path.dirname(self.peers_file)),
                             "node-" + name)
        os.makedirs(state, exist_ok=True)
        device_pub, device_seed = ident.load_or_create_device_key(state)
        node_priv, node_pub = ident.load_or_create_node_key(state)
        enroll_msg, device_sig = ident.sign_enroll(device_seed, device_pub,
                                                   node_pub, name)
        _, tls_pub = serve.load_or_create_node_tls_key(state)
        resp = _raw(self.port, {"action": "register", "name": name,
                                "port": free_port(),
                                "device_pub": device_pub,
                                "node_pub": node_pub,
                                "enroll": enroll_msg,
                                "device_sig": device_sig,
                                "tls_pub": tls_pub})
        assert resp["status"] == "ok", resp
        node = {"name": name, "state": state, "resp": resp,
                "uuid": resp["uuid"], "tls_pub": tls_pub,
                "peer_auth": {"uuid": resp["uuid"], "privkey": node_priv},
                "device_pub": device_pub, "node_pub": node_pub}
        if resp.get("cert_pem"):
            serve.install_node_cert(state, resp["cert_pem"],
                                    float(resp["not_before"]),
                                    float(resp["not_after"]))
        if resp.get("ca_cert"):
            serve.install_ca_cert(state, resp["ca_cert"])
        self.nodes[name] = node
        return node

    def as_(self, node, req, timeout=15):
        return authed_request("127.0.0.1", self.port, dict(req),
                              peer=node["peer_auth"], timeout=timeout)


def _raw(port, req, timeout=15):
    from shomescale_protocol import send_json, recv_json
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        send_json(sock, req)
        return recv_json(sock)
    finally:
        sock.close()


@pytest.fixture()
def net(tmp_path):
    n = Net(tmp_path)
    yield n
    n.close()


# ---------------------------------------------------------------------------
# 1. enrollment auto-issue + material distribution
# ---------------------------------------------------------------------------

class TestEnrollAutoIssue:
    def test_register_returns_chain_material(self, net):
        node = net.enroll("alice-laptop")
        resp = node["resp"]
        assert resp["subject"] == "alice-laptop.%s.shomescale" % TAILNET
        assert "BEGIN CERTIFICATE" in resp["cert_pem"]
        assert resp["ca_cert"] and resp["server_pub"]
        # pinned in the node state
        with open(os.path.join(node["state"], serve.CA_CRT_FILE)) as f:
            assert f.read() == resp["ca_cert"]

    @needs_openssl
    def test_node_cert_verifies_against_ca(self, net, tmp_path):
        node = net.enroll("bob-phone")
        ca_p = tmp_path / "ca.crt"
        leaf_p = tmp_path / "leaf.crt"
        ca_p.write_text(node["resp"]["ca_cert"])
        leaf_p.write_text(node["resp"]["cert_pem"])
        out = subprocess.run(["openssl", "verify", "-CAfile", str(ca_p),
                              str(leaf_p)], capture_output=True, text=True)
        assert out.returncode == 0, out.stdout + out.stderr

    def test_tls_pub_never_leaves_node_privately(self, net):
        node = net.enroll("carl-desk")
        # server stores the PUBLIC half only
        with net.store.lock:
            assert net.store.peers[node["uuid"]]["tls_pub"] == \
                node["tls_pub"]
        key_file = os.path.join(node["state"], serve.NODE_TLS_KEY_FILE)
        assert oct(os.stat(key_file).st_mode & 0o777) == "0o600"

    def test_ca_issue_denied_without_auth(self, net):
        net.enroll("alice-laptop")
        resp = _raw(net.port, {"action": "ca_issue",
                               "tls_pub": base64.b64encode(
                                   b"\x01" * 32).decode()})
        assert resp["status"] == "error"
        assert resp.get("code") in ("auth_required", "rate_limited")

    def test_ca_issue_ignores_client_claimed_name(self, net):
        alice = net.enroll("alice-laptop")
        _, other_pub = serve.load_or_create_node_tls_key(alice["state"])
        resp = net.as_(alice, {"action": "ca_issue", "tls_pub": other_pub,
                               "name": "victim-server"})
        assert resp["status"] == "ok"
        # subject is the AUTHENTICATED identity's canonical name
        assert resp["subject"] == "alice-laptop.%s.shomescale" % TAILNET


# ---------------------------------------------------------------------------
# 2. get_ca + get_policy + signed device_record distribution
# ---------------------------------------------------------------------------

class TestCoordinatorGlue:
    def test_get_ca_before_and_after_init(self, net, tmp_path):
        # fresh store, no enrollment yet: no CA on disk
        fresh = PeersStore(os.path.join(net.dir, "other.json"))
        import server as server_mod
        ca = server_mod._ca_for(fresh)
        assert ca is not None and not ca.initialized
        alice = net.enroll("alice-laptop")  # lazily initializes via issue
        resp = net.as_(alice, {"action": "get_ca"})
        assert resp["status"] == "ok"
        der = shomescale_ca.pem_decode(resp["ca_cert"], "CERTIFICATE")
        import hashlib
        assert resp["ca_fingerprint"] == hashlib.sha256(der).hexdigest()

    def test_get_policy_serves_raw_text_hash_devices(self, net):
        alice = net.enroll("alice-laptop")
        policy_path = os.path.join(net.dir, "policy.json")
        doc = {"version": 3, "grants": [
            {"src": ["user:alice@example.com"], "dst": ["node-b"],
             "ip": ["tcp:8443"]}]}
        with open(policy_path, "w") as f:
            f.write(json.dumps(doc))
        net.store.acls_file = policy_path  # get_policy reads this live
        resp = net.as_(alice, {"action": "get_policy"})
        assert resp["status"] == "ok"
        assert json.loads(resp["policy_text"]) == doc
        import hashlib
        assert resp["policy_hash"] == hashlib.sha256(
            resp["policy_text"].encode()).hexdigest()
        recs = {r["name"]: r for r in resp["devices"]}
        assert "alice-laptop" in recs and "sig" in recs["alice-laptop"]
        # PolicyGate contract: compile_policy consumes this triple
        from shomescale_policy import compile_policy
        engine = compile_policy(resp["policy_text"], devices=resp["devices"])
        assert engine is not None

    def test_get_peers_carries_signed_device_record(self, net):
        alice = net.enroll("alice-laptop")
        bob = net.enroll("node-b")
        resp = net.as_(bob, {"action": "get_peers"})
        assert resp["status"] == "ok"
        entry = [p for p in resp["peers"] if p["name"] == "alice-laptop"][0]
        rec = entry["device_record"]
        assert rec["device_id"] == alice["uuid"]
        assert serve._verify_record(
            rec, net.store.signer.public) is True
        rec2 = dict(rec)
        rec2["name"] = "evil"  # tamper: identity table must fail closed
        assert serve._verify_record(
            rec2, net.store.signer.public) is False


# ---------------------------------------------------------------------------
# 3. renewal at 2/3 lifetime over the wire
# ---------------------------------------------------------------------------

class TestRenewal:
    def test_renew_when_two_thirds_elapsed(self, net):
        node = net.enroll("alice-laptop")
        meta_p = os.path.join(node["state"], serve.NODE_TLS_META_FILE)
        with open(meta_p) as f:
            meta = json.load(f)
        old_after = meta["not_after"]
        # age the cert: 25 of 30 days elapsed (>= 2/3)
        now = time.time()
        meta["not_before"] = now - 25 * 86400
        meta["not_after"] = now + 5 * 86400
        with open(meta_p, "w") as f:
            json.dump(meta, f)
        out = serve.renew_node_cert_if_needed(
            node["state"], "127.0.0.1", net.port, node["peer_auth"])
        assert out is not None and out["status"] == "ok"
        with open(meta_p) as f:
            new_meta = json.load(f)
        assert new_meta["not_after"] > now + 29 * 86400
        assert new_meta["not_after"] > old_after
        assert serve.node_cert_status(node["state"])["renew_due"] is False

    def test_no_renewal_when_fresh(self, net):
        node = net.enroll("bob-phone")
        out = serve.renew_node_cert_if_needed(
            node["state"], "127.0.0.1", net.port, node["peer_auth"])
        assert out is None


# ---------------------------------------------------------------------------
# 4. ServeManager + no-non-tailnet listener socket audit
# ---------------------------------------------------------------------------

def _hex_addr(proto: str, addr: str) -> str:
    """Decode a /proc/net/tcp{,6} local-address hex field."""
    if proto == "tcp":
        return socket.inet_ntoa(bytes.fromhex(addr)[::-1])
    b = bytes.fromhex(addr)
    if b == bytes(16):
        return "::"
    if b[:10] == b"\x00" * 10 and b[10:12] == b"\xff\xff":
        return socket.inet_ntoa(b[12:][::-1])
    return addr


def _proc_listeners(port: int):
    """[(proto, local_addr)] LISTEN sockets on `port` from /proc."""
    out = []
    for proto in ("tcp", "tcp6"):
        path = "/proc/net/%s" % proto
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "0A":
                        continue
                    addr, _, hexport = parts[1].rpartition(":")
                    if int(hexport, 16) == port:
                        out.append((proto, _hex_addr(proto, addr)))
        except OSError:
            continue
    return out


class _Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _h(self):
        self.server.hits += 1
        payload = json.dumps({"headers": dict(self.headers)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _h


@pytest.fixture()
def backend():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    srv.hits = 0
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


FAKE_TAILNET = "127.0.0.53"  # 127.0.0.1/8 alias standing in for a tailnet IP


class TestServeManagerSocketAudit:
    def _manager(self, net, node, tailnet_ip=FAKE_TAILNET):
        gate = serve.PolicyGate(node["name"], lambda: ("", "h", []))
        mgr = serve.ServeManager(
            node["state"], lambda: tailnet_ip, lambda spec: gate)
        return mgr

    def _publish(self, node, local_port, tailnet_port):
        serve.upsert_service(node["state"], {
            "name": "svc-%d" % tailnet_port, "local_port": local_port,
            "tailnet_port": tailnet_port})

    def test_listener_only_on_tailnet_address(self, net, node_ready,
                                              backend):
        node = node_ready
        port = free_port()
        self._publish(node, backend.server_address[1], port)
        mgr = self._manager(net, node)
        mgr.tick()
        try:
            rows = mgr.status()
            assert rows[0]["running"] is True
            assert rows[0]["bound"] == "%s:%d" % (FAKE_TAILNET, port)
            audit = _proc_listeners(port)
            assert audit, "listener vanished from /proc"
            for _proto, addr in audit:
                # the ONLY permitted local address is the injected tailnet IP
                assert addr == FAKE_TAILNET, audit
        finally:
            mgr.stop_all()
        assert not mgr.status()[0]["running"]

    def test_wildcard_tailnet_ip_never_reaches_bind(self, net, node_ready,
                                                    backend):
        node = node_ready
        port = free_port()
        self._publish(node, backend.server_address[1], port)
        mgr = self._manager(net, node, tailnet_ip="0.0.0.0")
        mgr.tick()
        try:
            rows = mgr.status()
            assert rows[0]["running"] is False
            assert rows[0]["error"]  # ServeError surfaced, not swallowed
            assert not _proc_listeners(port)
        finally:
            mgr.stop_all()

    def test_failed_service_retried_next_tick(self, net, node_ready,
                                              backend, tmp_path):
        # A state WITHOUT TLS material cannot serve: the failure must land
        # in status, NOT crash the manager, and a later tick (after the
        # cert arrives) must succeed WITHOUT any serve.json change.
        state = str(tmp_path / "late-state")
        os.makedirs(state)
        serve.upsert_service(state, {"name": "late",
                                     "local_port": backend.server_address[1],
                                     "tailnet_port": free_port()})
        gate = serve.PolicyGate("node-b", lambda: ("", "h", []))
        mgr = serve.ServeManager(state, lambda: FAKE_TAILNET,
                                 lambda spec: gate)
        mgr.tick()
        assert mgr.status()[0]["running"] is False
        assert "TLS material" in (mgr.status()[0]["error"] or "")
        # operator completes enrollment -> cert lands; next tick must pick
        # it up without a serve.json edit.
        src = node_ready["state"]
        for fn in (serve.NODE_TLS_KEY_FILE, serve.NODE_TLS_CRT_FILE,
                   serve.NODE_TLS_META_FILE):
            with open(os.path.join(src, fn)) as f:
                data = f.read()
            with open(os.path.join(state, fn), "w") as f:
                f.write(data)
        mgr.tick()
        try:
            assert mgr.status()[0]["running"] is True
        finally:
            mgr.stop_all()

    def test_serve_json_removal_stops_listener(self, net, node_ready,
                                               backend):
        node = node_ready
        port = free_port()
        self._publish(node, backend.server_address[1], port)
        mgr = self._manager(net, node)
        mgr.tick()
        assert mgr.status()[0]["running"] is True
        cfg = serve.load_serve_config(node["state"])
        cfg["services"] = []
        serve.save_serve_config(node["state"], cfg)
        mgr.tick()
        assert mgr.status() == []
        assert not _proc_listeners(port)
        mgr.stop_all()

    @pytest.fixture()
    def node_ready(self, net):
        """Node with CA-issued TLS material on disk (manager prerequisite)."""
        return net.enroll("node-b")


# ---------------------------------------------------------------------------
# 5. two-node demo path: allowed peer 200 + headers, denied third 403,
#    backend bytes only for the allowed flow (docs/SERVE-DEMO.md mirror)
# ---------------------------------------------------------------------------

def _tls_get(src_ip, port, ca_file, hostname):
    ctx = ssl.create_default_context(cafile=ca_file)
    sock = socket.socket()
    sock.bind((src_ip, 0))  # 127.0.0.1/8 loopback alias (source identity)
    sock.connect(("127.0.0.53", port))
    tls = ctx.wrap_socket(sock, server_hostname=hostname)
    try:
        tls.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n"
                     "\r\n" % hostname).encode())
        chunks = []
        while True:
            b = tls.recv(65536)
            if not b:
                break
            chunks.append(b)
    finally:
        tls.close()
    blob = b"".join(chunks)
    head, _, body = blob.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    hdrs = {ln.split(":", 1)[0].strip().lower(): ln.split(":", 1)[1].strip()
            for ln in lines[1:] if ":" in ln}
    return status, hdrs, body


class TestTwoNodesDeniedThird:
    def test_end_to_end_acl_enforcement(self, net, backend, tmp_path):
        alice = net.enroll("alice-laptop")
        carl = net.enroll("carl-laptop")
        bob = net.enroll("node-b")

        # owner/tags are admin-side bindings; set them the way an operator
        # flow will (DeviceEngine.bind re-signs the record).
        for node, owner in ((alice, "alice@example.com"),
                            (carl, "carl@example.com")):
            net.store.devices.bind(node["uuid"], node["uuid"],
                                   node["device_pub"], node["node_pub"],
                                   node["name"], owner=owner)

        # policy: alice -> node-b on this port; NOTHING for carl. Written
        # after store build (the test's mesh-view ACL stays unconfigured);
        # get_policy reads the file live.
        port = free_port()
        policy_path = os.path.join(net.dir, "policy.json")
        doc = {"version": 3, "grants": [
            {"src": ["user:alice@example.com"], "dst": ["node-b"],
             "ip": ["tcp:%d" % port]}]}
        with open(policy_path, "w") as f:
            f.write(json.dumps(doc))
        net.store.acls_file = policy_path

        # bob's state: config.json (server_pub anchor) + peers_cache.json
        # fetched over the REAL get_peers wire, then the peers' internal_ip
        # swapped to loopback aliases (the WG-kernel IP<->pubkey step the
        # lab cannot otherwise exercise without root).
        bstate = bob["state"]
        peers_resp = net.as_(bob, {"action": "get_peers"})
        assert peers_resp["status"] == "ok"
        peers = peers_resp["peers"]
        alias = {"alice-laptop": "127.0.0.2", "carl-laptop": "127.0.0.3"}
        for p in peers:
            if p["name"] in alias:
                p["internal_ip"] = alias[p["name"]]
        with open(os.path.join(bstate, "peers_cache.json"), "w") as f:
            json.dump({"peers": peers, "epoch": peers_resp["epoch"]}, f)
        with open(os.path.join(bstate, "config.json"), "w") as f:
            json.dump({"name": "node-b",
                       "server_pub": net.store.signer.public,
                       "internal_ip": FAKE_TAILNET}, f)

        serve.upsert_service(bstate, {"name": "demo",
                                      "local_port":
                                          backend.server_address[1],
                                      "tailnet_port": port})
        provider = serve.make_coordinator_policy_provider(
            "127.0.0.1", net.port, bob["peer_auth"])
        gate = serve.PolicyGate("node-b", provider)
        mgr = serve.ServeManager(bstate, lambda: FAKE_TAILNET,
                                 lambda spec: gate)
        mgr.tick()
        try:
            assert mgr.status()[0]["running"] is True
            hostname = "node-b.%s.shomescale" % TAILNET
            ca_file = os.path.join(bstate, serve.CA_CRT_FILE)

            hits0 = backend.hits
            status, hdrs, body = _tls_get("127.0.0.2", port, ca_file,
                                          hostname)
            assert status == 200, body
            assert backend.hits == hits0 + 1
            # identity injected from the SIGNED record
            echoed = json.loads(body)["headers"]
            low = {k.lower(): v for k, v in echoed.items()}
            assert low["shomescale-user-id"] == "alice@example.com"
            assert low["shomescale-device-id"] == alice["uuid"]

            # the denied third: 403 with machine-readable reason and ZERO
            # bytes to the backend
            status, _h, body = _tls_get("127.0.0.3", port, ca_file,
                                        hostname)
            assert status == 403
            assert json.loads(body)["reason"]
            assert backend.hits == hits0 + 1

            # anonymous (no identity table entry): also refused
            status, _h, _b = _tls_get("127.0.0.4", port, ca_file, hostname)
            assert status == 403
            assert backend.hits == hits0 + 1
        finally:
            mgr.stop_all()


# ---------------------------------------------------------------------------
# 6. CLI surface: `client.py serve` writes config; `serve status` reports
# ---------------------------------------------------------------------------

class TestServeCLI:
    def _paths(self, tmp_path):
        state = str(tmp_path / "state")
        os.makedirs(state, exist_ok=True)
        return {"config": os.path.join(state, "config.json"),
                "wg_conf": os.path.join(state, "wg0.conf"),
                "pid": os.path.join(state, "client.pid"),
                "log": os.path.join(state, "client.log")}

    def _args(self, **kw):
        base = dict(target=None, https_port=None, name=None, remove=None,
                    allow_public_backend=False)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_add_status_remove_roundtrip(self, tmp_path, backend, capsys):
        paths = self._paths(tmp_path)
        client_mod._save_config(
            paths["config"], {"name": "n", "uuid": "u",
                              "internal_ip": FAKE_TAILNET})
        port = free_port()
        client_mod.cmd_serve(self._args(target=str(backend.server_address[1]),
                                        https_port=port), paths)
        cfg = serve.load_serve_config(os.path.dirname(paths["config"]))
        assert cfg["services"][0]["tailnet_port"] == port
        assert cfg["services"][0]["local_port"] == backend.server_address[1]

        client_mod.cmd_serve(self._args(target="status"), paths)
        printed = capsys.readouterr().out
        assert "svc-%d" % backend.server_address[1] in printed

        name = cfg["services"][0]["name"]
        client_mod.cmd_serve(self._args(target="x", remove=name), paths)
        cfg = serve.load_serve_config(os.path.dirname(paths["config"]))
        assert cfg["services"] == []

    def test_add_refuses_wildcard_backend(self, tmp_path):
        paths = self._paths(tmp_path)
        client_mod._save_config(paths["config"],
                                {"name": "n", "internal_ip": FAKE_TAILNET})
        wild = socket.socket()
        wild.bind(("0.0.0.0", 0))  # deliberate: refusal under test
        wild.listen(1)
        try:
            wild_port = wild.getsockname()[1]
            client_mod.cmd_serve(self._args(target=str(wild_port)), paths)
            cfg = serve.load_serve_config(os.path.dirname(paths["config"]))
            assert cfg["services"] == []  # refused, nothing published
        finally:
            wild.close()

    def test_add_requires_registration(self, tmp_path):
        paths = self._paths(tmp_path)
        client_mod.cmd_serve(self._args(target="8080"), paths)
        assert not os.path.exists(
            os.path.join(os.path.dirname(paths["config"]), serve.SERVE_FILE))
