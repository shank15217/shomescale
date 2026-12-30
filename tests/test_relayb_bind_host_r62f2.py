"""R6.2-F2 (t_f666aaf8) — RelayBBridge must reach a NON-loopback relay.

The bug: the bridge constructed ``ShimB`` without ``bind_host``, so the
underlay socket bound to 127.0.0.1. On Linux ``sendto`` from a
loopback-bound socket to any non-local destination is EINVAL, and
``ShimB._send_ctrl`` swallows the OSError — against a real remote relay
every BIND/ANSWER silently vanished, ``bind_peer`` timed out forever and
RELAY_UDP never materialized. Every existing lane was structurally
blind: unit tests used loopback (or 0.0.0.0-resolved) relay endpoints,
and the netns harness hand-built ShimB with ``bind_host="0.0.0.0"``,
bypassing the bridge.

Rows here:

  * underlay-bind invariants (ctor + from_config default + the optional
    ``relay_b.bind_host`` knob): underlay must bind 0.0.0.0, injection
    sockets must stay 127.0.0.1-only;
  * a full e2e against a relay bound on the host's real LAN address —
    positive smoke on a non-loopback listener WITHOUT root/netns.

Note on test-design (measured on the target kernel): binding the relay
on the host's own LAN IP does NOT discriminate the bind_host regression
— the kernel's *local* route table happily delivers a 127.0.0.1-pinned
source to a LOCAL destination, so the handshake completes even with the
buggy loopback underlay. EINVAL only triggers for a NON-LOCAL
destination. The regression-discriminating acceptance row therefore
lives in ``tests/test_netns_r62f2_bindhost.py``, where the relay sits
in its own netns behind a veth (a production-real remote address the
loopback-bound underlay genuinely cannot send to).
"""

import base64
import os
import select
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import shomescale_relayb as rb
from client_relayb import RelayBBridge

PUB_RAW_A = b"\xa1" * 32
PUB_RAW_B = b"\xb2" * 32
PUB_A = base64.b64encode(PUB_RAW_A).decode()
PUB_B = base64.b64encode(PUB_RAW_B).decode()
VNI = 0x0F0E0D


def _lan_ip():
    """A real non-loopback IPv4 of this host, or None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No packets leave an unconnected UDP connect; this only resolves
        # which source address the default route would pick.
        s.connect(("10.255.255.254", 9))
        ip = s.getsockname()[0]
    except OSError:
        ip = ""
    finally:
        s.close()
    if ip and not ip.startswith("127."):
        return ip
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET):
            cand = info[4][0]
            if not cand.startswith("127."):
                return cand
    except OSError:
        pass
    return None


class FakeKernelWG:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def send_for_peer(self, inject_port, payload):
        self.sock.sendto(payload, ("127.0.0.1", inject_port))

    def recv(self, timeout=3.0):
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            raise TimeoutError("no WG datagram within %ss" % timeout)
        return self.sock.recvfrom(rb.HEADER_LEN + rb.MAX_PAYLOAD)

    def close(self):
        self.sock.close()


def _fetch_from(server):
    return lambda vni, my, peer: server.challenge_for(vni, my)


# ---------------------------------------------------------------------------
# 1 — invariant rows (no relay needed; catch the default regression flat)
# ---------------------------------------------------------------------------

class TestUnderlayBindInvariant:
    def test_bridge_underlay_is_wildcard_injection_stays_loopback(self):
        """Default ctor: underlay bound 0.0.0.0, injection sockets still
        hard-bound 127.0.0.1 (the shim stays unreachable from the net)."""
        bridge = RelayBBridge("203.0.113.9:45001", PUB_RAW_A, 40123,
                              lambda vni, my, peer: None)
        try:
            assert bridge.shim._underlay.getsockname()[0] == "0.0.0.0"
            inj = bridge.shim.add_peer(PUB_RAW_B, VNI)
            st = bridge.shim._peers[PUB_RAW_B]
            assert st.inject.getsockname()[0] == "127.0.0.1"
            assert st.port == inj
        finally:
            bridge.close()

    def test_from_config_defaults_and_override_bind_host(self):
        cfg = {"relay_b": {"endpoint": "203.0.113.9:45001"},
               "pubkey": PUB_A, "listen_port": 40123}
        b1 = RelayBBridge.from_config(cfg, lambda *a: None)
        try:
            assert b1.bind_host == "0.0.0.0"
            assert b1.shim._underlay.getsockname()[0] == "0.0.0.0"
        finally:
            b1.close()
        cfg2 = {"relay_b": {"endpoint": "203.0.113.9:45001",
                            "bind_host": "127.0.0.1"},
                "pubkey": PUB_A, "listen_port": 40124}
        b2 = RelayBBridge.from_config(cfg2, lambda *a: None)
        try:  # the knob exists and is honest (advanced users only)
            assert b2.bind_host == "127.0.0.1"
            assert b2.shim._underlay.getsockname()[0] == "127.0.0.1"
        finally:
            b2.close()


# ---------------------------------------------------------------------------
# 2 — LAN-address e2e (positive smoke; see module docstring for why the
#     netns file, not this row, carries the regression discrimination)
# ---------------------------------------------------------------------------

class TestBridgeAgainstLanRelay:
    def test_bridge_materialises_rung_and_carries_bytes_on_lan_ep(self,
                                                                  request):
        lan = _lan_ip()
        if lan is None:
            request.node.add_marker(
                pytest.mark.skip(reason="host has no non-loopback IPv4"))
        srv = rb.RelayBServer(host=lan, port=0)
        srv.start()
        wg_a, wg_b = FakeKernelWG(), FakeKernelWG()
        endpoint = "%s:%d" % (srv.host, srv.port)
        # A-side built via from_config (the daemon's path), B-side via
        # the ctor: BOTH go through RelayBBridge, never a hand-built shim.
        bridge_a = RelayBBridge.from_config(
            {"relay_b": {"endpoint": endpoint},
             "pubkey": PUB_A, "listen_port": wg_a.port},
            _fetch_from(srv))
        bridge_b = RelayBBridge(endpoint, PUB_RAW_B, wg_b.port,
                                _fetch_from(srv))
        try:
            srv.grant(VNI, PUB_RAW_A, PUB_RAW_B)
            bridge_a.sync_peers([{"name": "b", "pubkey": PUB_B,
                                  "relay_b_vni": VNI}])
            bridge_b.sync_peers([{"name": "a", "pubkey": PUB_A,
                                  "relay_b_vni": VNI}])
            inj_a = "127.0.0.1:%d" % \
                bridge_a.shim.peer_inject_port(PUB_RAW_B)
            inj_b = "127.0.0.1:%d" % \
                bridge_b.shim.peer_inject_port(PUB_RAW_A)
            assert bridge_a.ladder_endpoints() == {PUB_B: inj_a}
            assert bridge_b.ladder_endpoints() == {PUB_A: inj_b}
            wg_a.send_for_peer(bridge_a.shim.peer_inject_port(PUB_RAW_B),
                               b"lan-relay-a-to-b")
            data, src = wg_b.recv(timeout=5.0)
            assert data == b"lan-relay-a-to-b"
            # destination identity is the injection socket, never a parse
            assert src[1] == bridge_b.shim.peer_inject_port(PUB_RAW_A)
            wg_b.send_for_peer(bridge_b.shim.peer_inject_port(PUB_RAW_A),
                               b"lan-relay-b-to-a")
            assert wg_a.recv(timeout=5.0)[0] == b"lan-relay-b-to-a"
        finally:
            bridge_a.close()
            bridge_b.close()
            srv.stop()
