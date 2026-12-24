"""F3: fake STUN/relay responder (loopback only).

Answers STUN Binding Requests (0x0001) with Binding Responses carrying
XOR-MAPPED-ADDRESS. Two port-mapping behaviours are simulatable:

  policy="eim" (endpoint-independent mapping): every source tuple gets the
      SAME mapped port regardless of which server address it sends to.
  policy="edm"  (endpoint-dependent mapping): mapped port varies with
      (source ip, destination port), i.e. each destination sees a
      different mapping.

A DERP-shaped 16-frame server (R1 2.4) is slotted for S5a acceptance and
tracked in README.md; not built yet (no relay codec on main to match).
"""

import hashlib
import socket
import struct
import threading

MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQ = 0x0001
STUN_BINDING_RESP = 0x0101
ATTR_XOR_MAPPED_IPV4 = 0x0020


def parse_binding_request(data):
    """Return (msg_type, txn_id_bytes) or None on malformed."""
    if len(data) < 20:
        return None
    mtype, mlen, cookie = struct.unpack("!HHI", data[:8])
    if cookie != MAGIC_COOKIE or mtype != STUN_BINDING_REQ:
        return None
    if 20 + mlen > len(data):
        return None
    return mtype, data[8:20]


def build_binding_response(txn_id, mapped_ip, mapped_port):
    port_x = mapped_port ^ (MAGIC_COOKIE >> 16)
    packed_ip = socket.inet_aton(mapped_ip)
    xor_ip = bytes(b ^ c for b, c in
                   zip(packed_ip, struct.pack("!I", MAGIC_COOKIE)))
    # attr: 2B type, 2B len(8), 1B resv, 1B family(=1), 2B xor-port, 4B xor-addr
    attr = struct.pack("!HHBB", ATTR_XOR_MAPPED_IPV4, 8, 0, 1) + \
        struct.pack("!H", port_x) + xor_ip
    return struct.pack("!HHI", STUN_BINDING_RESP, len(attr), MAGIC_COOKIE) + \
        txn_id + attr


class StunResponder(threading.Thread):
    def __init__(self, policy="eim", ext_ip="203.0.113.9", fixed_port=41000):
        super().__init__(daemon=True, name="stun-" + policy)
        assert policy in ("eim", "edm")
        self.policy = policy
        self.ext_ip = ext_ip
        self.fixed_port = fixed_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))  # loopback ephemeral ONLY
        self.port = self.sock.getsockname()[1]
        self.mappings = {}  # (src_ip, src_port) -> (mapped_ip, mapped_port)
        self.stop_evt = threading.Event()

    def _mapped_for(self, src, dst_port):
        if self.policy == "eim":
            return self.ext_ip, self.fixed_port
        h = int(hashlib.sha256(("%s:%d" % (src[0], dst_port)).encode()).hexdigest(), 16)
        return self.ext_ip, 40000 + (h % 2000)

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = parse_binding_request(data)
            if parsed is None:
                continue
            _t, txn = parsed
            mapped_ip, mapped_port = self._mapped_for(addr, self.port)
            self.mappings[addr] = (mapped_ip, mapped_port)
            self.sock.sendto(build_binding_response(txn, mapped_ip, mapped_port), addr)

    def stop(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=2)


def stun_binding_request(txn_id=None):
    """Craft a minimal Binding Request."""
    if txn_id is None:
        txn_id = bytes(range(12))
    return struct.pack("!HHI", STUN_BINDING_REQ, 0, MAGIC_COOKIE) + txn_id


def query_mapping(server_port, src_port=0, txn_id=None):
    """One-shot client: returns (mapped_ip, mapped_port) from the response."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", src_port))
    s.settimeout(3)
    s.sendto(stun_binding_request(txn_id), ("127.0.0.1", server_port))
    data, _ = s.recvfrom(4096)
    s.close()
    if len(data) < 32:
        raise ValueError("short STUN response")
    mtype, mlen, cookie = struct.unpack("!HHI", data[:8])
    if mtype != STUN_BINDING_RESP or cookie != MAGIC_COOKIE:
        raise ValueError("not a binding response")
    # first attribute starts at offset 20
    atype, alen = struct.unpack("!HH", data[20:24])
    if atype != ATTR_XOR_MAPPED_IPV4:
        raise ValueError("no XOR-MAPPED-ADDRESS")
    # attr at offset 20: type(2) len(2) resv(1) family(1) xor-port(2) xor-addr(4)
    port_x = struct.unpack("!H", data[26:28])[0]
    xor_ip = data[28:32]
    ip = socket.inet_ntoa(bytes(b ^ c for b, c in
                                zip(xor_ip, struct.pack("!I", MAGIC_COOKIE))))
    return ip, port_x ^ (MAGIC_COOKIE >> 16)
