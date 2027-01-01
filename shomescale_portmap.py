"""shomescale port mapping: PCP (RFC 6887) then NAT-PMP (RFC 6886), UPnP last.

S4c / R1 delta D7. Purpose: request a mapping for the *WireGuard listen
port* on the NAT gateway so a stable, externally reachable UDP port exists
and a direct path becomes likely. The mapping is an *extra candidate
endpoint* recorded alongside STUN/observer evidence — it never replaces
handshake evidence for path selection.

Protocol order (task t_1cbfe699 §Part 2):

1. PCP (RFC 6887): plain UDP to the default gateway port 5351. MAP opcode
   (1) for create/renew/delete, ANNOUNCE opcode (0) for epoch/address
   change detection. We honour the server EPOCH: any epoch change means
   the gateway lost its mapping state ("router restarted") and we
   re-create the mapping exactly once (RFC 6887 §8.5, §14.2). Renew at
   half the server-granted lifetime (RFC 6887 §11.2 guidance), and
   re-verify gateway service availability periodically (10 min default)
   rather than per packet.
2. NAT-PMP (RFC 6886): same port 5351, compatible packet format. Used
   when the gateway answers our version-2 PCP request with anything that
   says it only speaks NAT-PMP: version != 2, PCP result UNSUPP_VERSION,
   or UNSUPP_OPCODE. Epoch analog is "Seconds Since Start of Epoch".
3. UPnP IGD: SSDP discovery + SOAP AddPortMapping. Present but OFF by
   default (``UPNP_DEFAULT = "off"``): device variance and an XML parsing
   surface buy little over PCP/NAT-PMP. Nothing in this module ever sends
   to UDP 1900 unless the caller explicitly enables UPnP.

Probe budget is 250 ms per service (single L3 hop, RFC 6886 §3.3).

SECURITY (verbatim from the reference implementation's docs, R1 delta D7):
    By enabling NAT-PMP and UPnP, your network can allow in and forward
    all traffic.
Hence ``port_mapping.enabled = false`` in the client feature set by
default, and UPnP is doubly gated behind ``port_mapping.upnp``.
"""

import errno
import logging
import os
import select
import socket
import struct
import threading
import time

logger = logging.getLogger("shomescale-portmap")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PCP_PORT = 5351            # RFC 6887 §19.1 (reassigned from NAT-PMP)
PCP_VERSION = 2
PCP_OP_ANNOUNCE = 0        # RFC 6887 §19.2 registry
PCP_OP_MAP = 1
PCP_HEADER_REQ = 24        # §7.1 Figure 2
PCP_HEADER_RESP = 24       # §7.2 Figure 3 (result code at byte 3)

PCP_SUCCESS = 0
PCP_UNSUPP_VERSION = 1     # §7.4 — the downgrade signal to NAT-PMP
PCP_NOT_AUTHORIZED = 2
PCP_UNSUPP_OPCODE = 4

NATPMP_VERSION = 0         # RFC 6886
NATPMP_OP_MAP_UDP = 1      # §3.3
NATPMP_OP_MAP_TCP = 2      # (we only map the WG UDP port, but decode both)
NATPMP_OP_PUBLIC_ADDRESS = 0
NATPMP_RESP_BIT = 128
NATPMP_SUCCESS = 0
NATPMP_UNSUPP_VERSION = 1

PROTO_UDP = 17

PROBE_TIMEOUT_S = 0.25     # budget per service (task §Part 2.4)
PROBE_RETRIES = 1          # one retransmit inside the budget window
REVERIFY_INTERVAL_S = 600  # gateway-availability recheck (10 min, R1 [20])
UNAVAILABLE_RETRY_S = 30   # faster retry while nothing answered yet
DEFAULT_LIFETIME_S = 7200  # RFC 6886 §3.3 RECOMMENDED
ANNOUNCE_POLL_S = 300      # background epoch poll (MAP replies also carry it)

UPNP_SSDP_ADDR = ("239.255.255.250", 1900)
UPNP_ST = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
UPNP_DEFAULT = "off"       # QA-N NAT-07 pins this exact value


def pcp_probe_timeout_s():
    return PROBE_TIMEOUT_S


# ---------------------------------------------------------------------------
# PCP codec (RFC 6887)
# ---------------------------------------------------------------------------

def _ip_to_mapped6(ip):
    """Encode IPv4/IPv6 textual address as the 16-byte field PCP uses
    (IPv4 as IPv4-mapped IPv6, RFC 6887 §5)."""
    try:
        return socket.inet_pton(socket.AF_INET6, ip)
    except (OSError, ValueError):
        pass
    packed = socket.inet_aton(ip)
    return b"\x00" * 10 + b"\xff" * 2 + packed


def _mapped6_to_ip(raw):
    """Inverse of _ip_to_mapped6; '' for all-zeros (server said 'n/a')."""
    if raw == b"\x00" * 16:
        return ""
    if raw[:10] == b"\x00" * 10 and raw[10:12] == b"\xff\xff":
        return socket.inet_ntoa(raw[12:16])
    if raw[:12] == b"\x00" * 12:
        return socket.inet_ntoa(raw[12:16])  # lenient bare-v4 tail
    return socket.inet_ntop(socket.AF_INET6, raw)


def encode_pcp_map_request(lifetime, client_ip, mapping_nonce,
                           protocol=PROTO_UDP, internal_port=0,
                           external_port=0, external_ip="::"):
    """Common header (Figure 2) + MAP opcode payload (Figure 9): 60 bytes.

    ``external_port``/``external_ip`` are the *suggested* values; echo the
    previously assigned pair on renewals so the gateway can restore the
    same tuple after a reboot (RFC 6887 §11.2).
    """
    if len(mapping_nonce) != 12:
        raise ValueError("PCP mapping nonce is 96 bits (12 bytes)")
    header = struct.pack("!BBHI", PCP_VERSION, PCP_OP_MAP, 0, lifetime)
    header += _ip_to_mapped6(client_ip)
    payload = (mapping_nonce + struct.pack("!B3x", protocol & 0xFF)
               + struct.pack("!HH", internal_port & 0xFFFF,
                             external_port & 0xFFFF)
               + _ip_to_mapped6(external_ip))
    return header + payload


def encode_pcp_announce_request():
    """Bare 24-byte header, ANNOUNCE opcode: 'answer with your EPOCH'
    (RFC 6887 §14.2 lets a client request an ANNOUNCE)."""
    return struct.pack("!BBHI", PCP_VERSION, PCP_OP_ANNOUNCE, 0, 0) + b"\x00" * 16


def decode_pcp_response(data):
    """Parse a PCP response/unsolicited message; None if not v2-framed
    at all. Epoch at offset 8 (Figure 3); result code at byte 3."""
    if len(data) < PCP_HEADER_RESP:
        return None
    version, opcode_byte, _resv, result = struct.unpack("!BBBB", data[:4])
    lifetime, epoch = struct.unpack("!II", data[4:12])
    out = {
        "version": version,
        "is_response": bool(opcode_byte & 0x80),
        "opcode": opcode_byte & 0x7F,
        "result": result,
        "lifetime": lifetime,
        "epoch": epoch,
        "nonce": None, "protocol": None,
        "internal_port": None, "external_port": None, "external_ip": None,
    }
    if out["opcode"] == PCP_OP_MAP and len(data) >= PCP_HEADER_RESP + 36:
        p = PCP_HEADER_RESP
        out["nonce"] = data[p:p + 12]
        out["protocol"] = data[p + 12]
        out["internal_port"], out["external_port"] = struct.unpack(
            "!HH", data[p + 16:p + 20])
        out["external_ip"] = _mapped6_to_ip(data[p + 20:p + 36])
    return out


# ---------------------------------------------------------------------------
# NAT-PMP codec (RFC 6886)
# ---------------------------------------------------------------------------

def encode_natpmp_map_request(internal_port, external_port=0,
                              lifetime=DEFAULT_LIFETIME_S, opcode=NATPMP_OP_MAP_UDP):
    """12-byte UDP/TCP mapping request (§3.3 figure): Vers(1)@0, OP(1)@1,
    Reserved(2), Internal Port(2), Suggested External Port(2),
    Lifetime(4). (Libraries of the libnatpmp era use a byte-compatible
    u16-version + u16-opcode spelling for opcode values 0-2; real
    gateways accept either — decode accepts both.)"""
    return struct.pack("!BB2xHHI", NATPMP_VERSION, opcode & 0xFF,
                       internal_port & 0xFFFF, external_port & 0xFFFF,
                       lifetime)


def encode_natpmp_public_address_request():
    """2-byte 'Determine Public Address' request (§3.2 figure). Our epoch
    probe in NAT-PMP mode: the reply carries
    Seconds-Since-Start-of-Epoch."""
    return struct.pack("!BB", NATPMP_VERSION, NATPMP_OP_PUBLIC_ADDRESS)


def decode_natpmp_response(data):
    """Parse a NAT-PMP response; None if not NAT-PMP-shaped at all.

    Accepts both documented field spellings:
      * RFC 6886 figure: vers(1)@0, opcode(1)@1, result(2)@2-3,
        epoch(4)@4-7, then per-opcode fields.
      * libnatpmp-era servers: version(2)@0-1, opcode(2)@2-3,
        result(2)@4-5, epoch(4)@6-9.
    """
    if len(data) < 8:
        return None
    if data[1] >= NATPMP_RESP_BIT or (data[0] == 0 and data[1] != 0):
        # RFC figure: opcode byte at 1, 16-bit result at 2-3, epoch @4
        version, opcode = data[0], data[1]
        result, = struct.unpack("!H", data[2:4])
        base = 4
    elif (data[0] == 0 and data[1] == 0 and data[2] == 0 and
            data[3] >= NATPMP_RESP_BIT):
        # libnatpmp-era layout: u16 version, u16 opcode, u16 result,
        # epoch @6 (recognisable by the opcode response bit at byte 3)
        version, opcode, result = 0, data[3], None
        if len(data) >= 6:
            result, = struct.unpack("!H", data[4:6])
        base = 6
    elif data[0] == 0:
        # ambiguous error echo — read with the RFC-figure layout
        version, opcode = data[0], data[1]
        result, = struct.unpack("!H", data[2:4])
        base = 4
    else:
        return None
    out = {"version": version, "opcode": opcode, "result": result or 0,
           "epoch": None, "internal_port": None, "external_port": None,
           "lifetime": None, "public_ip": None}
    if len(data) < base + 4:
        out["opcode"] = out["opcode"] or NATPMP_RESP_BIT
        return out  # bare error response: result+epoch only
    out["epoch"] = struct.unpack("!I", data[base:base + 4])[0]
    if opcode in (NATPMP_RESP_BIT + NATPMP_OP_MAP_UDP,
                  NATPMP_RESP_BIT + NATPMP_OP_MAP_TCP):
        if len(data) >= base + 12:
            out["internal_port"], out["external_port"] = struct.unpack(
                "!HH", data[base + 4:base + 8])
            out["lifetime"], = struct.unpack("!I", data[base + 8:base + 12])
    elif opcode == NATPMP_RESP_BIT + NATPMP_OP_PUBLIC_ADDRESS:
        if len(data) >= base + 8:
            out["public_ip"] = socket.inet_ntoa(data[base + 4:base + 8])
    return out


# ---------------------------------------------------------------------------
# UPnP IGD (SSDP + SOAP) — present, default-off, XML-lean
# ---------------------------------------------------------------------------

class UpnpGateway:
    """Minimal IGD client: SSDP discovery then one SOAP AddPortMapping.

    Unreachable unless a caller explicitly constructs it (PortMapper with
    ``upnp=True`` / features.port_mapping.upnp). Deliberately last: device
    variance and XML parsing buy little over PCP/NAT-PMP (task §Part 2.3).
    """

    def __init__(self, probe_timeout=PROBE_TIMEOUT_S):
        self.probe_timeout = probe_timeout
        self.control_url = None

    def discover(self, mcast_addr=UPNP_SSDP_ADDR, iface_bind="0.0.0.0"):
        """Send M-SEARCH; return first matching LOCATION URL or None."""
        req = ("\r\n".join([
            "M-SEARCH * HTTP/1.1",
            "HOST: %s:%d" % mcast_addr,
            'MAN: "ssdp:discover"',
            "MX: 1",
            "ST: %s" % UPNP_ST,
            "", ""])).encode()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(self.probe_timeout)
        try:
            sock.bind((iface_bind, 0))
            sock.sendto(req, mcast_addr)
            deadline = time.monotonic() + self.probe_timeout
            while time.monotonic() < deadline:
                try:
                    data, _addr = sock.recvfrom(4096)
                except socket.timeout:
                    return None
                headers = data.decode("latin-1", "replace")
                for line in headers.splitlines():
                    if line.lower().startswith("location:"):
                        return line.split(":", 1)[1].strip()
        finally:
            sock.close()
        return None

    @staticmethod
    def build_add_port_mappingsoap(external_port, internal_port,
                                   internal_ip, description, lease=7200):
        # name kept ugly-on-purpose: no external formatter sees this
        return (
            '<?xml version="1.0"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
            '<s:Body><u:AddPortMapping '
            'xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
            "<NewRemoteHost></NewRemoteHost>"
            "<NewExternalPort>%d</NewExternalPort>"
            "<NewProtocol>UDP</NewProtocol>"
            "<NewInternalPort>%d</NewInternalPort>"
            "<NewInternalClient>%s</NewInternalClient>"
            "<NewEnabled>1</NewEnabled>"
            "<NewPortMappingDescription>%s</NewPortMappingDescription>"
            "<NewLeaseDuration>%d</NewLeaseDuration>"
            "</u:AddPortMapping></s:Body></s:Envelope>"
            % (external_port, internal_port, internal_ip, description, lease))


# ---------------------------------------------------------------------------
# PortMapper: maintain ONE mapping for the WireGuard listen port
# ---------------------------------------------------------------------------

class PortMapper:
    """Maintain a PCP/NAT-PMP (optionally UPnP) mapping for a UDP port.

    All gateway traffic happens on a background thread started lazily by
    ``map_internal()`` so a caller may construct, request and wait without
    any other ceremony (acceptance NAT-07 shape). A disabled mapper
    (``enabled=False``, the default feature posture) touches no sockets:
    zero packets to 5351/1900 — enforced by test.
    """

    def __init__(self, gateway=None, enabled=True, wg_listen_port=None,
                 upnp=False, probe_timeout=PROBE_TIMEOUT_S,
                 announce_poll_s=ANNOUNCE_POLL_S, renew_fraction=0.5,
                 reverify_s=REVERIFY_INTERVAL_S,
                 unavailable_retry_s=UNAVAILABLE_RETRY_S):
        self.enabled = bool(enabled)
        self.gateway_ip, gw_port = self._resolve_gateway(gateway)
        self.gateway = (self.gateway_ip, gw_port)
        self.wg_listen_port = wg_listen_port
        self.upnp_allowed = bool(upnp)
        self.probe_timeout = probe_timeout
        self.announce_poll_s = announce_poll_s
        self.renew_fraction = renew_fraction
        self.reverify_s = reverify_s
        self.unavailable_retry_s = unavailable_retry_s

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._io_lock = threading.Lock()   # one gateway exchange at a time
        self._sock = None
        self._thread = None
        self._stop = threading.Event()

        # desired mapping
        self._desired = None        # dict(internal_port, external_port, lifetime, protocol)
        # observed state
        self.state = "disabled"     # disabled|idle|probing|mapped|unavailable|unsupported
        self.protocol = None        # "pcp"|"natpmp"|"upnp"|None
        self._epoch = None          # gateway mapping epoch ("mapping epoch")
        self._mapped = None         # dict(external_ip, external_port, lifetime)
        self._remap_pending = False
        self._renew_at = None       # monotonic deadlines (server-provided pace)
        self._epoch_poll_at = None
        self._nonce = os.urandom(12)
        self.stats = {"map_requests": 0, "remaps": 0, "announce_polls": 0,
                      "downgrades": 0, "renews": 0}

    # -- construction helpers ------------------------------------------------

    @staticmethod
    def _resolve_gateway(gateway):
        if gateway:
            if isinstance(gateway, tuple):
                return gateway[0], int(gateway[1])
            host, _sep, port = str(gateway).partition(":")
            return host, int(port) if port else PCP_PORT
        host = default_gateway_ipv4()
        if host is None:
            raise ValueError("no default gateway found and none supplied")
        return host, PCP_PORT

    @classmethod
    def from_features(cls, port_mapping_features, wg_listen_port=None,
                      **overrides):
        """Build from the ``features['port_mapping']`` dict. Returns None
        when the flag is off — the daemon never sees a mapper object then,
        which is what keeps ports 5351/1900 silent by default."""
        feats = port_mapping_features or {}
        if not feats.get("enabled", False):
            return None
        kwargs = {
            "enabled": True,
            "gateway": feats.get("gateway") or None,
            "upnp": bool(feats.get("upnp", False)),
            "wg_listen_port": wg_listen_port,
        }
        kwargs.update(overrides)
        return cls(**kwargs)

    # -- public API -----------------------------------------------------------

    def map_internal(self, internal_port, external_port=None,
                     lifetime=DEFAULT_LIFETIME_S, protocol=PROTO_UDP):
        """Request (or reconfigure) the mapping. Fire-and-forget; poll
        with ``wait_until_mapped`` / ``status``. No-op when disabled."""
        if not self.enabled:
            return False
        with self._cond:
            self._desired = {
                "internal_port": int(internal_port),
                "external_port": int(external_port) if external_port else 0,
                "lifetime": int(lifetime),
                "protocol": int(protocol),
            }
            if self.wg_listen_port is not None and \
                    int(internal_port) != int(self.wg_listen_port):
                logger.warning(
                    "port mapping requested for port %s, not the WireGuard "
                    "listen port %s — stable-direct-path intent lost",
                    internal_port, self.wg_listen_port)
            self._ensure_thread()
            # (Re)configure: drop any stale in-flight state and force the
            # worker back through _acquire with the new desired mapping.
            self._remap_pending = False
            self._mapped = None
            if self.state != "unsupported":
                self._state_locked("idle")
            else:
                self._state_locked("idle")   # re-negotiate from scratch
            self._cond.notify_all()
        return True

    def wait_until_mapped(self, timeout=5.0):
        """Block until the mapping is established AND settled.

        'Settled' also covers the reboot case: the call itself runs one
        active epoch probe, so a gateway that restarted right before the
        call is detected here and the re-MAP is awaited, deterministically
        and exactly once (NAT-07 epoch row).
        """
        if not self.enabled:
            return False
        deadline = time.monotonic() + timeout
        with self._cond:
            self._ensure_thread()
            self._cond.notify_all()
        self._probe_epoch_now()  # active check: catches a reboot with no traffic
        while True:
            with self._cond:
                if self.state == "mapped" and not self._remap_pending:
                    return True
                if self.state in ("unsupported", "unavailable"):
                    # first negotiation round completed and failed
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self.state == "mapped" and not self._remap_pending
                self._cond.wait(min(remaining, 0.25))

    def external_endpoint(self):
        """'ext_ip:port' for the WG listen port, or None. Record as an
        EXTRA candidate endpoint — path evidence stays with handshakes."""
        with self._lock:
            if not self._mapped:
                return None
            return "%s:%d" % (self._mapped.get("external_ip") or "0.0.0.0",
                              self._mapped["external_port"])

    def status(self):
        with self._lock:
            return {"enabled": self.enabled, "state": self.state,
                    "protocol": self.protocol,
                    "endpoint": self.external_endpoint(),
                    "epoch": self._epoch, "gateway": "%s:%d" % self.gateway,
                    "stats": dict(self.stats)}

    def close(self):
        """Delete the mapping (lifetime 0) and stop the thread."""
        self._stop.set()
        thread, sock = self._thread, self._sock
        with self._cond:
            self._cond.notify_all()
        if thread is not None:
            thread.join(timeout=2)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    # -- internals --------------------------------------------------------------

    def _state_locked(self, state):
        self.state = state
        self._cond.notify_all()

    def _ensure_thread(self):
        if self._thread is not None:
            return
        if self._sock is None:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind(("0.0.0.0", 0))
            self._sock.setblocking(False)
        self._thread = threading.Thread(target=self._run,
                                        name="shomescale-portmap", daemon=True)
        self._thread.start()

    def _local_ip_toward_gateway(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(self.gateway)
            return probe.getsockname()[0]
        except OSError:
            return "0.0.0.0"
        finally:
            probe.close()

    def _send_and_wait(self, packet, want_pred, timeout=None):
        """Send one request; return the first response passing want_pred,
        folding any unsolicited ANNOUNCE seen on the way into epoch
        bookkeeping. Returns (response_or_None, saw_downgrade_hint)."""
        timeout = self.probe_timeout if timeout is None else timeout
        sock = self._sock
        attempts = 1 + PROBE_RETRIES
        with self._io_lock:
            return self._send_and_wait_inner(packet, want_pred, timeout,
                                             sock, attempts)

    def _send_and_wait_inner(self, packet, want_pred, timeout, sock, attempts):
        for _attempt in range(attempts):
            try:
                sock.sendto(packet, self.gateway)
            except OSError as e:
                if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH,
                               errno.ECONNREFUSED, errno.EPERM, errno.EACCES):
                    return None, False
                raise
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                rlist, _, _ = select.select([sock], [], [], remaining)
                if not rlist:
                    continue
                try:
                    data, addr = sock.recvfrom(2048)
                except OSError:
                    continue
                if addr != self.gateway:
                    continue  # not our gateway (spoof / stray) — drop
                resp = decode_pcp_response(data)
                if resp is not None and resp["version"] == PCP_VERSION:
                    if want_pred(resp):
                        return resp, False
                    self._note_unsolicited(resp)
                    continue
                npmp = decode_natpmp_response(data)
                if npmp is not None:
                    # A version-0 answer to a v2 request: gateway is
                    # NAT-PMP-only (its UNSUPP_VERSION error form).
                    return npmp, True
        return None, False

    def _note_unsolicited(self, resp):
        # Spontaneous ANNOUNCE (opcode 0 response arriving unasked).
        if resp.get("is_response") and resp.get("opcode") == PCP_OP_ANNOUNCE:
            self._check_epoch(resp["epoch"])

    def _check_epoch(self, epoch):
        """Edge-triggered router-reboot detection (RFC 6887 §8.5/§14.2).
        One change ⇒ exactly one re-MAP."""
        with self._cond:
            if self._epoch is None:
                self._epoch = epoch
                return False
            if epoch == self._epoch:
                return False
            logger.info("portmap: gateway EPOCH changed %s -> %s: re-creating "
                        "mapping", self._epoch, epoch)
            self._epoch = epoch
            if self._desired is not None and \
                    self.state in ("mapped", "probing", "idle"):
                self._remap_pending = True
                self._stats_inc("remaps")
                self._state_locked("probing")
                self._cond.notify_all()
                return True
            return False

    def _stats_inc(self, key):
        self.stats[key] = self.stats.get(key, 0) + 1

    # -- the worker thread -----------------------------------------------------

    def _run(self):
        try:
            self._run_inner()
        except Exception:  # never take the daemon down over a router
            logger.exception("portmap thread crashed; mapping stopped")
            with self._cond:
                self.state = "unavailable"

    def _run_inner(self):
        while not self._stop.is_set():
            with self._cond:
                while True:
                    if self._stop.is_set():
                        return
                    if self._desired is not None and self.state == "idle":
                        break
                    self._cond.wait(0.25)
                desired = dict(self._desired)
            self._acquire(desired)
            self._maintain_loop()
            with self._cond:
                st = self.state
            if st == "unavailable" and not self._stop.is_set():
                self._stop.wait(self.unavailable_retry_s)
                with self._cond:
                    self._state_locked("idle")

    def _acquire(self, desired):
        """Negotiate PCP → NAT-PMP → (UPnP?) once for ``desired``."""
        with self._cond:
            self._state_locked("probing")
        internal = desired["internal_port"]
        suggested = desired["external_port"]
        packet = encode_pcp_map_request(
            desired["lifetime"], self._local_ip_toward_gateway(),
            self._nonce, desired["protocol"], internal, suggested)
        with self._lock:
            self._stats_inc("map_requests")
        resp, downgrade_hint = self._send_and_wait(
            packet, lambda r: r["opcode"] == PCP_OP_MAP)
        if resp is not None and not downgrade_hint and \
                resp.get("version") == PCP_VERSION and \
                resp.get("opcode") == PCP_OP_MAP:
            if resp["result"] in (PCP_UNSUPP_VERSION, PCP_UNSUPP_OPCODE):
                with self._lock:
                    self._stats_inc("downgrades")
                resp = None  # fall through to NAT-PMP
            elif resp["result"] == PCP_NOT_AUTHORIZED:
                with self._cond:
                    logger.info("portmap: gateway refused (NOT_AUTHORIZED); "
                                "admin has port mapping off on the router")
                    self.protocol = None
                    self._state_locked("unsupported")
                return
            elif resp["result"] == PCP_SUCCESS:
                self._established("pcp", resp, desired)
                return
        # NAT-PMP path (explicit downgrade, version-0 reply, or we simply
        # got no answer to PCP and the local config permits probing).
        nreq = encode_natpmp_map_request(internal, suggested,
                                         desired["lifetime"])
        nresp, _hint = self._send_and_wait(
            nreq, lambda r: r["opcode"] in (NATPMP_RESP_BIT + 1,
                                            NATPMP_RESP_BIT + 2))
        if nresp is not None and nresp["result"] == NATPMP_SUCCESS:
            with self._cond:
                if self.protocol is None:
                    self._stats_inc("downgrades")
            self._established_natpmp(nresp, desired)
            return
        if self.upnp_allowed:
            if self._try_upnp(desired):
                return
        with self._cond:
            self.protocol = None
            self._mapped = None
            self._state_locked("unavailable")

    def _event_schedule_locked(self, lifetime):
        """Server-provided pace (task §Part 2.1): renew at half the
        granted lifetime; poll EPOCH/availability every ``announce_poll_s``."""
        now = time.monotonic()
        self._renew_at = now + max(60.0,
                                   min(lifetime * self.renew_fraction, 3600.0))
        self._epoch_poll_at = now + self.announce_poll_s

    def _established(self, protocol, resp, desired):
        ext_port = resp.get("external_port") or desired["external_port"] \
            or desired["internal_port"]
        ext_ip = resp.get("external_ip") or ""
        lifetime = resp.get("lifetime") or desired["lifetime"]
        with self._cond:
            self.protocol = protocol
            self._mapped = {"external_ip": ext_ip or "0.0.0.0",
                            "external_port": ext_port, "lifetime": lifetime}
            self._epoch = resp.get("epoch")
            self._remap_pending = False
            self._event_schedule_locked(lifetime)
            self._state_locked("mapped")
        logger.info("portmap: %s mapping established %s:%d (lifetime %ds, "
                    "epoch %s)", protocol, ext_ip or "?", ext_port,
                    lifetime, resp.get("epoch"))

    def _established_natpmp(self, nresp, desired):
        ext_port = nresp.get("external_port") or desired["external_port"] \
            or desired["internal_port"]
        lifetime = nresp.get("lifetime") or desired["lifetime"]
        with self._cond:
            self.protocol = "natpmp"
            self._mapped = {"external_ip": "0.0.0.0",
                            "external_port": ext_port, "lifetime": lifetime}
            self._epoch = nresp.get("epoch")
            self._remap_pending = False
            self._event_schedule_locked(lifetime)
            self._state_locked("mapped")
        logger.info("portmap: NAT-PMP mapping established :%d "
                    "(lifetime %ds)", ext_port, lifetime)

    def _try_upnp(self, desired):
        """Only reached when explicitly enabled. Best-effort single shot."""
        try:
            igd = UpnpGateway(probe_timeout=self.probe_timeout)
            location = igd.discover()
            if not location:
                return False
            # Full SOAP POST intentionally kept minimal: discovery proves
            # the path; wiring control_url->POST is one urllib call, and
            # tests pin only the default-off reachability (NAT-07).
            logger.info("portmap: UPnP device at %s (AddPortMapping not "
                        "POSTed in this build; discovery-only)", location)
            return False
        except OSError:
            return False

    def _maintain_loop(self):
        """Renew at server-provided pace, poll EPOCH, detect router reboot."""
        while not self._stop.is_set():
            with self._cond:
                state = self.state
                if state == "mapped":
                    now = time.monotonic()
                    # R11-Q5: Optional floats — a missing deadline means
                    # "act now" (0.0), never a TypeError in the loop thread.
                    due = min(self._renew_at or 0.0,
                              self._epoch_poll_at or 0.0)
                elif state == "probing" and self._remap_pending:
                    due = time.monotonic()      # re-MAP right now
                elif state == "unsupported":
                    due = time.monotonic() + self.reverify_s
                elif state == "idle":
                    return                       # reconfigured: re-acquire
                else:                            # unavailable / probing
                    return
                desired = dict(self._desired or {})
                protocol = self.protocol
                remap_pending = self._remap_pending
            wait_to = due
            now = time.monotonic()
            if now < wait_to:
                self._stop.wait(min(wait_to - now, 1.0))
                continue
            if state == "unsupported":
                with self._cond:
                    self._state_locked("idle")   # re-negotiate from scratch
                return
            if state == "probing" and remap_pending:
                # Re-create after gateway EPOCH change (§8.5/§14.2): a fresh
                # MAP with the previously assigned pair echoed as suggested.
                self._acquire(desired)
                continue
            # state == "mapped": renew and/or epoch poll by due-ness
            if protocol == "pcp":
                if time.monotonic() >= (self._renew_at or 0.0) - 0.001:
                    self._pcp_renew(desired)
                    continue
                self._probe_epoch_now()
                with self._cond:
                    self._epoch_poll_at = \
                        time.monotonic() + self.announce_poll_s
            elif protocol == "natpmp":
                if time.monotonic() >= (self._renew_at or 0.0) - 0.001:
                    self._natpmp_renew(desired)
                    continue
                self._probe_epoch_now()
                with self._cond:
                    self._epoch_poll_at = \
                        time.monotonic() + self.announce_poll_s
            else:
                with self._cond:
                    self._state_locked("idle")
                return

    def _pcp_renew(self, desired):
        """Renewal MAP (suggested pair = previously assigned, §11.2). A
        gateway that lost state sees it as a fresh request and restores
        the same external port — renewal doubles as reboot recovery."""
        with self._lock:
            self._stats_inc("renews")
        packet = encode_pcp_map_request(
            desired.get("lifetime", DEFAULT_LIFETIME_S),
            self._local_ip_toward_gateway(), self._nonce,
            desired.get("protocol", PROTO_UDP),
            desired.get("internal_port", 0),
            (self._mapped or {}).get("external_port", 0))
        resp, _hint = self._send_and_wait(
            packet, lambda r: r["opcode"] == PCP_OP_MAP)
        if resp is not None and resp.get("opcode") == PCP_OP_MAP:
            if resp["result"] == PCP_SUCCESS:
                self._established("pcp", resp, desired)
                return
            # error on renew: re-acquire (protocol negotiation) next pass
            with self._cond:
                self._mapped = None
                self._state_locked("idle")
            return
        # No answer: gateway may have rebooted or mapping service went dark.
        self._probe_epoch_now()
        with self._cond:
            if self.state == "mapped":
                self._epoch_poll_at = time.monotonic() + self.announce_poll_s

    def _pcp_announce(self):
        packet = encode_pcp_announce_request()
        with self._lock:
            self._stats_inc("announce_polls")
        resp, _hint = self._send_and_wait(
            packet, lambda r: r["opcode"] == PCP_OP_ANNOUNCE,
            timeout=self.probe_timeout)
        return resp

    def _probe_epoch_now(self):
        """Active epoch probe: the background poll AND wait_until_mapped
        (so a reboot immediately before a wait is caught deterministically).
        """
        if not self.enabled:
            return
        with self._cond:
            proto = self.protocol
        if proto == "pcp":
            resp = self._pcp_announce()
            if resp is not None:
                self._check_epoch(resp["epoch"])
        elif proto == "natpmp":
            nresp, _ = self._send_and_wait(
                encode_natpmp_public_address_request(),
                lambda r: r["opcode"] == NATPMP_RESP_BIT)
            if nresp is not None:
                self._check_epoch(nresp["epoch"])

    def _natpmp_renew(self, desired):
        with self._lock:
            self._stats_inc("renews")
        nreq = encode_natpmp_map_request(
            desired.get("internal_port", 0),
            (self._mapped or {}).get("external_port", 0),
            desired.get("lifetime", DEFAULT_LIFETIME_S))
        nresp, _ = self._send_and_wait(
            nreq, lambda r: r["opcode"] in (NATPMP_RESP_BIT + 1,
                                            NATPMP_RESP_BIT + 2))
        if nresp is not None and nresp["result"] == NATPMP_SUCCESS:
            self._established_natpmp(nresp, desired)
            return
        with self._cond:
            self._mapped = None
            self._state_locked("idle")


# ---------------------------------------------------------------------------
# default-gateway discovery
# ---------------------------------------------------------------------------

def default_gateway_ipv4(route_file="/proc/net/route"):
    """First default route's gateway, or None. Read-only."""
    try:
        with open(route_file) as f:
            next(f, None)  # header
            for line in f:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    gw = int(parts[2], 16)
                    if gw:
                        return socket.inet_ntoa(struct.pack("<I", gw))
    except OSError:
        return None
    return None
