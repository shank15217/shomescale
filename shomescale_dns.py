"""shomescale DNS server - authoritative responder for *.shomescale.

Correctness properties (P1, card t_9aad7f2f):
- In-zone names answer with AA set; out-of-zone names get REFUSED (rcode=5)
  with AA never set.
- Unsupported qtypes (AAAA/MX/TXT/...) on an existing in-zone name answer
  NOERROR with ANCOUNT=0 (NODATA), never NXDOMAIN. NXDOMAIN is reserved for
  names that do not exist in the zone.
- Names are case-insensitive, tolerate a trailing dot, and multi-label names
  resolve on their first label (node-1.tailnet.shomescale == node-1.shomescale).
- EDNS0 is honoured: the server advertises shared.DNS_MAX_UDP_SIZE and never
  sends a UDP response larger than min(own, client advertised size).
  Oversized UDP responses get TC=1; the full answer is served over TCP.
- Records are identity-stable: the store keeps entries for known peers
  regardless of online state (bounded by shared.DNS_RECORD_RETENTION).
- The listener binds loopback by default and answers only loopback plus the
  configured client allow-set; binding 0.0.0.0 is rejected (G4).
"""

import ipaddress
import logging
import selectors
import socket
import typing
import struct
import time

import shared

logger = logging.getLogger("shomescale-dns")

# UDP+TCP same-port bind retry budget (see DNSServer.run bind race note).
_BIND_RETRIES = 5

# DNS constants
TYPE_A = 1
TYPE_SOA = 6
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_OPT = 41
CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_REFUSED = 5
RCODE_NXDOMAIN = 3

FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_RD = 0x0100
FLAG_RA = 0x0080
FLAG_TC = 0x0002


def _encode_name(name):
    """Encode a dotted name as an absolute wire-format name."""
    out = b""
    for label in name.split("."):
        if not label:
            continue
        out += struct.pack("!B", len(label)) + label.encode("ascii")
    return out + b"\x00"


def _encode_question(name, qtype):
    return _encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


class DNSServer:
    """Authoritative DNS server for the shomescale zone (UDP + TCP)."""

    def __init__(
        self,
        store,
        port=shared.DEFAULT_DNS_PORT,
        bind="127.0.0.1",
        allow_clients=None,
        zone=shared.DNS_DOMAIN,
        ttl=shared.DNS_TTL,
        negative_ttl=shared.DNS_NEGATIVE_TTL,
        max_udp_size=shared.DNS_MAX_UDP_SIZE,
        apex_txt=None,
    ):
        self.store = store
        self.port = port
        self.zone = zone.lower().strip(".")
        self.ttl = int(ttl)
        self.negative_ttl = int(negative_ttl)
        self.max_udp_size = int(max_udp_size)
        self.apex_txt = apex_txt  # optional contact TXT served at the zone apex
        self.running = False
        self.udp_address = None
        self.tcp_address = None

        # G4: never listen on the wildcard address. Callers must bind a
        # concrete address (loopback by default) until per-source
        # authorisation (P5) lands.
        if bind in ("", "0.0.0.0", "::", None):
            raise ValueError(
                "DNSServer refuses to bind the wildcard address %r; "
                "bind loopback or an explicit interface address" % (bind,)
            )
        self.bind = bind
        if isinstance(allow_clients, str):
            allow_clients = [a for a in allow_clients.split(",") if a.strip()]
        self.allow_clients = list(allow_clients or [])
        self._nets = []
        for entry in self.allow_clients:
            try:
                self._nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                logger.warning("DNS allow-list: ignoring invalid entry %r", entry)

        # SOA RDATA used for authority sections (negative caching).
        self._soa_rdata = (
            _encode_name("ns1." + self.zone)
            + _encode_name("hostmaster." + self.zone)
            + struct.pack("!IIIII", 1, 10800, 3600, 604800, self.negative_ttl)
        )

    # ------------------------------------------------------------------
    # Client source authorisation (until per-source policy in P5)
    # ------------------------------------------------------------------

    def _client_allowed(self, source_ip):
        try:
            addr = ipaddress.ip_address(source_ip)
        except ValueError:
            return False
        if addr.is_loopback:
            return True
        if not self._nets:
            return False
        return any(addr in net for net in self._nets)

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    def _parse(self, data):
        """Parse a query. Returns (txid, domain, qtype, qbytes, client_udp, rd).

        client_udp is the EDNS0 advertised buffer size, or None when the
        client sent no OPT record. Returns None for anything that is not a
        well-formed single-question query.
        """
        if len(data) < 12:
            return None
        txid = data[0:2]
        flags = struct.unpack("!H", data[2:4])[0]
        if (flags >> 15) & 1:  # QR must be 0
            return None
        rd = bool(flags & FLAG_RD)
        qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", data[4:12])
        if qdcount != 1 or ancount or nscount:
            return None

        offset = 12
        labels = []
        while offset < len(data):
            length = data[offset]
            if length & 0xC0:  # compression pointers are illegal in questions
                return None
            if length == 0:
                offset += 1
                break
            if length > 63 or offset + 1 + length > len(data):
                return None
            labels.append(
                data[offset + 1 : offset + 1 + length].decode("ascii", "replace").lower()
            )
            offset += 1 + length
        else:
            return None  # no terminating root label

        if offset + 4 > len(data):
            return None
        qtype = struct.unpack("!H", data[offset : offset + 2])[0]
        qend = offset + 4
        qbytes = data[12:qend]

        client_udp = None
        if arcount:
            pos = qend
            while pos + 11 <= len(data):
                if data[pos] != 0:  # OPT has the root name; stop on anything else
                    break
                rtype, rclass, _, rdlength = struct.unpack(
                    "!HHIH", data[pos + 1 : pos + 11]
                )
                if pos + 11 + rdlength > len(data):
                    # D-QAD-1: RDATA overruns the datagram — malformed packet,
                    # drop it (same as the other truncated cases) instead of
                    # answering an unbounded-rdlength OPT.
                    return None
                if rtype == TYPE_OPT:
                    client_udp = rclass if rclass >= 512 else 512
                pos += 11 + rdlength

        return txid, ".".join(labels), qtype, qbytes, client_udp, rd

    def _parse_dns_query(self, data):
        """Legacy helper: returns (domain, qtype) or (None, None)."""
        parsed = self._parse(data)
        if parsed is None:
            return None, None
        return parsed[1], parsed[2]

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    def _resolve(self, domain, qtype):
        """Resolve a query name.

        Returns (rcode, authoritative, answers, authorities) where
        answers/authorities are lists of (rtype, ttl, rdata) tuples.
        """
        zone = self.zone
        soa_rr = [(TYPE_SOA, self.negative_ttl, self._soa_rdata)]

        if domain == zone:
            local = ""
        elif domain.endswith("." + zone):
            local = domain[: -len(zone) - 1]
        else:
            # Out of zone: we are not authoritative for anything else.
            return RCODE_REFUSED, False, [], []

        if local == "":
            # Zone apex exists: SOA always, TXT when configured, else NODATA.
            if qtype == TYPE_SOA:
                return RCODE_NOERROR, True, [(TYPE_SOA, self.negative_ttl, self._soa_rdata)], []
            if qtype == TYPE_TXT and self.apex_txt:
                return RCODE_NOERROR, True, [(TYPE_TXT, self.ttl, self._txt_rdata(self.apex_txt))], []
            return RCODE_NOERROR, True, [], soa_rr

        records = self.store.get_dns_records()
        ip = records.get(local)
        if ip is None:
            # Multi-label names resolve on their first label:
            # node-1.tailnet.shomescale == node-1.shomescale
            ip = records.get(local.split(".")[0])

        if ip is None:
            return RCODE_NXDOMAIN, True, [], soa_rr

        is_v6 = ":" in ip
        if qtype == TYPE_A and not is_v6:
            return RCODE_NOERROR, True, [(TYPE_A, self.ttl, socket.inet_aton(ip))], []
        if qtype == TYPE_AAAA and is_v6:
            # Dual-stack ready: real AAAA once the allocator emits v6.
            return (
                RCODE_NOERROR,
                True,
                [(TYPE_AAAA, self.ttl, socket.inet_pton(socket.AF_INET6, ip))],
                [],
            )
        # Existing name, unsupported type: NODATA, never NXDOMAIN.
        return RCODE_NOERROR, True, [], soa_rr

    @staticmethod
    def _txt_rdata(text):
        data = text.encode("utf-8")
        rdata = b""
        while data:
            chunk, data = data[:255], data[255:]
            rdata += struct.pack("!B", len(chunk)) + chunk
        return rdata or b"\x00"

    # ------------------------------------------------------------------
    # Response building
    # ------------------------------------------------------------------

    @staticmethod
    def _rr(rtype, ttl, rdata, name=b"\xc0\x0c"):
        return (
            name
            + struct.pack("!HHIH", rtype, CLASS_IN, ttl, len(rdata))
            + rdata
        )

    def _opt_rdata(self, advertise):
        # Root name, TYPE OPT, advertised size, no extended flags.
        return b"\x00" + struct.pack("!HHIH", TYPE_OPT, advertise, 0, 0)

    def build_response(self, data, over_tcp=False):
        """Build the response for a raw query. Returns bytes or None."""
        parsed = self._parse(data)
        if parsed is None:
            return None
        txid, domain, qtype, qbytes, client_udp, rd = parsed

        rcode, aa, answers, authorities = self._resolve(domain.strip("."), qtype)

        flags = FLAG_QR | FLAG_RA | (FLAG_RD if rd else 0) | (FLAG_AA if aa else 0)
        opt = b""
        if client_udp is not None:
            opt = self._opt_rdata(min(self.max_udp_size, client_udp))

        def assemble(rc, ans, auth, ancount, nscount):
            header = struct.pack(
                "!HHHHHH",
                0,  # txid patched below
                flags,
                1,
                ancount,
                nscount,
                1 if opt else 0,
            )
            body = b"".join(self._rr(t, ttl, rd_) for (t, ttl, rd_) in ans)
            body += b"".join(self._rr(t, ttl, rd_) for (t, ttl, rd_) in auth)
            resp = header + qbytes + body + opt
            return txid + resp[2:]

        response = assemble(
            rcode, answers, authorities, len(answers), len(authorities)
        )
        # Patch rcode into the low 4 bits of the flags field.
        flags_with_rcode = flags | rcode
        response = (
            response[0:2]
            + struct.pack("!H", flags_with_rcode)
            + response[4:]
        )

        if over_tcp:
            return response  # TCP never truncates

        cap = client_udp if client_udp is not None else 512
        cap = min(cap, self.max_udp_size)
        if len(response) > cap:
            # TC=1: question (+OPT) only; client retries over TCP.
            header = struct.pack(
                "!HHHHHH", 0, flags_with_rcode | FLAG_TC, 1, 0, 0, 1 if opt else 0
            )
            response = txid + header[2:] + qbytes + opt
        return response

    def _build_dns_response(self, txid, domain, ip_address, authoritative=False):
        """Legacy helper used by tests: build an A/NXDOMAIN response."""
        qbytes = _encode_question(domain, TYPE_A)
        flags = FLAG_QR | FLAG_RA | FLAG_RD | (FLAG_AA if authoritative else 0)
        if ip_address is None:
            flags |= RCODE_NXDOMAIN
            authority = self._rr(TYPE_SOA, self.negative_ttl, self._soa_rdata)
            header = struct.pack("!HHHHHH", txid, flags, 1, 0, 1, 0)
            return header + qbytes + authority
        rdata = socket.inet_pton(socket.AF_INET6, ip_address) if ":" in ip_address \
            else socket.inet_aton(ip_address)
        rtype = TYPE_AAAA if ":" in ip_address else TYPE_A
        answer = self._rr(rtype, self.ttl, rdata)
        header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
        return header + qbytes + answer

    # ------------------------------------------------------------------
    # Socket loop
    # ------------------------------------------------------------------

    def handle_message(self, data, addr, over_tcp=False):
        """Full request path with source authorisation. None = drop."""
        if not self._client_allowed(addr[0]):
            logger.info("DNS: dropped query from unconfigured source %s", addr[0])
            return None
        return self.build_response(data, over_tcp=over_tcp)

    def _serve_tcp_conn(self, conn, addr):
        """One DNS-over-TCP exchange (2-byte length prefix), then close."""
        try:
            conn.settimeout(2.0)
            buf = b""
            while len(buf) < 2:
                chunk = conn.recv(2 - len(buf))
                if not chunk:
                    return
                buf += chunk
            (msg_len,) = struct.unpack("!H", buf[0:2])
            if msg_len == 0 or msg_len > 65535:
                return
            while len(buf) < 2 + msg_len:
                chunk = conn.recv(2 + msg_len - len(buf))
                if not chunk:
                    return
                buf += chunk
            query = buf[2 : 2 + msg_len]
            response = self.handle_message(query, addr, over_tcp=True)
            if response is None:
                return
            payload = struct.pack("!H", len(response)) + response
            sent = 0
            conn.setblocking(False)
            retries = 0
            while sent < len(payload):
                try:
                    sent += conn.send(payload[sent:])
                except BlockingIOError:
                    retries += 1
                    if retries > 400:
                        return
                    time.sleep(0.005)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def run(self):
        # When port 0 was requested, TCP must reuse UDP's OS-assigned port so
        # both listeners answer on the same port number. That pairing is a
        # TOCTOU race: the OS can hand UDP an ephemeral port that is already
        # occupied on the TCP side (parallel test suites trip it, and a busy
        # host can too). Retry the whole UDP+TCP bind pair; a fresh UDP bind
        # gets a fresh port, so a retry almost always lands.
        for attempt in range(_BIND_RETRIES):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind((self.bind, self.port))
            udp.setblocking(False)
            bound_port = udp.getsockname()[1]

            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind((self.bind, bound_port))
                break
            except OSError:
                udp.close()
                tcp.close()
                if attempt == _BIND_RETRIES - 1:
                    raise

        tcp.listen(16)
        tcp.setblocking(False)

        # tcp_address first: tests poll udp_address as the ready-signal and
        # expect tcp_address to be valid once it is set.
        self.tcp_address = tcp.getsockname()
        self.udp_address = udp.getsockname()
        self.running = True
        logger.info(
            "DNS server listening on %s:%d (udp+tcp)", self.bind, self.udp_address[1]
        )

        sel = selectors.DefaultSelector()
        sel.register(udp, selectors.EVENT_READ, "udp")
        sel.register(tcp, selectors.EVENT_READ, "tcp")
        try:
            while self.running:
                for key, _ in sel.select(0.5):
                    # R11-Q5: selectors types fileobj as int|HasFileno;
                    # these are the sockets registered above.
                    sock = typing.cast("socket.socket", key.fileobj)
                    if key.data == "udp":
                        try:
                            data, addr = sock.recvfrom(65535)
                        except OSError:
                            continue
                        try:
                            response = self.handle_message(data, addr)
                        except Exception:
                            logger.exception("DNS handler error for %s", addr)
                            continue
                        if response:
                            try:
                                sock.sendto(response, addr)
                            except OSError:
                                pass
                    elif key.data == "tcp":
                        try:
                            conn, addr = sock.accept()
                        except OSError:
                            continue
                        # Short-lived queries; handled inline (one
                        # exchange per connection, 2s socket timeout).
                        self._serve_tcp_conn(conn, addr)
        finally:
            self.running = False
            sel.close()
            udp.close()
            tcp.close()
            self.udp_address = None
            self.tcp_address = None

    def stop(self):
        self.running = False
