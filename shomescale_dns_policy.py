#!/usr/bin/env python3
"""shomescale DNS policy document (P2, card t_e5c44446).

DNS is STATE, not config files: the store holds one versioned policy
document, the netmap delivers it, and the client renders resolver config
*from* the document — never the reverse. Materialising the policy
client-side means a directory-server outage never breaks DNS for a
connected device.

Document schema (strict; unknown keys are refused — the payload crosses
a trust boundary and flows into rendered resolver config):

    {
      "epoch": <int, server-assigned, monotonic>,
      "magicdns": <bool>,                    # serve <name>.<zone>
      "zone": "<zone domain>",               # default "shomescale"
      "aliases": {"<name>": "<ip>", ...},    # names -> addresses
      "nameservers": [
        {"addr": "<ipv4[:port]>",
         "domains": ["lan", ...],            # [] = global (public path)
         "override": <bool>,                 # true: replaces upstreams
         "use_with_exit_node": <bool>}, ...  # [reserved] unwired
      ],
      "search_domains": ["<domain>", ...],   # ordered, client order wins
      "negative_ttl": <int 0..604800>,
      "rebind_protection": <bool>
    }

[reserved-field] note: ``use_with_exit_node`` round-trips through
validation, storage, netmap delivery and rendering, but its *behaviour*
(swapping DNS to the exit node when one is active) is NOT implemented —
S3 shipped the wg-exit0 datapath (card t_5a7db662) without it, and the
field remains reserved/unwired. It changes nothing on the resolution
path; do not claim parity for it.
"""

import ipaddress
import json
import logging
import re
import socket
import struct

logger = logging.getLogger("shomescale-dns-policy")

POLICY_SCHEMA_VERSION = 1
MAX_NAMESERVERS = 32
MAX_SEARCH_DOMAINS = 32
MAX_ALIASES = 256
MAX_NEGATIVE_TTL = 604800
DEFAULT_NEGATIVE_TTL = 30

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class PolicyError(ValueError):
    """Policy document rejected by validation. Never partially applied."""


# ---------------------------------------------------------------------------
# Field validation (injection-safe: every string here flows into rendered
# resolver config lines; a newline in a domain would be config injection,
# the same class of bug as a newline in a wg0.conf endpoint)
# ---------------------------------------------------------------------------

def canonical_domain(d):
    """Return the canonical lowercase form of a domain, or raise.

    Rejects empty labels, leading/trailing dots, whitespace, control
    characters, over-long labels/names, and underscore-prefixed junk.
    """
    if not isinstance(d, str):
        raise PolicyError(f"domain must be a string, got {type(d).__name__}")
    d = d.strip().lower().rstrip(".")
    if not d or len(d) > 253:
        raise PolicyError(f"domain invalid (empty or too long): {d!r}")
    for label in d.split("."):
        if not _LABEL_RE.match(label):
            raise PolicyError(f"domain has an invalid label {label!r}: {d!r}")
    return d


def canonical_nameserver_addr(addr):
    """Return (ip_str, port) for '<ipv4>' or '<ipv4>:<port>', or raise.

    IPv6 (bracketed) is accepted for forward-compat; 0.0.0.0 and
    multicast/broadcast targets are refused (they can never answer and
    mostly signal a paste error).
    """
    if not isinstance(addr, str):
        raise PolicyError("nameserver addr must be a string")
    addr = addr.strip()
    port = 53
    host = addr
    if addr.startswith("["):  # [v6]:port
        end = addr.find("]")
        if end < 0:
            raise PolicyError(f"nameserver addr malformed: {addr!r}")
        host = addr[1:end]
        if addr[end + 1:end + 2] == ":":
            port_s = addr[end + 2:]
            if not port_s.isdigit():
                raise PolicyError(f"nameserver port invalid: {addr!r}")
            port = int(port_s)
        elif end + 1 != len(addr):
            raise PolicyError(f"nameserver addr malformed: {addr!r}")
    elif addr.count(":") == 1:
        host, _, port_s = addr.partition(":")
        if not port_s.isdigit():
            raise PolicyError(f"nameserver port invalid: {addr!r}")
        port = int(port_s)
    elif addr.count(":") > 1:  # bare IPv6
        host = addr
    if not (1 <= port <= 65535):
        raise PolicyError(f"nameserver port out of range: {addr!r}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as e:
        raise PolicyError(f"nameserver addr is not an IP: {addr!r}") from e
    if ip.version == 4 and (ip.is_unspecified or ip.is_multicast
                            or ip.is_loopback and ip == ipaddress.ip_address("0.0.0.0")):
        raise PolicyError(f"nameserver addr unusable: {addr!r}")
    return ip.compressed, port


# ---------------------------------------------------------------------------
# Policy document
# ---------------------------------------------------------------------------

class NameServer:
    __slots__ = ("addr", "port", "domains", "override", "use_with_exit_node")

    def __init__(self, addr, port, domains, override=False,
                 use_with_exit_node=False):
        self.addr = addr
        self.port = port
        self.domains = tuple(domains)  # () = global / public path
        self.override = bool(override)
        self.use_with_exit_node = bool(use_with_exit_node)

    @property
    def target(self):
        return self.addr if self.port == 53 else f"{self.addr}:{self.port}"

    @property
    def is_global(self):
        return not self.domains

    def to_dict(self):
        d = {"addr": self.addr if self.port == 53 else f"{self.addr}:{self.port}",
             "domains": list(self.domains),
             "override": self.override,
             "use_with_exit_node": self.use_with_exit_node}
        return d

    def __repr__(self):
        return (f"NameServer({self.target}, domains={list(self.domains)}, "
                f"override={self.override})")


class DnsPolicy:
    """Validated, immutable-after-parse DNS policy document."""

    __slots__ = ("epoch", "magicdns", "zone", "aliases", "nameservers",
                 "search_domains", "negative_ttl", "rebind_protection")

    def __init__(self, epoch=0, magicdns=True, zone="shomescale",
                 aliases=None, nameservers=(), search_domains=(),
                 negative_ttl=DEFAULT_NEGATIVE_TTL, rebind_protection=True):
        self.epoch = int(epoch)
        self.magicdns = bool(magicdns)
        self.zone = canonical_domain(zone)
        self.aliases = dict(aliases or {})
        self.nameservers = list(nameservers)
        self.search_domains = list(search_domains)
        self.negative_ttl = int(negative_ttl)
        self.rebind_protection = bool(rebind_protection)

    # -- (de)serialisation ------------------------------------------------

    @classmethod
    def default(cls, zone="shomescale"):
        return cls(epoch=0, zone=zone)

    @classmethod
    def empty(cls, zone="shomescale"):
        """Grants NOTHING: no magicdns, no servers, no aliases (deny-by-default)."""
        return cls(epoch=0, magicdns=False, zone=zone, aliases={},
                   nameservers=[], search_domains=[], rebind_protection=True)

    @classmethod
    def from_dict(cls, doc):
        """Strict parse + validate. Unknown keys raise (config-injection gate).

        This is the ONLY entry point for attacker- or operator-supplied
        policy JSON (wire action, CLI file, cached netmap read-back).
        """
        if not isinstance(doc, dict):
            raise PolicyError("policy must be a JSON object")
        allowed = {"epoch", "magicdns", "zone", "aliases", "nameservers",
                   "search_domains", "negative_ttl", "rebind_protection"}
        unknown = set(doc) - allowed
        if unknown:
            raise PolicyError(f"unknown policy field(s): {sorted(unknown)}")

        epoch = doc.get("epoch", 0)
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise PolicyError("epoch must be a non-negative int")

        magicdns = doc.get("magicdns", True)
        if not isinstance(magicdns, bool):
            raise PolicyError("magicdns must be a bool")

        zone = canonical_domain(doc.get("zone", "shomescale"))

        aliases_raw = doc.get("aliases", {})
        if not isinstance(aliases_raw, dict):
            raise PolicyError("aliases must be an object")
        if len(aliases_raw) > MAX_ALIASES:
            raise PolicyError(f"too many aliases (>{MAX_ALIASES})")
        aliases = {}
        for name, target in aliases_raw.items():
            cname = canonical_domain(name)
            if not isinstance(target, str):
                raise PolicyError(f"alias target for {cname!r} must be a string")
            try:
                ip = ipaddress.ip_address(target.strip())
            except ValueError as e:
                raise PolicyError(
                    f"alias {cname!r} target is not an IP: {target!r}") from e
            aliases[cname] = ip.compressed

        ns_raw = doc.get("nameservers", [])
        if not isinstance(ns_raw, list):
            raise PolicyError("nameservers must be a list")
        if len(ns_raw) > MAX_NAMESERVERS:
            raise PolicyError(f"too many nameservers (>{MAX_NAMESERVERS})")
        nameservers = []
        seen = set()
        for item in ns_raw:
            if not isinstance(item, dict):
                raise PolicyError("nameserver entry must be an object")
            unknown_ns = set(item) - {"addr", "domains", "override",
                                      "use_with_exit_node"}
            if unknown_ns:
                raise PolicyError(
                    f"unknown nameserver field(s): {sorted(unknown_ns)}")
            addr, port = canonical_nameserver_addr(item.get("addr"))
            doms_raw = item.get("domains", [])
            if not isinstance(doms_raw, list):
                raise PolicyError("nameserver domains must be a list")
            domains = tuple(canonical_domain(d) for d in doms_raw)
            if len(set(domains)) != len(domains):
                raise PolicyError(
                    f"duplicate domains in nameserver {addr!r}")
            override = item.get("override", False)
            exitn = item.get("use_with_exit_node", False)
            if not isinstance(override, bool) or not isinstance(exitn, bool):
                raise PolicyError(
                    "override/use_with_exit_node must be bools")
            key = (addr, port, domains)
            if key in seen:
                raise PolicyError(f"duplicate nameserver entry: {addr}:{port}")
            seen.add(key)
            nameservers.append(NameServer(addr, port, domains, override, exitn))

        search_raw = doc.get("search_domains", [])
        if not isinstance(search_raw, list):
            raise PolicyError("search_domains must be a list")
        if len(search_raw) > MAX_SEARCH_DOMAINS:
            raise PolicyError(f"too many search domains (>{MAX_SEARCH_DOMAINS})")
        search = []
        for d in search_raw:
            cd = canonical_domain(d)
            if cd not in search:  # order is semantic (client order wins)
                search.append(cd)

        neg_ttl = doc.get("negative_ttl", DEFAULT_NEGATIVE_TTL)
        if isinstance(neg_ttl, bool) or not isinstance(neg_ttl, int):
            raise PolicyError("negative_ttl must be an int")
        if not (0 <= neg_ttl <= MAX_NEGATIVE_TTL):
            raise PolicyError(
                f"negative_ttl out of range 0..{MAX_NEGATIVE_TTL}: {neg_ttl}")

        rebind = doc.get("rebind_protection", True)
        if not isinstance(rebind, bool):
            raise PolicyError("rebind_protection must be a bool")

        return cls(epoch=epoch, magicdns=magicdns, zone=zone, aliases=aliases,
                   nameservers=nameservers, search_domains=search,
                   negative_ttl=neg_ttl, rebind_protection=rebind)

    def to_dict(self):
        return {
            "epoch": self.epoch,
            "magicdns": self.magicdns,
            "zone": self.zone,
            "aliases": dict(sorted(self.aliases.items())),
            "nameservers": [ns.to_dict() for ns in self.nameservers],
            "search_domains": list(self.search_domains),
            "negative_ttl": self.negative_ttl,
            "rebind_protection": self.rebind_protection,
        }

    def canonical_json(self):
        """Canonical serialisation for hashing, idempotence and diffs."""
        return json.dumps(self.to_dict(), sort_keys=True)

    def grants_dns(self):
        """True if this policy grants ANY resolution at all (G3 property).

        An empty policy — no magicdns, no aliases, no nameservers — must
        yield the empty set everywhere downstream: no forward targets in
        the rendered config, no servers in the resolver, nothing applied.
        """
        return bool(self.magicdns or self.aliases or self.nameservers)

    # -- routing ----------------------------------------------------------

    def nameservers_for(self, name):
        """Restricted nameservers whose longest domain-suffix matches name.

        dnsmasq semantics: the most-specific domain tag wins; global
        (domains=[]) servers are NOT included here — they are the public
        path via public_path(). A name inside the policy zone with
        magicdns off is still routable IF a restricted server covers it.
        """
        name = normalize_name(name)
        best = -1
        matched = []
        for ns in self.nameservers:
            for d in ns.domains:
                if name == d or name.endswith("." + d):
                    if len(d) > best:
                        best, matched = len(d), [ns]
                    elif len(d) == best and ns not in matched:
                        matched.append(ns)
        return matched

    def public_path(self):
        """Global nameservers (domains=[]) in policy order."""
        return [ns for ns in self.nameservers if ns.is_global]

    def is_zone_name(self, name):
        name = normalize_name(name)
        return name == self.zone or name.endswith("." + self.zone)

    def override_active(self):
        """True when at least one global nameserver says override=true —
        the public path then carries NO operator upstreams."""
        return any(ns.is_global and ns.override for ns in self.nameservers)


def normalize_name(name):
    if not isinstance(name, str):
        raise PolicyError("name must be a string")
    return name.strip().lower().rstrip(".")


def diff_policies(old_doc, new_doc):
    """Field-level old/new diff for the audit record (G8).

    ``epoch`` is excluded: it is versioning metadata, carried by the
    record as ``dns_epoch``; the diff shows SEMANTIC changes only.
    """
    changes = {}
    for key in sorted(set(old_doc) | set(new_doc)):
        if key == "epoch":
            continue
        o, n = old_doc.get(key), new_doc.get(key)
        if o != n:
            changes[key] = {"old": o, "new": n}
    return changes


# ---------------------------------------------------------------------------
# Renderer: policy document -> resolver config TEXT (dnsmasq flavour —
# the project's resolver adapter). The renderer is pure: it never touches
# the filesystem and never restarts anything. P3's adapter installs the
# process; P2 guarantees the bytes.
# ---------------------------------------------------------------------------

RENDERED_MARKER = "# shomescale dns policy — generated, do not edit."


def render_resolver_config(policy, upstream_ns=(), hosts_file=None,
                           zone_server=None, zone_dns_port=53):
    """Render the dnsmasq-flavoured resolver config for ``policy``.

    policy        : DnsPolicy
    upstream_ns   : operator upstreams captured from the host (public path).
                    Dropped when an override is active; preserved otherwise.
    hosts_file    : materialised peer-hosts file (addn-hosts), if any.
    zone_server   : directory-server address serving the zone (magicdns).
    """
    lines = [
        RENDERED_MARKER,
        f"# policy epoch: {policy.epoch}   zone: {policy.zone}   "
        f"magicdns: {'on' if policy.magicdns else 'off'}",
    ]

    if policy.override_active():
        lines.append("no-resolv")

    if policy.magicdns and zone_server:
        lines.append(f"server=/{policy.zone}/{zone_server}#{zone_dns_port}")

    # Split-DNS routes: one server=/domain/target line per restricted
    # nameserver per domain, in policy order (first-listed wins ties).
    for ns in policy.nameservers:
        if ns.is_global:
            continue
        for d in ns.domains:
            lines.append(f"server=/{d}/{ns.addr}#{ns.port}")
        if ns.use_with_exit_node:
            lines.append(f"# use_with_exit_node: {ns.target} "
                         f"[reserved: exit-node DNS behaviour not wired]")

    # Aliases -> authoritative local answers.
    for name, target in sorted(policy.aliases.items()):
        fqdn = name if "." in name else f"{name}.{policy.zone}"
        lines.append(f"address=/{fqdn}/{target}")

    if hosts_file and policy.magicdns:
        # Materialised peer records serve the zone; an empty policy
        # (magicdns off) must not wire ANY name source in (G3 deny-by-
        # default property, asserted on these bytes).
        lines.append(f"addn-hosts={hosts_file}")

    # Public path defaults. override=true replaces the upstream set;
    # override=false ADDS the policy's globals alongside it. An empty
    # policy (grants_dns False) renders NO name source at all:
    # deny-by-default is a property, asserted on these bytes.
    for ns in policy.public_path():
        lines.append(f"server={ns.addr}#{ns.port}")
    if policy.grants_dns() and not policy.override_active():
        for up in upstream_ns:
            lines.append(f"server={up}")

    lines.append(f"negttl={policy.negative_ttl}")
    if policy.rebind_protection:
        lines.append("stop-dns-rebind")
    if policy.search_domains:
        lines.append("# search-domains: " + " ".join(policy.search_domains))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Wire helpers (minimal, stdlib-only — the client must not need dnspython)
# ---------------------------------------------------------------------------

TYPE_A = 1
TYPE_AAAA = 28

_QTYPES = {"A": TYPE_A, "AAAA": TYPE_AAAA}


def _encode_name(name):
    out = b""
    for label in name.split("."):
        if label:
            out += struct.pack("!B", len(label)) + label.encode("ascii")
    return out + b"\x00"


def build_query(name, qtype="A", rd=True):
    import os
    tid = int.from_bytes(os.urandom(2), "big")
    flags = 0x0100 if rd else 0x0000
    qtype_i = _QTYPES.get(qtype.upper(), TYPE_A)
    q = _encode_name(name) + struct.pack("!HH", qtype_i, 1)
    return struct.pack("!HHHHHH", tid, flags, 1, 0, 0, 0) + q


def _skip_name(data, off):
    """Walk a wire name honouring compression pointers; return next offset."""
    while True:
        if off >= len(data):
            raise ValueError("name runs off the wire")
        length = data[off]
        if length == 0:
            return off + 1
        if length & 0xC0 == 0xC0:
            return off + 2
        off += 1 + length


def _read_name(data, off):
    """Read a wire name (following pointers) -> (name, next_offset)."""
    labels = []
    jumped = False
    start = off
    while True:
        if off >= len(data):
            raise ValueError("name runs off the wire")
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                start = off + 2
            off = pointer
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + length].decode("ascii", "replace"))
        off += 1 + length
    name = ".".join(labels).lower()
    return name, (start if jumped else off)


def parse_response(data):
    """Parse a DNS response -> {tid, rcode, answers:[{type,data}]}.

    Answers A and AAAA (and records CNAME chains for diagnostics);
    everything else is counted, not decoded.
    """
    if len(data) < 12:
        raise ValueError("response too short")
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0xF
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    answers = []
    for _ in range(an):
        _, off = _read_name(data, off)
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == TYPE_A and rdlen == 4:
            answers.append({"type": "A",
                            "data": socket.inet_ntoa(rdata)})
        elif rtype == TYPE_AAAA and rdlen == 16:
            answers.append({"type": "AAAA",
                            "data": ipaddress.IPv6Address(rdata).compressed})
        elif rtype == 5:  # CNAME
            try:
                cname, _ = _read_name(rdata, 0)
                answers.append({"type": "CNAME", "data": cname})
            except ValueError:
                pass
    return {"tid": tid, "rcode": rcode, "answers": answers}


# ---------------------------------------------------------------------------
# PolicyResolver: the client-side forwarder that the `dns query` surface
# uses and the P3 adapter reuses. It resolves purely from the (cached)
# policy document + materialised hosts — no control-plane round trip.
# ---------------------------------------------------------------------------

_REBIND_NETS = tuple(ipaddress.ip_network(n) for n in (
    # NOTE (R10-M1): the CGNAT entry here is the FULL RFC 6598 range by
    # design — DNS rebinding must be blocked for the whole reserved space,
    # a superset of shared.MESH_SECURITY_CIDR semantics. # net-literal-ok
    "127.0.0.0/8", "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128",  # net-literal-ok
    "fc00::/7", "fe80::/10"))


def _is_rebind_risk(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in _REBIND_NETS)


class PolicyResolver:
    """Forward queries per the policy document (dnsmasq-equivalent order).

    Resolution order:
      1. aliases (authoritative, local)
      2. materialised peer hosts (survives a control-plane outage)
      3. longest-suffix restricted nameservers (split DNS)
      4. public path: global policy nameservers + operator upstreams
         (upstreams dropped iff an override is active)

    No servers at all (the empty policy) => the resolver sends NOTHING on
    the wire and returns via=None with rcode 'no-servers': deny-by-default
    is a property, not a default value.
    """

    def __init__(self, policy, upstream_ns=(), hosts=None,
                 zone_server=None, zone_dns_port=53, timeout=2.0):
        self.policy = policy
        self.upstream_ns = [u for u in upstream_ns if u]
        self.hosts = dict(hosts or {})  # name(lower) -> ip
        self.zone_server = zone_server
        self.zone_dns_port = zone_dns_port
        self.timeout = timeout

    # -- target selection (pure; unit-testable without sockets) ----------

    def targets_for(self, name):
        """Ordered list of (addr, port, restricted) to try for ``name``.

        Empty list = the policy grants nothing for this name (deny-by-
        default); callers must not fall back to a system resolver.
        """
        name = normalize_name(name)
        p = self.policy
        if not p.grants_dns():
            # Empty policy: the peer/target SET is empty for EVERY name,
            # even with operator upstreams configured (G3 property).
            return []
        restricted = p.nameservers_for(name)
        if restricted:
            return [(ns.addr, ns.port, True) for ns in restricted]
        targets = [(ns.addr, ns.port, False) for ns in p.public_path()]
        if not p.override_active():
            for up in self.upstream_ns:
                host, _, port = up.rpartition(":")
                host = host or up
                port_i = int(port) if port and port.isdigit() else 53
                targets.append((host, port_i, False))
        if not targets and p.is_zone_name(name) and self.zone_server:
            targets = [(self.zone_server, self.zone_dns_port, True)]
        return targets

    # -- execution ---------------------------------------------------------

    def resolve(self, name, qtype="A"):
        name = normalize_name(name)
        p = self.policy
        qtype = qtype.upper()

        # 1. Aliases.
        aliased = p.aliases.get(name)
        if aliased is None and "." not in name:
            aliased = p.aliases.get(f"{name}.{p.zone}")
        if aliased is not None:
            want = "A" if qtype not in ("AAAA",) else qtype
            if _is_ip_version_match(aliased, want):
                return {"name": name, "qtype": qtype, "via": "policy-alias",
                        "rcode": 0, "answers": [{"type": want,
                                                 "data": aliased}]}

        # 2. Materialised peer hosts — ONLY when the policy grants the
        # zone (magicdns). An empty policy resolves NOTHING, even with a
        # warm host cache: deny-by-default is the G3 property.
        if p.magicdns:
            host_hit = self.hosts.get(name)
            if host_hit is None and "." not in name:
                host_hit = self.hosts.get(f"{name}.{p.zone}")
            if host_hit is not None and _is_ip_version_match(
                    host_hit, "A" if qtype == "A" else qtype):
                return {"name": name, "qtype": qtype, "via": "materialised",
                        "rcode": 0, "answers": [{"type": qtype,
                                                 "data": host_hit}]}

        # 3/4. Forward.
        targets = self.targets_for(name)
        if not targets:
            return {"name": name, "qtype": qtype, "via": None, "rcode": None,
                    "answers": [], "error": "no-servers"}
        last_err = None
        for addr, port, restricted in targets:
            try:
                resp = _exchange(addr, port, name, qtype, self.timeout)
            except OSError as e:
                last_err = str(e)
                continue
            via = f"{addr}:{port}"
            if resp["rcode"] == 0 and not restricted and \
                    p.rebind_protection:
                kept = [a for a in resp["answers"]
                        if a["type"] not in ("A", "AAAA")
                        or not _is_rebind_risk(a["data"])]
                if len(kept) != len(resp["answers"]):
                    logger.warning(
                        "rebind protection: dropped private answers for "
                        "%s from public path %s", name, via)
                    resp["answers"] = kept
                    if not kept:
                        return {"name": name, "qtype": qtype, "via": via,
                                "rcode": 5, "answers": [],
                                "error": "rebind-blocked"}
            resp.update({"name": name, "qtype": qtype, "via": via})
            return resp
        return {"name": name, "qtype": qtype, "via": None, "rcode": None,
                "answers": [], "error": f"all-servers-failed: {last_err}"}


def _is_ip_version_match(ip_str, qtype):
    try:
        ip = ipaddress.ip_address(ip_str)
    except (ValueError, TypeError):
        return False
    return (ip.version == 4) == (qtype == "A")


def _exchange(addr, port, name, qtype, timeout):
    query = build_query(name, qtype)
    ip = ipaddress.ip_address(addr)
    # NOT ip.version: AF_INET is 2, AF_INET6 is 10 — .version is 4/6 and
    # socket(4) is EAFNOSUPPORT.
    fam = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (addr, port))
        data, _ = s.recvfrom(4096)
    return parse_response(data)
