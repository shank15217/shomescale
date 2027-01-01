"""R10 (v1.1.0) local-path candidate seam.

Turns the directory-advertised ``local_endpoints[]`` list into an ordered,
security-guarded candidate set for the path engine. This module owns
exactly three things (R10-IMPL-LOCAL, decision t_3c1ed27c D2/D7):

1. ENUMERATION — every physical interface IPv4 address, derived from the
   interface table via ioctls (NEVER the 8.8.8.8 connect-probe: an island
   LAN with no default route must still advertise its addresses), plus the
   REAL prefix length of the interface carrying the primary LAN IP (the
   historical "assume /24 for now" fallback is kept only when the netmask
   is genuinely unreadable).

2. ADVERTISEMENT — the hello ``local_endpoints`` list: physical RFC1918
   addresses only, primary first, capped at shared.MAX_LOCAL_ENDPOINTS.
   The single legacy ``local_endpoint`` remains the primary candidate for
   older servers/clients; this list is purely additive.

3. THE SEAM the PATH card consumes: ``peer_local_candidates()`` returns
   ordered ``Candidate`` records {path_type, sub_label, endpoint,
   evidence, expires_at} for one peer, and ``is_provable_candidate()`` is
   the aim-guard (never aim at our own address, the default gateway, the
   mesh/CGNAT 100.64/10 space or anything outside RFC1918). NO new probe
   wire protocol lives here: evidence stays the completed WG handshake
   (AC4) that the path engine observes; a candidate only states "the
   directory asserted this address at T, provable if a handshake
   completes on it".

NO mDNS / SSDP / multicast / broadcast / ARP-ND exists in this module or
may ever be added to it (R10 D2: not flagged, not implemented).
"""

import fcntl
import ipaddress
import logging
import os
import socket
import struct
import time

import shared

logger = logging.getLogger("shomescale-candidates")

# Directory-asserted candidates have a shelf life: the netmap that carried
# them ages out (an unreachable/withdrawn address must not linger as a
# promotable candidate past a few refetch cycles even if the caller forgets
# to re-sync). The path engine re-derives candidates from fresh payloads;
# expiry here is the backstop, not the primary invalidation.
CANDIDATE_TTL = 300.0

_SIOCGIFADDR = 0x8915
_SIOCGIFNETMASK = 0x891b

# Physical-interface filter is single-sourced from the R8-P1C rule
# (tunnels and virtual LAN segments are never a node's LAN).
from client_wireguard import _VIRTUAL_PREFIXES  # noqa: E402

_CGNAT = ipaddress.ip_network("100.64.0.0/10")   # mesh/CGNAT space


# --------------------------------------------------------------------------
# Interface enumeration (ioctl-based; works with no routes at all)
# --------------------------------------------------------------------------
def iface_table():
    """{iface: (ipv4, prefix_len)} for every non-lo interface, else None.

    Returns None when enumeration is impossible (no /sys/class/net, no
    AF_INET socket) so callers fall back to the legacy /24 assumption
    instead of degrading to no local path at all. A prefix is only
    reported when both addr and netmask ioctls succeed; entries with an
    unreadable mask carry prefix_len None (the caller decides the
    fallback) — matching the documented pre-fix behaviour exactly.
    """
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return None
    table = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except Exception:
        return None
    try:
        for name in names:
            if name == "lo":
                continue
            try:
                raw = fcntl.ioctl(
                    s.fileno(), _SIOCGIFADDR,
                    struct.pack("256s", name[:15].encode()))[20:24]
                ip = socket.inet_ntoa(raw)
            except Exception:  # noqa: S112 — down / no IPv4: skip is the outcome
                continue   # down / no IPv4
            mask = None
            try:
                raw = fcntl.ioctl(
                    s.fileno(), _SIOCGIFNETMASK,
                    struct.pack("256s", name[:15].encode()))[20:24]
                mask = socket.inet_ntoa(raw)
            except Exception:  # noqa: S110 — no netmask is a valid reading
                mask = None
            prefix = None
            if mask:
                try:
                    prefix = ipaddress.IPv4Network(
                        "0.0.0.0/%s" % mask).prefixlen
                except ValueError:
                    prefix = None
            table[name] = (ip, prefix)
    finally:
        try:
            s.close()
        except Exception:  # noqa: S110 — close is best-effort
            pass
    return table


def physical_addrs(table=None):
    """{iface: (ipv4, prefix_len)} restricted to PHYSICAL interfaces
    (R8-P1C filter: no tunnels, docker/veth/bridge-CNI segments).
    Returns {} when enumeration fails (callers treat {} as
    'no candidates to advertise', None-as-failure only matters for the
    /24 fallback inside derive_local_subnet)."""
    if table is None:
        table = iface_table()
    if table is None:
        return {}
    return {n: v for n, v in table.items()
            if not n.startswith(_VIRTUAL_PREFIXES)}


def _fallback_subnet(local_ip):
    """Legacy 'assume /24 for now' derivation — the documented fallback
    when the real prefix is unreadable (kept byte-identical to pre-R10)."""
    parts = local_ip.split(".")
    if len(parts) != 4:
        return None
    return "%s.%s.%s.0/24" % tuple(parts[:3])


def derive_local_subnet(local_ip, table=None):
    """Real CIDR of the interface carrying local_ip.

    Fixes both historical /24 hardcodes (client_daemon startup AND the
    interface-flap re-derive) from ONE function, so a DHCP renewal on a
    /22 can never resurrect the /24 guess. Falls back to the legacy /24
    only when the table or the mask is genuinely unreadable, and only for
    a plausibly-IPv4 local_ip.
    """
    if not local_ip:
        return None
    if table is None:
        table = iface_table()
    if table:
        # Exact match on the interface address first, then containment
        # (the probe may report an address the ioctl layer rounds).
        try:
            addr = ipaddress.IPv4Address(local_ip)
        except ValueError:
            return _fallback_subnet(local_ip)
        entries = list(table.values())
        for ip, prefix in entries:
            if ip == local_ip and prefix is not None:
                return str(ipaddress.IPv4Network("%s/%d" % (ip, prefix),
                                                 strict=False).network_address) \
                    + "/%d" % prefix
        for ip, prefix in entries:
            if prefix is None:
                continue
            try:
                net = ipaddress.IPv4Network("%s/%d" % (ip, prefix),
                                            strict=False)
            except ValueError:
                continue
            if addr in net:
                return str(net.network_address) + "/%d" % prefix
    return _fallback_subnet(local_ip)


# --------------------------------------------------------------------------
# Advertisement (hello local_endpoints)
# --------------------------------------------------------------------------
def advertise_local_endpoints(port, primary_ip=None, table=None):
    """The additive hello local_endpoints list: every PHYSICAL RFC1918
    IPv4 address as 'ip:port', primary (get_local_ip pick) first, then the
    rest deterministically (lowest address first), capped at
    shared.MAX_LOCAL_ENDPOINTS.

    Enumerates interfaces — an island LAN with no default route (the
    8.8.8.8 probe fails there, audit blocker #2) still advertises. Any
    enumeration failure yields [] (hello simply omits the field).
    """
    if table is None:
        table = physical_addrs()
    else:
        table = {n: v for n, v in table.items()
                 if not n.startswith(_VIRTUAL_PREFIXES)}
    ips = []
    for ip, _prefix in table.values():
        if shared.is_rfc1918(ip):
            ips.append(ip)
    if not ips:
        return []
    ordered = []
    if primary_ip and primary_ip in ips:
        ordered.append(primary_ip)
    ordered.extend(sorted(
        (ipaddress.IPv4Address(ip) for ip in ips if ip != primary_ip)))
    ordered = [str(ip) for ip in ordered]
    eps = ["%s:%s" % (ip, port) for ip in ordered]
    clean, _dropped = shared.sanitize_local_endpoints(eps)
    return clean


# --------------------------------------------------------------------------
# Aim-guard + candidate model (the seam R10-IMPL-PATH consumes)
# --------------------------------------------------------------------------
# (gateway-or-None, cache-expires-at); (None, 0.0) = nothing cached yet.
_GW_CACHE = (None, 0.0)


# Overridable for tests (netns/unit inject a synthetic route table).
_PROC_ROUTE = "/proc/net/route"


def default_gateway_ip(now=None):
    """IPv4 of the default-route gateway (from /proc/net/route), or None
    (island LAN / no default route -> simply no gateway to exclude).
    Cached ~30 s; used only by the aim guard, never for advertisement."""
    global _GW_CACHE
    now = time.time() if now is None else now
    gw_cached, expires = _GW_CACHE
    if expires > now:
        return gw_cached
    gw = None
    try:
        with open(_PROC_ROUTE) as f:
            for line in f:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gw = socket.inet_ntoa(
                        struct.pack("<I", int(fields[2], 16)))
                    break
    except OSError:
        gw = None
    _GW_CACHE = (gw, now + 30.0)
    return gw


# (own-IP frozenset, cache-expires-at); (frozenset(), 0.0) = nothing yet.
_OWN_CACHE: "tuple[frozenset[str], float]" = (frozenset(), 0.0)


def own_interface_ips(now=None):
    """IPv4 addresses carried by OUR physical interfaces (the same
    ``physical_addrs()`` enumeration the hello advertisement offers — the
    aim guard therefore never accepts a candidate equal to an address we
    would ourselves advertise). Cached ~30 s like the gateway lookup;
    enumeration failure yields the empty set (the guard then simply keeps
    its other exclusions, never a crash and never more permissiveness
    than the pre-A2 behaviour)."""
    global _OWN_CACHE
    now = time.time() if now is None else now
    ips, expires = _OWN_CACHE
    if expires > now:
        return ips
    ips = frozenset(ip for ip, _pfx in physical_addrs().values())
    _OWN_CACHE = (ips, now + 30.0)
    return ips


def is_provable_candidate(endpoint, local_ip=None, gateway_ip=None,
                          own_addrs=None):
    """Client aim-guard (audit §6.1 handshake-cannon closure).

    A candidate endpoint is PROVABLE — safe for the path engine to re-aim
    WireGuard at — only when it is a canonical IPv4:port that is:
      * RFC1918 (the D2 boundary: private-range + completed handshake),
      * NOT one of our own physical interface addresses (the
        ``own_interface_ips()`` set — closes the A2 gap where a hostile
        peer could aim us at a secondary local interface) nor our
        primary local_ip,
      * NOT the default-gateway address (never fire WG packets at the
        site router),
      * NOT in the mesh/CGNAT 100.64/10 space (a stale tunnel address or
        another node's mesh IP must never be LAN-aimed).
    Server-side validation already enforces RFC1918; this is the SECOND
    independent gate on the consuming side (a compromised or buggy
    directory must not turn us into a scanner).

    ``own_addrs`` overrides the own-interface enumeration (tests and the
    seam pass an explicit set; None = consult the cached
    ``own_interface_ips()``).
    """
    canon = shared.canonical_ipv4_endpoint(endpoint)
    if canon is None:
        return False
    ip = canon.rpartition(":")[0]
    if not shared.is_rfc1918(ip):
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr in _CGNAT:
        return False
    if local_ip and ip == local_ip:
        return False
    if own_addrs is None:
        own_addrs = own_interface_ips()
    if ip in own_addrs:
        return False
    if gateway_ip is None:
        gateway_ip = default_gateway_ip()
    if gateway_ip and ip == gateway_ip:
        return False
    return True


class Candidate(object):
    """One path candidate: {path type, endpoint, evidence, expiry}.

    path_type  — the ladder rung name ('LAN_DIRECT' for every record this
                 module produces in v1.1.0; the other rungs are built by
                 the path engine from their own evidence).
    sub_label  — diag sub-label: 'lan_same_subnet' (inside my real
                 interface prefix) | 'lan_routed' (private range, reached
                 via the site router). Ranking hint, NOT a gate (D2).
    endpoint   — canonical 'ip:port'.
    evidence   — 'directory-asserted': the claim became real when the
                 server accepted it from an AUTHENTICATED hello and the
                 netmap delivered it. It becomes PATH EVIDENCE only when
                 a completed WG handshake is observed on it (AC4 — this
                 module never claims more than that).
    expires_at — wall clock after which the record must be re-confirmed
                 by a fresh netmap payload.
    """

    __slots__ = ("path_type", "sub_label", "endpoint", "evidence",
                 "expires_at")

    def __init__(self, path_type, sub_label, endpoint, evidence,
                 expires_at):
        self.path_type = path_type
        self.sub_label = sub_label
        self.endpoint = endpoint
        self.evidence = evidence
        self.expires_at = expires_at

    def is_expired(self, now=None):
        return (time.time() if now is None else now) >= self.expires_at

    def to_dict(self):
        return {"path_type": self.path_type, "sub_label": self.sub_label,
                "endpoint": self.endpoint, "evidence": self.evidence,
                "expires_at": self.expires_at}

    def __repr__(self):
        return "Candidate(%s/%s %s %s exp=%.0f)" % (
            self.path_type, self.sub_label, self.endpoint, self.evidence,
            self.expires_at)


def peer_local_candidates(peer, local_ip, local_subnet,
                          gateway_ip=None, now=None, ttl=CANDIDATE_TTL):
    """Ordered LAN_DIRECT candidates for one get_peers entry.

    Reads the additive ``local_endpoints`` list; for an older peer (single
    ``local_endpoint`` only) degrades to exactly that one candidate, so
    the seam's output for old peers equals today's LAN_DIRECT input (R6).

    Ordering = ranking hint (same real prefix first, then the remaining
    provable private candidates lowest-address first). Every candidate
    passes the aim guard; nothing unprovable is ever returned. The
    returned list is capped at ``shared.MAX_LOCAL_ENDPOINTS``: upstream
    sanitization already caps the advertised list (server hello, both
    stores, netmap output), so this is defence-in-depth at the seam
    itself — the cap can only ever bite if an upstream gate regresses
    (QA N1).
    """
    if not local_ip:
        return []
    from client_wireguard import same_subnet
    raw = peer.get("local_endpoints") or []
    if not raw:
        legacy = peer.get("local_endpoint")
        raw = [legacy] if legacy else []
    own = own_interface_ips()
    provable = []
    for ep in raw:
        if is_provable_candidate(ep, local_ip=local_ip,
                                 gateway_ip=gateway_ip, own_addrs=own):
            provable.append(ep)
    if not provable:
        return []
    now = time.time() if now is None else now

    def _rank(ep):
        ip = ep.rpartition(":")[0]
        same = bool(local_subnet) and same_subnet(local_ip, ip, local_subnet)
        return (0 if same else 1, ipaddress.IPv4Address(ip))

    provable.sort(key=_rank)
    provable = provable[:shared.MAX_LOCAL_ENDPOINTS]
    out = []
    for ep in provable:
        ip = ep.rpartition(":")[0]
        same = bool(local_subnet) and same_subnet(local_ip, ip, local_subnet)
        out.append(Candidate(
            "LAN_DIRECT",
            "lan_same_subnet" if same else "lan_routed",
            ep, "directory-asserted", now + ttl))
    return out
