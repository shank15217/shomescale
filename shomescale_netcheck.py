"""shomescale netcheck: netcheck-equivalent NAT classification report.

S4c / R1 delta D6. ``client_nat.classify_nat`` already answers "EIM or EDM
from >=2 responders"; this module wraps that into ONE diagnosable struct
whose field set matches the reference implementation's vocabulary so
reports are comparable across systems:

    udp                     outbound UDP works at all (>=1 STUN reply)
    udp_blocked             its inverse, kept explicit for dashboards
    ipv4                    public ``ip:port`` seen by responders, or None
    ipv6                    public ``ip:port`` over IPv6, or None
                            (``ipv6_supported`` separates "no route" from
                            "OS stack has no v6")
    mapping_varies_by_dest  the single most diagnostic field: True when
                            different destinations see different mappings
                            (EDM); the reason a pair stays relayed
    port_mapping            "pcp" | "natpmp" | "upnp" | "none" — which
                            port-mapping protocol (if any) has an active
                            mapping for the WireGuard listen port
    hairpin                 can we reach our own mapped address from
                            inside (None = not probed)

plus ``nat_type`` (eim/edm/no_nat/unknown, S4's existing labels).

Trust posture: this is a SELF-REPORT. The control plane RECORDS it for
diagnosis ("why is this pair relayed?") and MUST NOT drive path selection
from it — path evidence comes from WireGuard handshakes (client_path),
per R1 D6. There is no read of this report anywhere in path selection;
tests pin that.

Outcome matrix (published connectivity matrix, R1 §2.6) is encoded as
data + ``expected_pair_outcome`` and pinned by tests:
    noNAT x any  => direct expected
    easy  x easy => direct
    easy  x hard => relayed
    hard  x hard => relayed
"""

import socket
from collections.abc import Mapping

import client_nat

# ---------------------------------------------------------------------------
# Tiers and the pairwise outcome matrix
# ---------------------------------------------------------------------------

TIER_NO_NAT = "no_nat"
TIER_EASY = "easy"      # full-cone-ish: EIM, mapping viable, hairpin works
TIER_HARD = "hard"      # EDM / complex allocation / short timeouts

# (tier_a, tier_b) -> expected outcome. Symmetric. Source: the published
# connectivity matrix (R1 §2.6; netcheck docs). Tests pin every row.
_PAIR_OUTCOMES = {
    (TIER_NO_NAT, TIER_NO_NAT): "direct",
    (TIER_NO_NAT, TIER_EASY): "direct",
    (TIER_NO_NAT, TIER_HARD): "direct",
    (TIER_EASY, TIER_EASY): "direct",
    (TIER_EASY, TIER_HARD): "relayed",
    (TIER_HARD, TIER_HARD): "relayed",
}

OUTCOME_DIRECT = "direct"
OUTCOME_RELAYED = "relayed"

_NAT_TYPE_TO_TIER = {
    client_nat.NAT_NONE: TIER_NO_NAT,
    client_nat.NAT_EIM: TIER_EASY,
    client_nat.NAT_EDM: TIER_HARD,
}


def nat_tier(nat_type):
    """Collapse an S4 nat_type label to the published difficulty tier.
    Unknown classifies as nothing ('' tier) — no outcome is predictable."""
    return _NAT_TYPE_TO_TIER.get(nat_type, "")


def expected_pair_outcome(tier_a, tier_b):
    """Matrix lookup, symmetric. None when either tier is unknown —
    'no evidence' never promises a path."""
    return _PAIR_OUTCOMES.get((tier_a, tier_b)) or \
        _PAIR_OUTCOMES.get((tier_b, tier_a))


# ---------------------------------------------------------------------------
# Report struct
# ---------------------------------------------------------------------------

REPORT_FIELDS = ("udp", "udp_blocked", "ipv4", "ipv6", "ipv6_supported",
                 "mapping_varies_by_dest", "port_mapping", "hairpin",
                 "nat_type", "port_mapping_endpoint", "evidence")


class NetcheckReport(Mapping):
    """Immutable-ish Mapping-wrapped struct: attribute access for code,
    dict semantics for the acceptance harness and JSON. One NetcheckReport
    per netcheck run — surfaced in ``shomescale diag``, in the heartbeat
    ``hello.netcheck`` field, and via report_path telemetry."""

    __slots__ = REPORT_FIELDS

    def __init__(self, udp=False, udp_blocked=True, ipv4=None, ipv6=None,
                 ipv6_supported=False, mapping_varies_by_dest=None,
                 port_mapping="none", hairpin=None,
                 nat_type=client_nat.NAT_UNKNOWN,
                 port_mapping_endpoint=None, evidence=None):
        self.udp = bool(udp)
        self.udp_blocked = bool(udp_blocked)
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.ipv6_supported = bool(ipv6_supported)
        self.mapping_varies_by_dest = mapping_varies_by_dest
        self.port_mapping = port_mapping
        self.hairpin = hairpin
        self.nat_type = nat_type
        self.port_mapping_endpoint = port_mapping_endpoint
        self.evidence = evidence or {}

    # Mapping protocol over __slots__
    def __getitem__(self, key):
        if key not in REPORT_FIELDS:
            raise KeyError(key)
        return getattr(self, key)

    def __iter__(self):
        return iter(REPORT_FIELDS)

    def __len__(self):
        return len(REPORT_FIELDS)

    def to_dict(self):
        return {k: getattr(self, k) for k in REPORT_FIELDS}

    def tier(self):
        return nat_tier(self.nat_type)

    def __repr__(self):
        return "NetcheckReport(%s)" % ", ".join(
            "%s=%r" % (k, getattr(self, k))
            for k in ("udp", "ipv4", "ipv6", "mapping_varies_by_dest",
                      "port_mapping", "hairpin", "nat_type"))


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------

def _ipv6_supported():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.bind(("::", 0))
            return True
        finally:
            s.close()
    except OSError:
        return False


def _stun_v6(server, timeout):
    """Binding request over AF_INET6; returns mapped 'ip:port' or None."""
    host, port = server[0], int(server[1])
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        pkt, _tid = client_nat.build_binding_request()
        sock.sendto(pkt, (host, port, 0, 0))
        try:
            data, _addr = sock.recvfrom(2048)
        except (socket.timeout, OSError):
            return None
        return client_nat.parse_mapped_address(data)
    except OSError:
        return None
    finally:
        sock.close()


def _hairpin_probe(mapped_addr, timeout):
    """Send a STUN request to OUR OWN mapped address; a reply proves the
    NAT hairpins (Easy-NAT trait). None = unprobed/unreachable (the
    common case off-LAN: the address may be unassignable)."""
    host, port = client_nat._split_target(mapped_addr, 0)
    if not port:
        return False
    return client_nat.stun_query(host, port, timeout=timeout) is not None


# ---------------------------------------------------------------------------
# netcheck
# ---------------------------------------------------------------------------

def netcheck(servers=(), timeout=1.0, source_ip=None,
             port_mapper=None, ipv6_server=None, probe_hairpin=False,
             hairpin_timeout=0.25, classify=None):
    """Run the netcheck probe set and return one ``NetcheckReport``.

    Parameters are injection points for a deterministic test table:
      servers       STUN responder targets (``("host", port)`` or str).
      port_mapper   a live client_portmap.PortMapper (None => field says
                    "none"; the disabled posture touches no sockets).
      ipv6_server   optional ("v6host", port) STUN target for the v6 field.
      probe_hairpin pay one hairpin_timeout round trip or supply evidence.
      classify      test hook replacing the live STUN round trip:
                    ``classify(servers, timeout, source_ip) ->
                    (nat_type, evidence)`` — synthetic STUN/PCP response
                    tables feed the report through the SAME code path.
    """
    classify = classify or client_nat.classify_nat
    nat_type, evidence = classify(list(servers), timeout=timeout,
                                  local_ip=source_ip)
    responded = evidence.get("responded") or {}
    udp = bool(responded)
    mapped_values = list(responded.values())
    ipv4 = next((m for m in mapped_values if m and
                 not m.startswith("[")), None)

    if nat_type == client_nat.NAT_EDM:
        varies = True
    elif nat_type in (client_nat.NAT_EIM, client_nat.NAT_NONE):
        varies = False
    else:
        varies = None  # unknown: no diagnostic claim

    ipv6_supported = _ipv6_supported()
    ipv6 = None
    if ipv6_server is not None and ipv6_supported:
        ipv6 = _stun_v6(ipv6_server, timeout)

    hairpin = None
    if probe_hairpin and ipv4:
        hairpin = _hairpin_probe(ipv4, hairpin_timeout)

    port_mapping = "none"
    endpoint = None
    if port_mapper is not None:
        status = port_mapper.status()
        if status.get("enabled") and status.get("state") == "mapped":
            port_mapping = status.get("protocol") or "none"
            endpoint = status.get("endpoint")

    return NetcheckReport(
        udp=udp, udp_blocked=not udp,
        ipv4=ipv4, ipv6=ipv6, ipv6_supported=ipv6_supported,
        mapping_varies_by_dest=varies,
        port_mapping=port_mapping, hairpin=hairpin, nat_type=nat_type,
        port_mapping_endpoint=endpoint,
        evidence=evidence)


# ---------------------------------------------------------------------------
# D8 — mapping-variance observation (EIM-with-variance ⇒ spray candidates;
#      symmetric ⇒ spray is NOT the fix, relay stays correct)
# ---------------------------------------------------------------------------
#
# One STUN pass answers "EIM or EDM"; only REPEATED observed-endpoint
# samples reveal the third case that kills single-endpoint hole-punch: an
# allocator that is endpoint-INDEPENDENT yet re-allocates the mapped port
# over time / across destinations (EIM-with-variance — e.g. nft
# `masquerade ... random`). This is a pure observation over samples the
# caller already collected (beacon observations, repeated netchecks); it
# keeps the module's trust posture — a self-report that MAY size a spray
# candidate set, never one that drives path selection directly.

VARIANCE_STABLE = "stable_eim"                # one port every time: aim it, done
VARIANCE_EIM_VARYING = "eim_varying"          # same IP, port moves: spray wins
VARIANCE_ENDPOINT_DEPENDENT = "endpoint_dependent"  # IP moves too: symmetric
VARIANCE_INSUFFICIENT = "insufficient"        # not enough samples to claim

VARIANCE_KINDS = (VARIANCE_STABLE, VARIANCE_EIM_VARYING,
                  VARIANCE_ENDPOINT_DEPENDENT, VARIANCE_INSUFFICIENT)


def mapping_variance(samples, *, target=0.9, cap=None):
    """Classify repeated observed-endpoint samples for the D8 spray decision.

    ``samples``: repeated ``host:port`` observations of ONE node's public
    endpoint (different destinations and/or times). Returns a plain dict:

        kind              one of VARIANCE_KINDS
        n                 usable samples
        distinct_ips      observed public addresses
        distinct_ports    observed public ports
        port_span       max-min+1 over observed ports (0 when <2 ports)
        spray_viable      True only for eim_varying
        candidate_budget  probes per side to cover the observed port span at
                          ``target`` birthday probability — ONLY for
                          eim_varying (else None), capped by ``cap``

    AC4 pin: a symmetric (endpoint-dependent) NAT gets spray_viable=False
    and NO candidate budget — the candidate set stays [observed_endpoint],
    so the ladder keeps classifying that pair relay and the spray can never
    claim a false-direct.
    """
    from client_path import SPRAY_PACKET_CAP, birthday_budget
    eps = []
    for s in samples or ():
        if not isinstance(s, str) or ":" not in s:
            continue
        try:
            eps.append((s.rsplit(":", 1)[0], int(s.rsplit(":", 1)[1])))
        except ValueError:
            continue
    ips = {h for h, _ in eps}
    ports = sorted({p for _, p in eps})
    out = {"kind": VARIANCE_INSUFFICIENT, "n": len(eps),
           "distinct_ips": len(ips), "distinct_ports": len(ports),
           "port_span": 0, "spray_viable": False, "candidate_budget": None}
    if len(eps) < 2:
        return out
    if len(ips) > 1:
        # even the public ADDRESS moved between observations: no endpoint-
        # independent mapping exists. Spraying ports at such an allocator
        # is the port-PREDICTION feature the D8 card declares a non-goal.
        # Relay stays the answer.
        out["kind"] = VARIANCE_ENDPOINT_DEPENDENT
        return out
    if len(ports) == 1:
        out["kind"] = VARIANCE_STABLE
        return out
    span = ports[-1] - ports[0] + 1
    cap = SPRAY_PACKET_CAP if cap is None else int(cap)
    out["kind"] = VARIANCE_EIM_VARYING
    out["port_span"] = span
    out["spray_viable"] = True
    out["candidate_budget"] = max(len(ports),
                                  min(cap, birthday_budget(span, target)))
    return out
