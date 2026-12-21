"""shomescale: subnet-prefix rules shared by router self-check and server.

Design §4.2.2 (T3): a route advertisement is a *request*. Both the
advertising router (self-check before sending) and the server (re-check on
approval) run the same validation, so a router cannot approve-by-negotiation
a prefix the server would reject, and a compromised/buggy client cannot
smuggle a bad prefix past the approval gate.

Hard refusals (design §4.2.2 step 1):
  * ``0.0.0.0/0`` / default route        -> that is the exit node (S3), never wg0
  * anything overlapping the mesh prefix -> route black-holing of the mesh itself
  * loopback / link-local / ``169.254.0.0/16`` / multicast / reserved
  * non-IPv4 (S2 ships v4 only; v6 prefixes are a deliberate later stage)
"""

import ipaddress

# The mesh prefix. shared.INTERNAL_NETWORK + INTERNAL_NETMASK define it; the
# value is restated here so this module has no import cycle with server code.
MESH_PREFIX = ipaddress.ip_network("100.64.0.0/24")

REFUSE_CODES = (
    "invalid_cidr",
    "not_ipv4",
    "default_route",
    "mesh_overlap",
    "loopback",
    "link_local",
    "multicast_reserved",
    "too_specific",
)


def normalize(cidr):
    """Return the compressed network string for a CIDR/bare address, else None."""
    try:
        return str(ipaddress.ip_network(str(cidr).strip(), strict=False))
    except (ValueError, TypeError):
        return None


def overlaps(cidr_a, cidr_b):
    """True iff the two prefixes share any address (any family mismatch -> False)."""
    try:
        a = ipaddress.ip_network(str(cidr_a), strict=False)
        b = ipaddress.ip_network(str(cidr_b), strict=False)
    except (ValueError, TypeError):
        return False
    return a.overlaps(b)


def validate_prefix(cidr, min_prefixlen=12):
    """Validate an advertised prefix. Return (ok, normalized, refuse_code).

    ``min_prefixlen`` floors how broad an advertisement may be (/12 by
    default: broader than a Class-B is never a legitimate home LAN, and a
    broad prefix is exactly how T3 hijacks traffic). A host address without
    a mask normalises to a /32 which is allowed (single-host expose).
    """
    network_text = normalize(cidr)
    if network_text is None:
        return False, None, "invalid_cidr"
    net = ipaddress.ip_network(network_text)
    if net.version != 4:
        return False, None, "not_ipv4"
    if net.prefixlen == 0:
        return False, None, "default_route"
    if net.network_address.is_unspecified:
        return False, None, "default_route"  # bare 0.0.0.0 == intent to grab all
    if net.overlaps(MESH_PREFIX):
        return False, None, "mesh_overlap"
    if net.network_address.is_loopback or net.broadcast_address.is_loopback:
        return False, None, "loopback"
    if (net.network_address.is_link_local
            or net.network_address.is_unspecified
            or net.network_address.is_multicast
            or net.network_address.is_reserved):
        return False, None, "link_local" if net.network_address.is_link_local \
            else "multicast_reserved"
    if net.prefixlen < min_prefixlen:
        return False, None, "too_specific"
    return True, str(net), None
