"""shomescale client: port mapping facade (S4c).

Thin surface the daemon and the acceptance harness import; the protocol
codecs and the maintenance thread live in ``shomescale_portmap``. The
reference vocabulary (R1 D7): PCP first, NAT-PMP second, UPnP last and
OFF by default.

SECURITY (verbatim, R1 D7): enabling NAT-PMP and UPnP on the router
"can allow in and forward all traffic". Hence the client feature default
``port_mapping.enabled = false``; with it off, ``from_features`` returns
None and the process sends zero packets to UDP 5351/1900.
"""

from shomescale_portmap import (  # noqa: F401  (re-export facade)
    NATPMP_UNSUPP_VERSION,
    PCP_PORT,
    PCP_UNSUPP_VERSION,
    PCP_VERSION,
    PROBE_TIMEOUT_S,
    REVERIFY_INTERVAL_S,
    UPNP_DEFAULT,
    PortMapper,
    UpnpGateway,
    decode_natpmp_response,
    decode_pcp_response,
    default_gateway_ipv4,
    encode_natpmp_map_request,
    encode_natpmp_public_address_request,
    encode_pcp_announce_request,
    encode_pcp_map_request,
)

__all__ = [
    "PortMapper", "UpnpGateway", "UPNP_DEFAULT",
    "PCP_PORT", "PCP_VERSION", "PCP_UNSUPP_VERSION",
    "NATPMP_UNSUPP_VERSION", "PROBE_TIMEOUT_S", "REVERIFY_INTERVAL_S",
    "encode_pcp_map_request", "encode_pcp_announce_request",
    "decode_pcp_response",
    "encode_natpmp_map_request", "encode_natpmp_public_address_request",
    "decode_natpmp_response", "default_gateway_ipv4",
]
