"""R10-M1 gate: the mesh has exactly two CIDRs and both come from shared.

Audit t_1122cfc9 §M1: allocation ran on shared.INTERNAL_NETWORK/NETMASK
(/24) while the security boundaries carried the /10 as six independent
string literals — raising capacity later would half-cover every ruleset.
The fix is single-source indirection (shared.MESH_ALLOCATION_CIDR /
MESH_SECURITY_CIDR) plus THIS regression test that pins:

  * the derived values (a silent edit of a consumer literal fails),
  * security-space ⊇ allocation-space (never the other way),
  * the documented capacity cap of the /24 pool,
  * no consumer module may re-spell a 100.64.x/NN literal in code.
"""

import ast
import inspect
import ipaddress
import os
import re

import client_nat
import client_router
import client_routes
import client_wireguard
import shomescale_ca
import shomescale_metrics
import shomescale_nft
import shomescale_policy
import shared

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def test_allocation_cidr_derives_from_network_and_mask():
    assert shared.MESH_ALLOCATION_CIDR == "%s/%d" % (
        shared.INTERNAL_NETWORK, shared.INTERNAL_NETMASK)
    assert shared.MESH_ALLOCATION_CIDR == "100.64.0.0/24"
    assert shared.MESH_SECURITY_CIDR == "100.64.0.0/10"


def test_security_space_supersets_allocation():
    alloc = ipaddress.ip_network(shared.MESH_ALLOCATION_CIDR)
    sec = ipaddress.ip_network(shared.MESH_SECURITY_CIDR)
    assert alloc.subnet_of(sec)
    assert sec.prefixlen < alloc.prefixlen


def test_allocation_capacity_cap_is_documented():
    """The /24 pool caps the mesh at 252 assignable peers: 254 hosts
    minus the reserved stub resolver (RESERVED_MESH_IPS) minus the STUN
    beacon. Growth is a SHARED edit + re-audit, never a consumer edit —
    if this number moves, the security sites must be re-audited too."""
    net = ipaddress.ip_network(shared.MESH_ALLOCATION_CIDR)
    reserved = {str(a) for a in shared.RESERVED_MESH_IPS}
    reserved.add(client_nat.BEACON_MESH_IP)
    assignable = [h for h in net.hosts() if str(h) not in reserved]
    assert len(assignable) == 252
    assert client_nat.BEACON_MESH_IP in [str(h) for h in net.hosts()]


def test_security_consumers_reference_the_shared_constant():
    assert shomescale_policy.MESH_CIDR == shared.MESH_SECURITY_CIDR
    assert str(shomescale_metrics.CGNAT_RESERVED) == shared.MESH_SECURITY_CIDR
    assert str(client_routes.MESH_SPACE) == shared.MESH_SECURITY_CIDR
    assert str(client_wireguard._CGNAT) == shared.MESH_SECURITY_CIDR


def test_allocation_consumers_reference_the_shared_constant():
    assert shomescale_ca.SSH_MESH_CIDR == shared.MESH_ALLOCATION_CIDR
    assert (inspect.signature(shomescale_nft.render_ruleset)
            .parameters["mesh_prefix"].default == shared.MESH_ALLOCATION_CIDR)
    assert (inspect.signature(client_router.RouterApplier.__init__)
            .parameters["mesh_prefix"].default == shared.MESH_ALLOCATION_CIDR)


# shared.py IS the source; shomescale_dns_policy's blocklist deliberately
# covers the whole RFC 6598 reserved space (rebinding scope, documented at
# the site). Neither may be pattern-scanned as a "consumer".
_CONSUMER_MODULES = (
    "shomescale_policy.py", "shomescale_metrics.py", "client_routes.py",
    "client_wireguard.py", "shomescale_ca.py", "client_router.py",
    "shomescale_nft.py",
)

_MESH_LITERAL = re.compile(r"^100\.64\.\d{1,3}\.\d{1,3}/\d{1,2}$")


def test_no_consumer_re_spells_a_mesh_cidr_literal():
    offenders = []
    for name in _CONSUMER_MODULES:
        with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=name)
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                                 ast.AsyncFunctionDef)):
                body = getattr(node, "body", None)
                if (body and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)):
                    docstrings.add(id(body[0].value))
        for node in ast.walk(tree):
            if (id(node) not in docstrings
                    and isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and _MESH_LITERAL.match(node.value)):
                offenders.append("%s:%d %r" % (name, node.lineno,
                                               node.value))
    assert not offenders, (
        "mesh CIDR literal re-spelled in a consumer module — import "
        "shared.MESH_ALLOCATION_CIDR / shared.MESH_SECURITY_CIDR "
        "instead:\n  " + "\n  ".join(offenders))
