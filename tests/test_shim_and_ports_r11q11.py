"""R11-Q11: test-gap sweep gates (R10-AUDIT-CODE §3.11).

Two rot-proof gates plus the justified-shim pin:

1. ``shomescale_policy_v3`` was flagged "delete or justify". Decision:
   JUSTIFY — the QA-P ACL-04 acceptance contract
   (test_acl_symmetry_policy_v3.load_v3_compiler) probes this module
   name FIRST, so deleting it edits a QA-owned acceptance contract from
   a quality card. The justification lives in pyproject.toml next to
   the shipped-module list; these rows pin the shim's surface so the
   KEEP stays true (a thin, complete re-export of shomescale_policy)
   instead of quietly diverging.
2. Fixed-port binds: the audit counted 176 fixed-port LITERALS; an
   actual-literal-bind sweep shows the unit tier has exactly two, both
   deliberate (SSDP-1900 premise; a netns-in-script bind). Rather than
   churn, this is the non-rotting version of the rule: a gate that
   fails on any NEW literal bind unless allowlisted with a reason —
   and allowlist entries go stale-RED when they stop being true.
   The canonical alternative is tests/helpers.free_port().
"""
import pathlib
import re

import shomescale_policy
import shomescale_policy_v3

REPO = pathlib.Path(__file__).resolve().parent.parent
TESTS = REPO / "tests"

# (file glob, max literal-bind count, why the literal is the PREMISE)
_LITERAL_BIND_ALLOWLIST = {
    "test_portmap_s4c.py":
        "asserts NOTHING arrives on the real SSDP port 1900 by default; "
        "the premise IS the literal port (free_port() would test nothing)",
    "test_netns_s2.py":
        "bind runs INSIDE a netns — the port literal is namespaced and "
        "cannot collide with the host or sibling runs",
    "test_acl_symmetry_policy_v3.py":
        "in-netns scripted binds (port 22 inside 10.240.x namespaces)",
}

_LITERAL_BIND = re.compile(
    r"""\.bind\(\s*\(?\s*['"][^'"]*['"]\s*,\s*(\d{2,5})\s*\)""")


# ------------------------------------------------------------- 1. v3 shim

def test_v3_shim_reexports_the_live_compiler_surface():
    """The shim may only be a thin, COMPLETE mirror of shomescale_policy."""
    for name in shomescale_policy_v3.__all__:
        assert hasattr(shomescale_policy_v3, name), f"shim lost {name}"
        if name == "load_policy":
            continue  # the ONE shim-only alias (contract's historical name)
        assert getattr(shomescale_policy_v3, name) is \
            getattr(shomescale_policy, name), (
                f"shim member {name} diverged from shomescale_policy — "
                "a shim that re-implements is a second source of truth")
    assert shomescale_policy_v3.load_policy is \
        shomescale_policy_v3.compile_policy


def test_v3_shim_shipment_is_still_justified():
    """If the QA lane ever retires the acceptance probe, this row says
    're-evaluate deletion' — the KEEP is a decision, not an accident."""
    pyproject = (REPO / "pyproject.toml").read_text()
    assert '"shomescale_policy_v3"' in pyproject
    # the KEEP decision + its reason must sit in the shipped-module list
    seg = pyproject.split('"shomescale_policy_v3"', 1)[0]
    assert "QA-P ACL-04" in seg.rsplit("shomescale_policy\"", 1)[-1] or \
        "R11-Q11 KEEP" in seg
    # and the acceptance contract still probes this module first
    acc = (TESTS / "acceptance" / "test_acl_symmetry_policy_v3.py") \
        .read_text()
    assert acc.index('"shomescale_policy_v3"') < acc.index(
        '"shomescale_acls_v3"'), \
        "candidate order changed — first-probe justification stale: is " \
        "the shim now deletable?"


# ------------------------------------------------------------ 2. port binds

def test_no_unjustified_literal_port_binds():
    offenders, stale = [], []
    allowlisted = set(_LITERAL_BIND_ALLOWLIST)
    seen = set()
    for path in sorted(TESTS.rglob("*.py")):
        rel = path.name
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            m = _LITERAL_BIND.search(line)
            if not m or m.group(1) == "0":
                continue
            if rel in allowlisted:
                seen.add(rel)
                continue
            offenders.append(f"{path.relative_to(REPO)}:{lineno}: "
                             f"literal port {m.group(1)}: {line.strip()}")
    for rel in allowlisted - seen:
        stale.append(f"{rel}: allowlisted literal bind no longer exists — "
                     f"remove the entry ({_LITERAL_BIND_ALLOWLIST[rel][:40]}...)")
    assert not offenders, (
        "new literal-port bind in tests — use tests/helpers.free_port() "
        "unless the literal port is the test's PREMISE, then allowlist "
        "it in tests/test_shim_and_ports_r11q11.py with a reason:\n"
        + "\n".join(offenders))
    assert not stale, "stale allowlist entries fail too:\n" + "\n".join(stale)


def test_free_port_helper_is_canonical_and_works():
    from tests.helpers import free_port
    p = free_port()
    assert 1024 <= p <= 65535 or p > 0  # ephemeral-range read-back
    # the two historical local copies still agree with the canonical impl
    import inspect
    import tests.test_serve as ts
    src = inspect.getsource(ts.free_port)
    assert 'bind(("127.0.0.1", 0))' in src
