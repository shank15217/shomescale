"""R10-M7 authoritative gate: no operator-LAN IP literals in runtime code.

Why: a baked RFC1918 default (class: ``FALLBACK_UPSTREAM = 192.168.35.1``,
audit t_1122cfc9 §M7) is a deployment assumption masquerading as a default —
it black-holes on every network but the one it was typed on. This AST gate
scans the top-level RUNTIME modules for 192.168/16 and 172.16/12 IPv4
literals used as code constants:

  * comments are invisible to the AST (example prose is fine);
  * docstrings are excluded (test/example text is fine);
  * security BLOCKLISTS that must name these ranges are allowlisted per
    literal, with the reason encoded below.

10/8 is deliberately OUT of this gate's scope: the in-product netns harness
scaffolding legitimately carries TEST-style 10.240/16 underlay addresses
(audit §5 hygiene backlog to relocate into tests/). The ci/grep_gates.sh G8
grep is only the fast tripwire for value-position forms; this file is
authoritative (mirrors the G7 grep/pytest split).
"""

import ast
import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

_IP_RE = re.compile(
    r"(?:192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)\d{1,3}(?:\.\d{1,3})?"
    r"(?:/\d{1,2})?")

# (module, literal) -> why the literal is legitimate CODE, not a default.
ALLOWLIST = {
    ("shomescale_dns_policy.py", "192.168.0.0/16"):
        "DNS-rebinding BLOCKLIST: blocks these ranges, never dials them",
    ("shomescale_dns_policy.py", "172.16.0.0/12"):
        "DNS-rebinding BLOCKLIST: blocks these ranges, never dials them",
    ("shared.py", "172.16.0.0/12"):
        "RFC1918 DEFINITION set sanitizing advertised local endpoints "
        "(shared._RFC1918_CIDRS): a protocol fact, never a dial default",
    ("shared.py", "192.168.0.0/16"):
        "RFC1918 DEFINITION set sanitizing advertised local endpoints "
        "(shared._RFC1918_CIDRS): a protocol fact, never a dial default",
}


def _runtime_modules():
    names = sorted(f for f in os.listdir(REPO_ROOT) if f.endswith(".py"))
    assert len(names) > 40, "runtime-module scan found no modules — cwd bug"
    return names


def _docstring_node_ids(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                             ast.AsyncFunctionDef)):
            body = getattr(node, "body", None)
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                ids.add(id(body[0].value))
    return ids


def test_no_operator_lan_literals_in_runtime_code():
    offenders = []
    for name in _runtime_modules():
        path = os.path.join(REPO_ROOT, name)
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=name)
        docstrings = _docstring_node_ids(tree)
        for node in ast.walk(tree):
            if id(node) in docstrings:
                continue
            if (isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and _IP_RE.search(node.value)):
                if (name, node.value) in ALLOWLIST:
                    continue
                offenders.append("%s:%d %r" % (name, node.lineno,
                                               node.value))
    assert not offenders, (
        "operator-LAN IP literals as code constants — derive from config/"
        "route table or allowlist with a written reason:\n  "
        + "\n  ".join(offenders))


def test_allowlist_entries_are_still_used():
    """A dead allowlist entry hides a moved literal — fail until pruned."""
    present = set()
    for name in _runtime_modules():
        with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=name)
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and _IP_RE.search(node.value)):
                present.add((name, node.value))
    unused = set(ALLOWLIST) - present
    assert not unused, "stale gate allowlist entries: %s" % sorted(unused)
