"""R2.3 policy-v3 entry point (QA-P ACL-04 merge-gate contract module).

The implementation lives in :mod:`shomescale_policy`; this module provides
the exact surface the acceptance contract in
``tests/acceptance/test_acl_symmetry_policy_v3.py`` probes first:
``shomescale_policy_v3.compile_policy`` / ``load_policy``.
"""

from shomescale_policy import (  # noqa: F401
    CheckDecision,
    PolicyEngine,
    PolicyManager,
    PolicyRejected,
    compile_policy,
    migrate_legacy,
    persist_policy_atomic,
    policy_hash_of,
    strip_hujson,
)

load_policy = compile_policy

__all__ = [
    "CheckDecision",
    "PolicyEngine",
    "PolicyManager",
    "PolicyRejected",
    "compile_policy",
    "load_policy",
    "migrate_legacy",
    "persist_policy_atomic",
    "policy_hash_of",
    "strip_hujson",
]
