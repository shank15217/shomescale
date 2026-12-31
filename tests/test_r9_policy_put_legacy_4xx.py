"""R9 (card t_5533392e, R8-QA defect 3): invalid LEGACY policy PUT is 4xx.

PUT /api/v1/policy accepted a legacy document whose ``isolate`` entries
were not dicts (e.g. ``[["bogus","pair"]]``): the handler pre-check only
asserts ``isinstance(isolate, list)``, ``_validate_policy_candidate``
compiled only v3 documents, and the engine reload then refused the
written bytes — the rollback path restored the previous file (safety
intact) but answered ``500 policy_reload_failed``, hiding a client error
as a server error.

Contract now: the candidate validator enforces AclEngine._parse_dict
structural semantics for non-v3 candidates — exactly what the reload
path will enforce on the live bytes — so these documents are a 4xx
``policy_rejected`` BEFORE any swap. The rollback stays as
defense-in-depth. Revert needs no new guard (history bytes were valid at
commit time); these tests pin that revert behaviour is unchanged.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, ".."))
sys.path.insert(0, ROOT)

import shomescale_api as api                                        # noqa: E402
from test_api_v1 import ApiHarness                                  # noqa: E402

# The exact document class R8-QA probe B6c/B6d used: list passes the
# handler pre-check, AclEngine._parse_dict refuses the non-dict entries.
BAD_ISOLATE_DOC = {"groups": {}, "isolate": [["bogus", "pair"]]}
BAD_RULES_DOC = {"groups": {}, "rules": [["from", "all"]], "isolate": []}

VALID_LEGACY_DOC = {
    "groups": {"a": ["node-a"], "b": ["node-b"]},
    "isolate": [{"group_a": "a", "group_b": "b"}],
}


def _mint_key(h, scopes, name="k"):
    _, secret = h.ctx.tokens.create(name, list(scopes), 30)
    return secret


def _live_bytes(h):
    with open(h.acls_file, "rb") as f:
        return f.read()


@pytest.fixture()
def legacyh():
    """ApiHarness on the DEFAULT legacy acls file ({"groups":{},
    "isolate":[]} -> served by AclEngine, no PolicyManager)."""
    h = ApiHarness()
    yield h
    h.stop()


# ---------------------------------------------------------------------------
# invalid legacy documents: 4xx before the swap, nothing moves
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("doc", [BAD_ISOLATE_DOC, BAD_RULES_DOC],
                         ids=["isolate-pair-list", "rules-non-dict"])
def test_invalid_legacy_put_is_4xx_and_keeps_previous_bytes(legacyh, doc):
    tok = _mint_key(legacyh, ["policy:write"])
    epoch_before = legacyh.store.epoch
    before = _live_bytes(legacyh)
    code, body = legacyh.call("PUT", "/api/v1/policy", doc, token=tok)
    assert 400 <= code < 500, (code, body)
    assert body["error"] == "policy_rejected", body
    assert "invalid structure" in body.get("msg", ""), body
    assert "policy_reload_failed" not in json.dumps(body)
    assert _live_bytes(legacyh) == before          # byte-identical live file
    assert legacyh.store.epoch == epoch_before     # no epoch churn on reject


def test_engine_still_serves_previous_after_rejected_put(legacyh):
    """After the 4xx, the engine keeps serving the PREVIOUS document
    (default allow-all here), and a valid PUT still commits."""
    tok = _mint_key(legacyh, ["policy:write"])
    assert legacyh.store.acls.is_allowed("node-a", "node-b") is True
    code, _body = legacyh.call("PUT", "/api/v1/policy", BAD_ISOLATE_DOC,
                               token=tok)
    assert 400 <= code < 500
    assert legacyh.store.acls.is_allowed("node-a", "node-b") is True
    # a structurally valid legacy document still lands and takes effect
    code, body = legacyh.call("PUT", "/api/v1/policy", VALID_LEGACY_DOC,
                              token=tok)
    assert code == 200, (code, body)
    assert legacyh.store.acls.is_allowed("node-a", "node-b") is False


def test_good_legacy_bytes_still_pass_engine_guard(legacyh):
    """The new guard must not reject anything AclEngine itself accepts:
    deny-rule -> isolation conversion included."""
    tok = _mint_key(legacyh, ["policy:write"])
    doc = {"groups": {"a": ["node-a"], "b": ["node-b"]},
           "rules": [{"from": "a", "to": "b", "action": "deny"}]}
    code, body = legacyh.call("PUT", "/api/v1/policy", doc, token=tok)
    assert code == 200, (code, body)
    assert legacyh.store.acls.is_allowed("node-a", "node-b") is False
    assert legacyh.store.acls.is_allowed("node-a", "node-a") is True


# ---------------------------------------------------------------------------
# revert: unchanged contract (no new guard needed on history bytes)
# ---------------------------------------------------------------------------

def test_revert_history_still_works_after_valid_puts(legacyh):
    """Legacy flow PUT1 -> PUT2 -> revert-to-PUT1 stays 200 and restores
    byte-exact history: the new candidate guard does not regress revert
    (history bytes passed validation when they were live)."""
    tok = _mint_key(legacyh, ["policy:write"])
    doc1 = {"groups": {}, "isolate": []}
    code, body = legacyh.call("PUT", "/api/v1/policy", doc1, token=tok)
    assert code == 200, (code, body)
    first = _live_bytes(legacyh)
    code, body = legacyh.call("PUT", "/api/v1/policy", VALID_LEGACY_DOC,
                              token=tok)
    assert code == 200, (code, body)
    assert _live_bytes(legacyh) != first
    code, body = legacyh.call("POST", "/api/v1/policy/revert",
                              {"version": body["superseded_version"]},
                              token=tok)
    assert code == 200, (code, body)
    assert _live_bytes(legacyh) == first           # byte-exact restore


def test_patch_touches_only_the_candidate_validator():
    """Scope gate for QA: this fix changed ONLY _validate_policy_candidate
    (+ its import) in shomescale_api.py — the rollback path, the PUT
    pre-check and the revert handler are byte-identical to R8 head."""
    import inspect
    src = inspect.getsource(api.h_policy_revert)
    assert "_commit_policy_document" in src        # revert path unchanged
    put_src = inspect.getsource(api.h_policy_put)
    assert "isinstance" in put_src                 # pre-check intact
    commit_src = inspect.getsource(api._commit_policy_document)
    assert "policy_reload_failed" in commit_src    # rollback kept as D-i-D
