"""t_ddcb6284: normalize untrusted strings at the JSON store boundary.

Origin: QA FINDING-1 (t_e09e4c96) + review t_c65daf28 (R7-A2). The JSON
PeersStore stored client report_path payloads VERBATIM — a CRLF/NUL/ESC
bearing aim landed on peers.json as-is, with only the R7 read layers
cleaning at the API edge. PgStore (R7-T2) already whitelisted at its own
boundary. These tests pin the closed gap:

  * record_path / record_netcheck now whitelist + bound + require
    str.isprintable() at the WRITE boundary; a hostile aim round-trip
    shows NORMALIZED bytes on disk (no CR/LF/NUL/ESC/U+2028 sequences
    anywhere in peers.json);
  * PG/JSON parity: both cleaner copies produce byte-equal output for a
    shared adversarial battery — this is the drift detector for the two
    rule copies (JSON in shomescale_store.py, PG in shomescale_store_pg);
  * the isprintable tightening (R7-A2) is pinned on the store rule and
    on shared.telemetry_sanitize_str.

Numeric finiteness (NaN/Inf) is deliberately NOT asserted here: that
rule belongs to t_dbf81728 and, when it lands, must be adopted by BOTH
cleaner copies in the same commit (the parity test below will then pin
it too).
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import shared
from shomescale_store import PeersStore
from shomescale_store_pg import PgStore

PUB = "AAAA" + "A" * 40

# Well-formed report_path payload (client_path.state_snapshot shape).
GOOD_PATHS = {
    "bob": {
        "state": "relay",
        "aim": "derp",
        "aim_endpoint": "198.51.100.9:443",
        "ladder": ["direct_wan", "derp_relay"],
        "fails": 3,
        "cooldown": 12.5,
        "evidence": {"tier": "relay", "assumed": False},
        "last_transition": 1730000100.0,
        "netcheck": None,
    },
    "carol": {
        "state": "direct",
        "aim": "endpoint",
        "aim_endpoint": "203.0.113.21:51820",
        "ladder": ["direct_wan"],
        "fails": 0,
        "cooldown": 0,
        "evidence": {"tier": "direct", "assumed": True},
        "last_transition": None,
        "netcheck": {"udp": True, "udp_blocked": False},
    },
}

GOOD_NETCHECK = {
    "ipv4": "203.0.113.7", "ipv6": None, "port_mapping": "none",
    "nat_type": "symmetric", "port_mapping_endpoint": None,
    "udp": True, "udp_blocked": False, "ipv6_supported": False,
    "mapping_varies_by_dest": True, "hairpin": False,
}


def _store(tmp_path):
    return PeersStore(os.path.join(str(tmp_path), "peers.json"), None)


def _registered(tmp_path):
    st = _store(tmp_path)
    ok, resp = st.register("alice", PUB, "1.2.3.4:51820")
    assert ok, resp
    return st, resp["uuid"]


# --------------------------------------------------------------------------
# Hostile aim round-trip: normalized bytes ON DISK
# --------------------------------------------------------------------------

HOSTILE = {
    "victim": {
        "state": "relay",
        "aim": "up\r\n[LOG] forged log line",
        "aim_endpoint": "\x1b[31mred-alert\x1b[0m",
        "ladder": ["direct_wan", "nul\x00byte", "line\u2028sep",
                   "x" * 65],
        "fails": 2,
        "evidence": {"ok": "fine", "esc": "\x1b]0;title\x07",
                     "nested": {"deep": "drop-me"},
                     "list": ["drop", "me"]},
        "evil_unknown": "should never reach disk",
        "last_transition": 1730000000.0,
        "netcheck": "not-a-dict",
    },
    "evil\u0000name": {"state": "direct"},
    5: {"state": "direct"},
    "junk-entry": "not-a-dict",
}


def test_hostile_aim_roundtrip_normalized_on_disk(tmp_path):
    st, uid = _registered(tmp_path)
    assert st.record_path(uid, HOSTILE)

    raw = open(os.path.join(str(tmp_path), "peers.json")).read()
    # json.dumps escapes exactly these byte-sequences for the control /
    # separator characters the CR/LF-only rule used to pass through.
    for banned in ("\\r", "\\n", "\\u001b", "\\u0000",
                   "\\u2028", "\\u2029"):
        assert banned not in raw, f"raw store still carries {banned}"
    assert "evil_unknown" not in raw
    assert "forged log line" not in raw
    assert "red-alert" not in raw

    stored = st.peers[uid]["paths"]
    v = stored["victim"]
    assert v["state"] == "relay"               # clean field survives
    assert "aim" not in v                       # CRLF aim dropped whole
    assert "aim_endpoint" not in v              # ANSI sequence dropped
    assert v["ladder"] == ["direct_wan"]        # NUL/U+2028/overlong gone
    assert v["evidence"] == {"ok": "fine"}      # scalars kept, junk gone
    assert "evil_unknown" not in v
    assert v["netcheck"] is None                # non-dict -> None
    assert "evil\x00name" not in stored         # hostile name dropped
    assert "junk-entry" not in stored           # non-dict entry dropped
    assert list(stored) == ["victim"]


def test_clean_snapshot_roundtrips_unchanged(tmp_path):
    st, uid = _registered(tmp_path)
    assert st.record_path(uid, GOOD_PATHS)
    st2_view = st.peers[uid]["paths"]
    assert st2_view == GOOD_PATHS               # well-formed: zero loss
    raw = open(os.path.join(str(tmp_path), "peers.json")).read()
    assert json.loads(raw)                      # store still parses


# --------------------------------------------------------------------------
# PG/JSON parity on a shared adversarial battery
# --------------------------------------------------------------------------

def _battery():
    cases = {
        "good": GOOD_PATHS,
        "crlf_aim": {"b": {"state": "relay", "aim": "up\r\nx"}},
        "ansi_endpoint": {"b": {"aim_endpoint": "\x1b[2J"}},
        "nul_ladder": {"b": {"ladder": ["a\x00b", "ok", 7, None, "c"]}},
        "u2028_state": {"b": {"state": "relay\u2028evil"}},
        "overlong": {"b" * 65: {"state": "relay"},
                     "c": {"state": "s" * 65, "aim": "s" * 64}},
        "unknown_fields": {"b": {"state": "relay", "cmd": "rm -rf /",
                                 "blob": ["x"] * 1000}},
        "bool_nums": {"b": {"fails": True, "cooldown": False,
                            "last_transition": 1.5}},
        "junk_nums": {"b": {"fails": "3", "cooldown": [1],
                            "last_transition": {"a": 1}}},
        "missing_keys": {"b": {"fails": None}},
        "non_dict_payload": ["list", "junk"],
        "non_dict_entry": {"b": "x", "c": 5},
        "int_name": {7: {"state": "relay"}},
        "fat_ladder": {"b": {"ladder": ["t"] * 40}},
        "fat_evidence": {"b": {"evidence": {f"k{i}": i for i in
                                            range(40)}}},
        "nested_evidence": {"b": {"evidence": {"a": {"b": "c"},
                                               "d": ["e"]}}},
        "fat_report": {f"p{i}": {"state": "relay"} for i in
                       range(600)},
        "netcheck_nested": {"b": {"netcheck": {"udp": True,
                                               "esc": "\x1b[0m",
                                               "x" * 65: "v"}}},
    }
    return cases


@pytest.mark.parametrize("case", sorted(_battery()))
def test_path_cleaner_pg_json_parity(case):
    payload = _battery()[case]
    assert PeersStore._clean_path_report(payload) == \
        PgStore._clean_path_report(payload), case


NETCHECK_BATTERY = [
    GOOD_NETCHECK,
    {"nat_type": "symmetric\r\n[LOG] injected"},
    {"nat_type": "sym\x1b[31mmetric"},
    {"ipv4": "0" * 65},
    {"ipv4": None, "ipv6": None},
    {"udp": "yes"},                      # non-bool -> dropped
    {"hairpin": None},
    {"totally_unknown": "dropped"},
    {"nat_type": "line\u2028break"},
    {},
]


@pytest.mark.parametrize("report", NETCHECK_BATTERY)
def test_netcheck_pg_json_parity(tmp_path, report):
    st, uid = _registered(tmp_path)
    assert st.record_netcheck(uid, dict(report))
    # PgStore._clean_netcheck is pure (no DB): compare boundaries.
    assert st.peers[uid]["netcheck"] == \
        PgStore._clean_netcheck(dict(report))
    if report is GOOD_NETCHECK:
        assert st.peers[uid]["netcheck"] == GOOD_NETCHECK


# --------------------------------------------------------------------------
# isprintable tightening (review R7-A2) pinned on every copy of the rule
# --------------------------------------------------------------------------

PRINTABLE_CASES = [
    ("plain", True), ("derp", True), ("198.51.100.9:443", True),
    ("relay 1", True),
    ("", True),          # store rule: empty passes; telemetry rule: no
    ("x" * 64, True), ("x" * 65, False),
    ("a\r\nb", False), ("a\x00b", False), ("\x1b[0m", False),
    ("a\u2028b", False), ("a\u2029b", False), ("tab\there", False),
]


@pytest.mark.parametrize("value,kept", PRINTABLE_CASES)
def test_bounded_str_rule(value, kept):
    both = (PeersStore._clean_bounded_str(value),
            PgStore._clean_bounded_str(value))
    assert both == ((value if kept else None),) * 2


@pytest.mark.parametrize("bad", ["\x1b[0m", "a\x00b", "a\u2028b",
                                 "a\r\nb", "x" * 65, ""])
def test_telemetry_sanitize_str_rejects_unprintable(bad):
    assert shared.telemetry_sanitize_str(bad) is None


def test_telemetry_sanitize_drops_ansi_capability():
    tel = shared.telemetry_sanitize({
        "version": 1, "client_version": "r7",
        "capabilities": ["lan", "\x1b[31mred"],
    })
    assert tel["client_version"] == "r7"
    assert tel["capabilities"] == ["lan"]
