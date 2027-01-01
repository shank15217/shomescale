"""R11-Q3: feature-gate schema validation (audit t_5afb1831 §3.3).

The bug class: {"nat_traversal": "no"} used to be TRUTHY — the node
half-enabled the ladder from a typo. validate_features now rejects mistyped
leaves to the schema default (never a guessed "on"), warns on unknown keys,
clamps spray bounds to the same limits the engine enforces, and the
effective string renders from the validated dataclass.
"""

import json
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_features import (DEFAULT_FEATURES, EffectiveFeatures,
                             effective_feature_set, feature_warnings,
                             load_features, log_effective_features,
                             validate_features)


def _feats(tmp_path, doc):
    p = tmp_path / "features.json"
    p.write_text(json.dumps(doc))
    return load_features(str(p))


class TestMistypedValues:
    def test_truthy_string_no_longer_enables(self, tmp_path):
        f = _feats(tmp_path, {"nat_traversal": "no"})
        assert f["nat_traversal"] is False          # NOT truthy-enabled
        assert any("nat_traversal" in w for w in feature_warnings())

    def test_truthy_string_true_text(self, tmp_path):
        f = _feats(tmp_path, {"route_manager": "true"})
        assert f["route_manager"] is False
        assert any("route_manager" in w for w in feature_warnings())

    def test_real_bools_still_work(self, tmp_path):
        f = _feats(tmp_path, {"nat_traversal": True, "relay": False})
        assert f["nat_traversal"] is True
        assert f["relay"] is False
        assert feature_warnings() == []

    def test_int_is_not_bool(self, tmp_path):
        f = _feats(tmp_path, {"ha_epochs": 1})
        assert f["ha_epochs"] is False
        assert any("ha_epochs" in w for w in feature_warnings())

    def test_nested_mistype_falls_back_per_leaf(self, tmp_path):
        f = _feats(tmp_path, {"exit": {"enabled": "yes",
                                       "allow_peers": ["pi-a"]}})
        assert f["exit"]["enabled"] is False        # truthy string rejected
        assert f["exit"]["allow_peers"] == ["pi-a"]  # good leaf kept
        assert any("exit.enabled" in w for w in feature_warnings())

    def test_whole_block_non_dict(self, tmp_path):
        f = _feats(tmp_path, {"exit": True})
        assert f["exit"] == DEFAULT_FEATURES["exit"]
        assert any("exit" in w for w in feature_warnings())

    def test_peerlist_must_be_list_of_str(self, tmp_path):
        f = _feats(tmp_path, {"exit": {"allow_peers": "pi-a"}})
        assert f["exit"]["allow_peers"] == []
        f2 = _feats(tmp_path, {"exit": {"allow_peers": [1, 2]}})
        assert f2["exit"]["allow_peers"] == []


class TestUnknownKeys:
    def test_unknown_top_level_kept_but_warned(self, tmp_path):
        f = _feats(tmp_path, {"nat_travrsal": True, "future_thing": 7})
        assert f["nat_travrsal"] is True            # forward-compat kept
        assert f["nat_traversal"] is False          # the real one stays off
        warns = " ".join(feature_warnings())
        assert "nat_travrsal" in warns and "unknown" in warns

    def test_unknown_nested_subkey_dropped_with_warning(self, tmp_path):
        f = _feats(tmp_path, {"port_spray": {"enabled": True, "budgt": 5}})
        assert "budgt" not in f["port_spray"]
        assert any("port_spray.budgt" in w for w in feature_warnings())

    def test_clean_file_has_no_warnings(self, tmp_path):
        f = _feats(tmp_path, {"nat_traversal": True,
                              "port_spray": {"enabled": True, "budget": 256}})
        assert feature_warnings() == []
        assert f["port_spray"]["budget"] == 256


class TestBounds:
    @pytest.mark.parametrize("key,limit", [("budget", 512),
                                           ("rate_pps", 20),
                                           ("max_peers", 16)])
    def test_spray_bounds_clamped_with_warning(self, tmp_path, key, limit):
        f = _feats(tmp_path, {"port_spray": {"enabled": True, key: 99999}})
        assert f["port_spray"][key] == limit
        assert any(key in w and "clamp" in w for w in feature_warnings())

    def test_spray_budget_under_range(self, tmp_path):
        f = _feats(tmp_path, {"port_spray": {"budget": 0}})
        assert f["port_spray"]["budget"] == 1
        assert feature_warnings()

    def test_mistyped_budget(self, tmp_path):
        f = _feats(tmp_path, {"port_spray": {"budget": "128"}})
        assert f["port_spray"]["budget"] == 128       # default, not coerced
        assert feature_warnings()

    def test_armed_revert_seconds(self, tmp_path):
        f = _feats(tmp_path, {"exit": {"armed_revert_seconds": -1}})
        assert f["exit"]["armed_revert_seconds"] == 0


class TestCorruptAndLogging:
    def test_non_dict_document_warns(self, tmp_path):
        p = tmp_path / "features.json"
        p.write_text("[1, 2]")
        f = load_features(str(p))
        assert f == DEFAULT_FEATURES
        assert any("not a JSON object" in w for w in feature_warnings())

    def test_warnings_are_logged_at_warning_level(self, tmp_path, caplog):
        with caplog.at_level(logging.WARNING, logger="shomescale-features"):
            _feats(tmp_path, {"nat_traversal": "no"})
        assert any(r.levelno == logging.WARNING and "nat_traversal" in r.message
                   for r in caplog.records)


class TestRenderer:
    def test_comma_safe_sorted_contract(self):
        s = effective_feature_set(load_features(None))
        parts = s.split(",")
        assert parts == sorted(parts)
        assert "{" not in s and "}" not in s

    def test_comma_safe_with_unknown_containers(self):
        """Nested unknown values must not break the split(",") contract."""
        s = effective_feature_set({"weird": {"a": [1, {"b": "x,y"}]},
                                   "flag": True})
        parts = s.split(",")
        assert parts == sorted(parts)

    def test_renders_from_schema_not_raw_dict(self):
        # raw dict with truthy string must render OFF (schema default)
        s = effective_feature_set({"nat_traversal": "no"})
        assert "nat_traversal=off" in s
        assert "nat_traversal=on" not in s

    def test_legacy_known_tokens_unchanged(self):
        # Token FORM is what this pins. R10 D3 (t_3c1ed27c) flipped two
        # defaults by design: adaptive_path ships ON and port_spray
        # follows nat_traversal machinery ON — same "k=v" tokens, new
        # values (see tests/test_features.py for the default contract).
        s = effective_feature_set(load_features(None))
        for tok in ("adaptive_path=on", "route_manager=off",
                    "subnet_routing=off",
                    "nat_traversal=off", "relay=off", "ha_epochs=off",
                    "exit=off", "port_mapping=off", "port_mapping_upnp=off",
                    "port_spray=on", "safe_mode=0"):
            assert tok in s

    def test_safe_mode_forces_exit_off(self):
        f = load_features(None)
        f["exit"]["enabled"] = True
        assert "exit=on" in effective_feature_set(f, safe_mode=False)
        assert "exit=off" in effective_feature_set(f, safe_mode=True)
        assert "safe_mode=1" in effective_feature_set(f, safe_mode=True)

    def test_stability_across_calls(self):
        doc = {"relay": True, "zzz_unknown": "a,b", "port_spray":
               {"enabled": True}}
        assert effective_feature_set(doc) == effective_feature_set(doc)

    def test_log_line(self):
        msg = log_effective_features(None, load_features(None), True)
        assert msg.startswith("Effective features:")
        assert "safe_mode=1" in msg


class TestDataclass:
    def test_validate_returns_dataclass(self):
        eff, warns = validate_features({"route_manager": True})
        assert isinstance(eff, EffectiveFeatures)
        assert eff.route_manager is True
        assert warns == []
        d = eff.to_dict()
        assert set(d) == set(DEFAULT_FEATURES)

    def test_to_dict_includes_unknowns_without_shadowing(self):
        eff, _ = validate_features({"brand_new": 1})
        assert eff.to_dict()["brand_new"] == 1
        assert eff.to_dict()["relay"] is False
