"""shomescale S1 tests: effective feature set (§7.1)."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_features import (DEFAULT_FEATURES, effective_feature_set,
                             load_features, log_effective_features)


class TestLoad:
    def test_defaults_all_off(self):
        f = load_features(None)
        assert f["route_manager"] is False
        assert f["subnet_routing"] is False
        assert f["exit"]["enabled"] is False

    def test_missing_file_yields_defaults(self, tmp_path):
        assert load_features(str(tmp_path / "nope.json"))["route_manager"] is False

    def test_corrupt_file_yields_defaults(self, tmp_path):
        p = tmp_path / "features.json"
        p.write_text("{not json")
        assert load_features(str(p)) == DEFAULT_FEATURES

    def test_override_and_nested_merge(self, tmp_path):
        p = tmp_path / "features.json"
        p.write_text(json.dumps({"route_manager": True,
                                 "exit": {"allow_peers": ["pi-a"]}}))
        f = load_features(str(p))
        assert f["route_manager"] is True
        assert f["exit"]["enabled"] is False          # sibling default kept
        assert f["exit"]["allow_peers"] == ["pi-a"]

    def test_unknown_keys_pass_through(self, tmp_path):
        p = tmp_path / "features.json"
        p.write_text('{"future_thing": 7}')
        assert load_features(str(p))["future_thing"] == 7


class TestEffectiveString:
    def test_sorted_and_stable(self):
        s = effective_feature_set(load_features(None))
        parts = s.split(",")
        assert parts == sorted(parts)
        assert "route_manager=off" in s
        assert "exit=off" in s
        assert "safe_mode=0" in s

    def test_port_spray_flattens_comma_safe(self):
        """D8b regression: the nested port_spray block must flatten like
        port_mapping — a dict repr inside the comma-separated contract
        breaks the split(",")-sorted invariant (full-suite red at t_41fd6347)."""
        s = effective_feature_set(load_features(None))
        # R10 D3: defaults are no longer all-off. adaptive_path is the
        # first default-on dataplane feature; port_spray rides with it
        # (still inert without nat_traversal, clamps unchanged). The
        # rendering contract itself (comma-safe scalar flattening) is
        # what this test pins.
        assert "port_spray=on" in s             # default ON as of R10
        assert "adaptive_path=on" in s
        assert "{" not in s and "}" not in s    # no dict-repr leakage
        f = load_features(None)
        f["port_spray"]["enabled"] = True
        s_on = effective_feature_set(f)
        assert "port_spray=on" in s_on
        assert s_on.split(",") == sorted(s_on.split(","))

    def test_safe_mode_forces_exit_off(self):
        f = load_features(None)
        f["exit"]["enabled"] = True
        assert "exit=on" in effective_feature_set(f, safe_mode=False)
        assert "exit=off" in effective_feature_set(f, safe_mode=True)
        assert "safe_mode=1" in effective_feature_set(f, safe_mode=True)

    def test_log_line_contains_features(self):
        msg = log_effective_features(None, load_features(None), True)
        assert msg.startswith("Effective features:")
