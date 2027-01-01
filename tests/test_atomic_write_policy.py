"""R11-Q4: one shared atomic writer — delegation + crash-proof semantics.

The G7 gate re-keyed (audit t_5afb1831 §3.4): instead of grepping four
variable names, the authoritative check is that every consolidated writer
DELEGATES to ``shared.atomic_write``/``atomic_write_json`` and that the
helper preserves fsync-file + fsync-dir + 0600-before-rename + rotate
semantics for all four live call sites.
"""

import inspect
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import shomescale_audit
import shomescale_state as st


# ---------------------------------------------------------------------------
# Delegation (the G7 re-key): all four writers go through the helper
# ---------------------------------------------------------------------------

WRITERS = [
    ("shared.write_private_json", shared.write_private_json),
    ("shomescale_state.write_json_atomic", st.write_json_atomic),
    ("shomescale_api._JsonStore._save_unlocked", None),   # needs module load
    ("shomescale_audit._atomic_write", shomescale_audit._atomic_write),
]


def _api_save_source():
    import shomescale_api
    return inspect.getsource(shomescale_api._JsonStore._save_unlocked)


class TestDelegation:
    def test_write_private_json_delegates(self):
        src = inspect.getsource(shared.write_private_json)
        assert "atomic_write_json" in src

    def test_state_writer_delegates(self):
        src = inspect.getsource(st.write_json_atomic)
        assert "shared_atomic_write_json" in src

    def test_credential_store_delegates(self):
        src = _api_save_source()
        assert "atomic_write_json" in src

    def test_audit_writer_delegates(self):
        src = inspect.getsource(shomescale_audit._atomic_write)
        assert "shared_atomic_write" in src

    def test_no_o_trunc_predictable_tmp_in_consolidated_writers(self):
        """The old credential-store pattern (O_TRUNC + path + '.tmp') must
        not come back in any consolidated module (G7b tripwire, pytest half)."""
        import shomescale_api
        for mod in (shared, st, shomescale_audit, shomescale_api):
            src = inspect.getsource(mod)
            code = "\n".join(ln for ln in src.splitlines()
                             if not ln.strip().startswith("#"))
            assert "O_TRUNC" not in code, mod.__name__


# ---------------------------------------------------------------------------
# Functional: the helper's guarantees, exercised THROUGH all four writers
# ---------------------------------------------------------------------------

@pytest.fixture
def fsync_log(monkeypatch):
    """Record every directory fsync the helper performs."""
    seen = []
    real = shared._fsync_dirname

    def spy(dirname):
        seen.append(dirname)
        return real(dirname)

    monkeypatch.setattr(shared, "_fsync_dirname", spy)
    return seen


class TestLiveWriters:
    def test_write_private_json_dir_fsyncs(self, tmp_path, fsync_log):
        p = str(tmp_path / "peers.json")
        shared.write_private_json(p, {"items": [1, 2]})
        assert json.load(open(p)) == {"items": [1, 2]}
        assert os.stat(p).st_mode & 0o777 == 0o600
        assert str(tmp_path) in fsync_log

    def test_state_writer_dir_fsyncs_and_rotates(self, tmp_path, fsync_log):
        st.set_ephemeral(False)
        p = str(tmp_path / "state.json")
        st.write_json_atomic(p, {"v": 1})
        st.write_json_atomic(p, {"v": 2})
        assert json.load(open(p)) == {"v": 2}
        assert json.load(open(p + ".bak1")) == {"v": 1}
        assert str(tmp_path) in fsync_log
        assert os.stat(p).st_mode & 0o777 == 0o600

    def test_credential_store_roundtrip_and_perms(self, tmp_path, fsync_log):
        import shomescale_api
        p = str(tmp_path / "credentials")
        store = shomescale_api._JsonStore(p)
        store.data = {"items": [{"id": "k1", "hash": "abc"}]}
        store._save_unlocked()
        assert json.load(open(p)) == store.data
        assert os.stat(p).st_mode & 0o777 == 0o600
        assert str(tmp_path) in fsync_log
        # no predictable companion temp left behind
        assert not os.path.exists(p + ".tmp")
        # reload round-trip
        again = shomescale_api._JsonStore(p)
        assert again.data == store.data

    def test_audit_writer_dir_fsyncs(self, tmp_path, fsync_log):
        p = str(tmp_path / "audit.jsonl")
        shomescale_audit._atomic_write(p, '{"seq":1}\n')
        assert open(p).read() == '{"seq":1}\n'
        assert os.stat(p).st_mode & 0o777 == 0o600
        assert str(tmp_path) in fsync_log


# ---------------------------------------------------------------------------
# Helper semantics
# ---------------------------------------------------------------------------

class TestHelper:
    def test_str_bytes_and_type_error(self, tmp_path):
        p = str(tmp_path / "f")
        shared.atomic_write(p, "text")
        assert open(p).read() == "text"
        shared.atomic_write(p, b"bytes")
        assert open(p, "rb").read() == b"bytes"
        with pytest.raises(TypeError):
            shared.atomic_write(p, {"not": "allowed"})

    def test_mode_applied_before_rename(self, tmp_path):
        p = str(tmp_path / "f.json")
        shared.atomic_write_json(p, {"a": 1}, mode=0o644)
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o644

    def test_fsync_dir_option_off(self, tmp_path, fsync_log):
        p = str(tmp_path / "f")
        shared.atomic_write(p, "x", fsync_dir=False)
        assert str(tmp_path) not in fsync_log

    def test_rotation_chain_and_cap(self, tmp_path):
        p = str(tmp_path / "f")
        for i in range(4):
            shared.atomic_write(p, "v%d" % i, rotate=2)
        assert open(p).read() == "v3"
        assert open(p + ".bak1").read() == "v2"
        assert open(p + ".bak2").read() == "v1"
        assert not os.path.exists(p + ".bak3")

    def test_first_write_does_not_shift_existing_chain(self, tmp_path):
        """Rotation is for REPLACEMENTS: a first write must not rotate an
        unrelated existing .bak chain (shomescale_state semantics)."""
        p = str(tmp_path / "fresh")
        (tmp_path / "fresh.bak1").write_text("keep")
        shared.atomic_write(p, "new", rotate=5)
        assert open(p).read() == "new"
        assert open(p + ".bak1").read() == "keep"

    def test_failure_preserves_previous_content(self, tmp_path, monkeypatch):
        p = str(tmp_path / "f")
        shared.atomic_write(p, "GOOD")

        def boom(*a, **k):
            raise OSError("simulated power cut before publish")

        monkeypatch.setattr(shared.os, "replace", boom)
        with pytest.raises(OSError):
            shared.atomic_write(p, "BAD", rotate=2)
        assert open(p).read() == "GOOD"
        # temp cleaned; no strays in the directory
        assert sorted(os.listdir(str(tmp_path))) == ["f"]

    def test_json_payload_matches_state_format(self, tmp_path):
        """Byte-format compat with the pre-R11 state writer
        (indent=2, sort_keys, no trailing newline)."""
        p = str(tmp_path / "a")
        q = str(tmp_path / "b")
        obj = {"b": 1, "a": {"z": [1, 2]}}
        st.set_ephemeral(False)
        st.write_json_atomic(p, obj)
        shared.atomic_write_json(q, obj, sort_keys=True)
        assert open(p, "rb").read() == open(q, "rb").read()
        assert open(q).read() == json.dumps(obj, indent=2, sort_keys=True)
