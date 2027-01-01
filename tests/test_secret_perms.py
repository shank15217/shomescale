"""P2-13: secret state files must never be momentarily world-readable.

Regression for the "write tmp then chmod" race: AdminEngine._save,
KeyEngine._save and PeersStore._save_unlocked must create their temp
files O_CREAT|O_WRONLY|O_EXCL at 0600, so no window exists (and no
chmod is needed after os.replace).
"""

import os
import stat
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
from tests.test_auth import fake_generate_keypair


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class TestWritePrivateJson(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "secrets.json")

    def test_result_file_is_0600(self):
        shared.write_private_json(self.path, {"k": "v"})
        self.assertEqual(mode(self.path), 0o600)
        import json
        with open(self.path) as f:
            self.assertEqual(json.load(f), {"k": "v"})

    def test_temp_file_is_0600_DURING_write(self):
        # Hook os.fsync: at that instant the temp file exists and its mode
        # is whatever mkstemp created it with. Anything group/other-readable
        # here re-introduces the leak window. R11-Q4: the temp name is now
        # UNPREDICTABLE (mkstemp `.tmp-<name>.XXXXXX`) — the old predictable
        # "<path>.tmp" is exactly the symlink/clobber target O_EXCL guarded
        # against one step at a time; discover the temp through the
        # directory instead of assuming its name.
        seen = {}
        real_fsync = os.fsync
        path = self.path
        d = os.path.dirname(path)

        def spy_fsync(fd):
            # R11-Q4 fires os.fsync twice: the temp fd (durability of
            # content — what this probe guards) and the containing dir
            # AFTER the rename (durability of the publish — nothing to
            # sample there). Sample the first call only.
            if seen:
                return real_fsync(fd)
            temps = [n for n in os.listdir(d) if n.startswith(".tmp-")]
            self.assertEqual(len(temps), 1, "exactly one in-flight temp")
            self.assertNotEqual(temps[0], os.path.basename(path) + ".tmp",
                                "temp name must be unpredictable")
            seen["mode"] = mode(os.path.join(d, temps[0]))
            return real_fsync(fd)

        with unittest.mock.patch("os.fsync", spy_fsync):
            shared.write_private_json(path, {"secret": "x"})
        self.assertIn("mode", seen, "fsync never called - write path changed?")
        self.assertEqual(seen["mode"], 0o600)
        # and no temp stray survives the successful write
        self.assertEqual([n for n in os.listdir(d) if n.startswith(".tmp-")],
                         [])

    def test_stale_tmp_does_not_break_save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:  # leftover from a crashed run (wide mode)
            f.write("garbage")
        os.chmod(tmp, 0o644)
        shared.write_private_json(self.path, {"ok": 1})
        self.assertEqual(mode(self.path), 0o600)

    def test_symlinked_tmp_is_not_written_through(self):
        # A predictable .tmp name is a symlink-planting target: O_EXCL
        # must not write through the link to a victim file.
        victim = os.path.join(self.tmp.name, "victim")
        os.symlink(victim, self.path + ".tmp")
        shared.write_private_json(self.path, {"ok": 1})
        self.assertFalse(os.path.exists(victim),
                         "content was written through a planted symlink")
        self.assertEqual(mode(self.path), 0o600)

    def test_wide_mode_target_narrowed_on_next_save(self):
        with open(self.path, "w") as f:
            f.write("{}")
        os.chmod(self.path, 0o644)  # e.g. created by an older release
        shared.write_private_json(self.path, {"ok": 1})
        self.assertEqual(mode(self.path), 0o600)


class TestEnginesSave0600(unittest.TestCase):
    """The three secret writers, each tested for file mode immediately
    after the public operation that persists."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def test_admin_engine(self):
        import shomescale_auth as auth
        eng = auth.AdminEngine(os.path.join(self.dir, auth.ADMINS_FILE))
        eng.create("root-admin")
        self.assertEqual(mode(os.path.join(self.dir, auth.ADMINS_FILE)), 0o600)

    def test_key_engine(self):
        # R2.2: the engine writes pubkeys.json (public material, still
        # 0600 — it is topology) plus escrow.json ONLY while legacy
        # private keys await migration. Both must be 0600.
        from shomescale_rotation import KeyEngine, PUBKEYS_FILE, ESCROW_FILE
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                 fake_generate_keypair):
            keys = KeyEngine(self.dir)
            keys.create_keypair("peer-1")
        self.assertEqual(mode(os.path.join(self.dir, PUBKEYS_FILE)), 0o600)
        self.assertEqual(mode(os.path.join(self.dir, ESCROW_FILE)), 0o600)

    def test_peers_store(self):
        from shomescale_store import PeersStore
        peers_file = os.path.join(self.dir, "peers.json")
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                 fake_generate_keypair):
            store = PeersStore(peers_file)
            store.register("alice", "", "1.2.3.4:51820")
        self.assertEqual(mode(peers_file), 0o600)


if __name__ == "__main__":
    unittest.main()
