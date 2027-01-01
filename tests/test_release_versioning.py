"""Release-versioning and coordinator packaging gates."""

import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _version_in(path, pattern):
    text = open(os.path.join(REPO_ROOT, path), encoding="utf-8").read()
    m = re.search(pattern, text, re.M)
    assert m, "no version found in %s" % path
    return m.group(1)


def test_version_strings_agree_with_shared_version():
    import shared
    assert re.match(r"^\d+\.\d+\.\d+$", shared.VERSION)
    assert _version_in("pyproject.toml", r'^version\s*=\s*"([^"]+)"') == shared.VERSION
    assert _version_in("packaging/debian/control", r"^Version:\s*(\S+)") == shared.VERSION
    assert _version_in("packaging/rpm/shomescale.spec", r"^Version:\s*(\S+)") == shared.VERSION


def test_api_version_tracks_shared_version():
    """R10-V1: shomescale_api.API_VERSION was 0.6.0-dev long after the
    release line hit 1.0.0 — telemetry/hello reported a stale dev API
    version. The wire API version now TRACKS shared.VERSION; a deliberate
    fork must replace this row with a documented compatibility matrix."""
    import shomescale_api
    import shared
    assert shomescale_api.API_VERSION == shared.VERSION


def test_install_tree_ships_coordinator_entry_and_unit():
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        dest = os.path.join(tmp, "root")
        os.makedirs(dest)
        r = subprocess.run(["bash", os.path.join(REPO_ROOT, "packaging", "install-tree.sh"), dest],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        wrapper = os.path.join(dest, "usr", "bin", "shomescale-server")
        assert os.access(wrapper, os.X_OK)
        text = open(wrapper, encoding="utf-8").read()
        assert 'sys.path.insert(0, "/usr/lib/shomescale")' in text
        assert "from server import main" in text
        assert os.path.exists(os.path.join(dest, "usr", "lib", "systemd", "system",
                                           "shomescale-server.service"))
        assert os.path.exists(os.path.join(dest, "etc", "default", "shomescale-server"))
        for unit in ("shomescaled.service", "shomescale-server.service"):
            text = open(os.path.join(dest, "usr", "lib", "systemd", "system",
                                     unit), encoding="utf-8").read()
            # systemd treats ${VAR} as one argument; unquoted $VAR word-splits.
            assert "${" not in text, "%s uses brace-expanded env var" % unit
