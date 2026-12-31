"""R8-P1E (t_901c026e): packaging must ship EVERY top-level runtime module.

Release-blocker finding: packaging/install-tree.sh installed only a small
explicit name list and pyproject [tool.setuptools] py-modules listed 26/62
modules, so a staged install tree died with
``ModuleNotFoundError: shomescale_audit`` on ``import server`` and
``ModuleNotFoundError: shomescale_ha`` on ``import client_daemon``.

These tests are the regression gates:
  * pyproject py-modules == every top-level *.py module in the repo,
  * install-tree.sh stages the same complete set,
  * the four console entry modules import from the staged tree ONLY
    (temp cwd, PYTHONPATH=staged dir, repo cwd never on sys.path).
"""

import glob
import os
import re
import subprocess
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INSTALL_TREE = os.path.join(REPO_ROOT, "packaging", "install-tree.sh")
PYPROJECT = os.path.join(REPO_ROOT, "pyproject.toml")

ENTRY_MODULES = ("server", "client", "shomescaled", "client_daemon")


def top_level_modules():
    """All top-level *.py module names in the repo (flat-layout: every
    top-level module is a runtime module)."""
    names = []
    for path in glob.glob(os.path.join(REPO_ROOT, "*.py")):
        names.append(os.path.basename(path)[:-3])
    assert len(names) >= 60, (
        "sanity: expected the full flat module tree at %s, found %d"
        % (REPO_ROOT, len(names)))
    return set(names)


def pyproject_py_modules():
    """Parse [tool.setuptools] py-modules without tomllib (CI runs py3.9)."""
    text = open(PYPROJECT, encoding="utf-8").read()
    m = re.search(r"py-modules\s*=\s*\[(.*?)\]", text, re.S)
    assert m, "pyproject.toml has no [tool.setuptools] py-modules list"
    found = re.findall(r'["\']([A-Za-z_][A-Za-z0-9_]*)["\']', m.group(1))
    assert found, "py-modules list parsed empty"
    return set(found)


def stage_install_tree(tmp_path):
    """Run packaging/install-tree.sh into an isolated DESTROOT; return dest."""
    dest = os.path.join(str(tmp_path), "destroot")
    os.makedirs(dest)
    r = subprocess.run(["bash", INSTALL_TREE, dest],
                       capture_output=True, text=True)
    assert r.returncode == 0, (
        "install-tree.sh failed: %s\n%s" % (r.stdout, r.stderr))
    return dest


def test_pyproject_py_modules_cover_all_top_level_modules():
    missing = top_level_modules() - pyproject_py_modules()
    assert not missing, (
        "pyproject [tool.setuptools] py-modules is missing %d top-level "
        "module(s): %s" % (len(missing), ", ".join(sorted(missing))))


def test_install_tree_stages_all_top_level_modules(tmp_path):
    dest = stage_install_tree(tmp_path)
    staged = {os.path.basename(p)[:-3] for p in glob.glob(
        os.path.join(dest, "usr", "lib", "shomescale", "*.py"))}
    missing = top_level_modules() - staged
    assert not missing, (
        "install-tree.sh staged tree is missing %d module(s): %s"
        % (len(missing), ", ".join(sorted(missing))))


@pytest.mark.parametrize("entry", ENTRY_MODULES)
def test_staged_tree_imports_without_repo_on_path(tmp_path, entry):
    """Import each console entry module using ONLY the staged files.

    Runs from a temp cwd with PYTHONPATH limited to the staged module dir,
    so any ModuleNotFoundError proves a missed runtime dependency (the
    exact t_901c026e failure mode).
    """
    dest = stage_install_tree(tmp_path)
    staged_dir = os.path.join(dest, "usr", "lib", "shomescale")
    cwd = os.path.join(str(tmp_path), "cwd")
    os.makedirs(cwd)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": staged_dir,
        # Keep user/site dirs out so nothing sneaks in from ~/.local
        "PYTHONNOUSERSITE": "1",
        "HOME": cwd,
    }
    r = subprocess.run(
        [sys.executable, "-c",
         "import %s" % entry],
        cwd=cwd, env=env, capture_output=True, text=True)
    assert r.returncode == 0, (
        "import %s failed against staged tree only:\n%s" % (entry, r.stderr))


def test_install_tree_wrappers_unchanged(tmp_path):
    """Console wrappers keep the fixed-sys.path layout (t_901c026e kept
    wrappers/layout unchanged)."""
    dest = stage_install_tree(tmp_path)
    for name, mod in (("shomescale", "client"), ("shomescaled", "shomescaled")):
        path = os.path.join(dest, "usr", "bin", name)
        assert os.access(path, os.X_OK), path + " missing or not executable"
        text = open(path, encoding="utf-8").read()
        assert 'sys.path.insert(0, "/usr/lib/shomescale")' in text
        assert "from %s import main" % mod in text
