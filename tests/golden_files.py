"""Golden-file harness (design §8 L1).

Generated dataplane artefacts (sysctl files, snapshot manifests, command
sequences) are snapshotted under ``tests/golden/`` and diffed in review; any
change becomes a reviewable diff, "the only realistic way to catch a
silently-widened forward rule" (§8 L1). Regenerate deliberately with::

    UPDATE_GOLDENS=1 python -m pytest tests/test_golden_files.py
"""

import difflib
import os

GOLDEN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden")


def golden_path(name):
    return os.path.join(GOLDEN_DIR, name + ".golden")


def assert_golden(name, text):
    """Compare ``text`` against tests/golden/<name>.golden (or record it)."""
    path = golden_path(name)
    if os.environ.get("UPDATE_GOLDENS"):
        os.makedirs(GOLDEN_DIR, exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return
    if not os.path.exists(path):
        raise AssertionError(
            "golden %s missing — generate with UPDATE_GOLDENS=1" % name)
    with open(path) as f:
        expected = f.read()
    if expected != text:
        diff = "\n".join(difflib.unified_diff(
            expected.splitlines(), text.splitlines(),
            fromfile=path, tofile="<generated>", lineterm=""))
        raise AssertionError(
            "golden mismatch for %s (review the diff; UPDATE_GOLDENS=1 to "
            "re-record):\n%s" % (name, diff))
