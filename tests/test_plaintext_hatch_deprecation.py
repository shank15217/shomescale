"""R11-Q10: the plaintext-hatch deprecation promise is CI-falsifiable.

The hatch was announced "DEPRECATED, one release" in v1.0.0 and survived
into v1.1.0 because nothing could fail the build when the promise expired.
These tests make the promise machine-checked (R10-AUDIT-CODE §3.10):

1. ``shared.PLAINTEXT_HATCH_REMOVAL`` exists, parses as a release, and is
   strictly ahead of ``shared.VERSION``. The moment the train bumps
   VERSION to the removal release this test goes RED: the hatch must then
   be deleted or the constant consciously rewritten with a reason.
2. Every deprecation notice points at the CONSTANT by name, never a
   hardcoded "next release"/"one release" claim — so the promise has a
   single source of truth and cannot silently rot across files.
3. The vague wording that started the rot ("one-release", "NEXT RELEASE")
   no longer appears anywhere in runtime modules.
"""
import pathlib
import re

import shared

REPO = pathlib.Path(__file__).resolve().parent.parent

# Runtime modules that implement or expose the plaintext hatch. Every one
# must carry the PLAINTEXT_HATCH_REMOVAL pointer in its deprecation text.
HATCH_FILES = (
    "client.py",
    "server.py",
    "shomescale_transport.py",
    "shomescale_auth.py",
)

_POINTER = "PLAINTEXT_HATCH_REMOVAL"

# Vague relative promises: what §3.10 counted as "a deprecation notice
# that lies". Matched case-insensitively against runtime sources.
_VAGUE = re.compile(
    r"one[- ]release|removed (?:in|the) next release|will be removed",
    re.IGNORECASE,
)


def _release_tuple(value: str) -> tuple:
    return tuple(int(p) for p in value.split("."))


def test_removal_constant_exists_and_is_a_release():
    value = shared.PLAINTEXT_HATCH_REMOVAL
    assert isinstance(value, str)
    assert re.fullmatch(r"\d+\.\d+\.\d+", value), value


def test_current_version_is_still_before_the_removal_release():
    """RED the moment VERSION reaches the removal release while the hatch
    still ships: remove the hatch or rewrite the constant with a reason."""
    assert _release_tuple(shared.VERSION) < _release_tuple(
        shared.PLAINTEXT_HATCH_REMOVAL), (
        f"shared.VERSION {shared.VERSION} reached the plaintext-hatch "
        f"removal release {shared.PLAINTEXT_HATCH_REMOVAL}: delete the "
        "plaintext paths (--allow-plaintext / --insecure-plaintext in "
        "client.py, server.py, shomescale_transport.py, "
        "shomescale_auth.py) or consciously bump "
        "shared.PLAINTEXT_HATCH_REMOVAL with an operator-approved reason")


def test_hatch_files_point_at_the_constant():
    for name in HATCH_FILES:
        src = (REPO / name).read_text()
        assert _POINTER in src, (
            f"{name}: every plaintext-hatch deprecation notice must name "
            f"shared.{_POINTER}, not a hardcoded release")


def test_vague_release_promises_are_gone_from_runtime_sources():
    offenders = []
    for path in sorted(REPO.glob("*.py")):
        if path.name == "conftest.py":
            continue
        for lineno, line in enumerate(
                path.read_text().splitlines(), 1):
            if _POINTER in line:
                continue  # lines quoting the constant by name are honest
            if _VAGUE.search(line):
                offenders.append(f"{path.name}:{lineno}: {line.strip()}")
    assert not offenders, (
        "vague deprecation wording (one-release / NEXT RELEASE / will be "
        f"removed) is unfalsifiable; name shared.{_POINTER} instead:\n"
        + "\n".join(offenders))
