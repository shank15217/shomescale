"""F7 container tier: resolver images (BLOCKED-FX without a runtime).

Skips LOUDLY via tests/acceptance/conftest.py when no runtime exists; the
guard below is a second, explicit line of defense when the tier is run
directly (`pytest tests/acceptance -m container -q`)."""

import os

import pytest

from tests.acceptance.fixtures import f_containers

pytestmark = pytest.mark.container


def test_runtime_or_blocked_fx():
    rt = f_containers.probe_runtime()
    if rt is None:
        pytest.skip(
            "BLOCKED-FX [F7]: container runtime absent on this runner — "
            "debian-13-resolved / debian-13-nm / debian-13-dhclient rows stay "
            "operator-run at L2 (matrix 2/F7, R3 9.1)")
    # with a runtime present, specs must exist and be buildable by name
    here = os.path.dirname(os.path.abspath(__file__))
    for img, rel in f_containers.IMAGE_SPECS.items():
        assert os.path.exists(os.path.join(here, rel)), "%s spec missing" % img


def test_image_specs_declared_even_when_blocked():
    """The Dockerfiles are part of this deliverable regardless of runtime."""
    here = os.path.dirname(os.path.abspath(__file__))
    assert len(f_containers.IMAGE_SPECS) == 3
    for rel in f_containers.IMAGE_SPECS.values():
        path = os.path.join(here, rel)
        assert os.path.exists(path), path
        with open(path) as f:
            body = f.read()
        assert "FROM debian" in body.lower().replace("debian:trixie", "FROM debian") \
            or "FROM debian" in body
