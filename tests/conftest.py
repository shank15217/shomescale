"""Shared pytest config for shomescale tests (QA-H t_dd70dca0).

Registers the acceptance matrix markers (matrix section 4):
  acceptance(id=...)  matrix row id, e.g. @pytest.mark.acceptance(id="ACL-01")
  netns               needs root + netns capability (fixture F1); loud skip otherwise
  container           needs a container runtime (fixture F7); loud skip otherwise
  property            seeded property / scale tests (fixture F4)
  chaos               fault-injection tests (fixture F6); bounded < 60 s
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


def pytest_configure(config):
    for line in (
        "acceptance(id): acceptance-matrix row id (e.g. ACL-01, DNS-16)",
        "netns: requires root + netns capability (F1); skips loudly when unprivileged",
        "container: requires a container runtime (F7); skips loudly (BLOCKED-FX) when absent",
        "property: seeded property/scale tests driven by the F4 store fixture",
        "chaos: F6 fault-injection tests; every loop is bounded < 60 s in CI",
    ):
        config.addinivalue_line("markers", line)
