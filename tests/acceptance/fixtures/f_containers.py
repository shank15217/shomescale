"""F7: resolver container images — runtime probe + image specs.

The three images (specs in ../images/*.Dockerfile) exist ONLY as build
specs; nothing is built or run on a runner without a container runtime.
`probe_runtime()` returns None on runners without podman/docker, and the
-m container tier then skips loudly with BLOCKED-FX (matrix 2/F7, R3 9.1).
"""

import shutil
import subprocess

RUNTIMES = ("podman", "docker")

IMAGE_SPECS = {
    "debian-13-resolved": "images/debian13-resolved.Dockerfile",
    "debian-13-nm": "images/debian13-nm.Dockerfile",
    "debian-13-dhclient": "images/debian13-dhclient.Dockerfile",
}


def probe_runtime(timeout=10):
    """Return (name, version_line) for a working runtime, else None."""
    for exe in RUNTIMES:
        path = shutil.which(exe)
        if not path:
            continue
        try:
            r = subprocess.run([exe, "--version"], capture_output=True,
                               text=True, timeout=timeout)
        except Exception:
            continue
        if r.returncode == 0:
            line = (r.stdout or r.stderr).strip().splitlines()
            return exe, line[0] if line else exe
    return None
