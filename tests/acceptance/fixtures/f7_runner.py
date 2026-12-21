"""F7 driver: thin podman/docker orchestration for resolver-world tests.

Written for the QA-L container tier (DEP-02/03/04b/06, DNS-11..15).
NOT EXECUTED on the CI runner (no runtime -> the tier LOUD-SKIPs BLOCKED-FX;
see RUNBOOK-qa-l-deployment-p3.md for the operator procedure this mirrors).

Kept deliberately small: build / run / exec / cp / sha / pid-alive.
"""

import os
import subprocess

from tests.acceptance.fixtures import f_containers

REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", ".."))

CLIENT_FILES = (
    "client.py", "client_daemon.py", "client_dns.py",
    "client_wireguard.py", "shared.py", "shomescale_protocol.py",
)

OPT = "/opt/shomescale"


def _rt():
    rt = f_containers.probe_runtime()
    if rt is None:
        raise RuntimeError(
            "BLOCKED-FX: no podman/docker on this host — this tier is "
            "operator-run per RUNBOOK-qa-l-deployment-p3.md")
    return rt[0]


def _run(argv, timeout=300, check=True):
    r = subprocess.run([_rt(), *argv], capture_output=True, text=True,
                       timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(
            "command failed rc=%d: %s\nstderr: %s"
            % (r.returncode, " ".join(argv), (r.stderr or "")[-800:]))
    return r


def build_image(tag, dockerfile_rel):
    """Build one F7 image (spec: tests/acceptance/images/*.Dockerfile)."""
    return _run(["build", "-t", tag,
                 "-f", os.path.join(REPO_ROOT, dockerfile_rel), REPO_ROOT],
                timeout=1800)


class World:
    """A running resolver-world container with the client snapshot inside."""

    def __init__(self, image, name, privileged=True):
        self.image = image          # tag, e.g. debian-13-resolved
        self.name = name
        self.privileged = privileged

    # -- lifecycle ----------------------------------------------------------
    def start(self):
        _run(["rm", "-f", self.name], check=False)
        argv = ["run", "-d", "--name", self.name]
        if self.privileged:
            argv += ["--privileged", "--cgroupns=host",
                     "--tmpfs=/run", "--tmpfs=/tmp"]
        argv.append(self.image)
        _run(argv)
        self.exec("mkdir -p " + OPT)
        for fn in CLIENT_FILES:
            _run(["cp", os.path.join(REPO_ROOT, fn), "%s:%s/%s"
                  % (self.name, OPT, fn)])
        # images ship no python; L2 host needs egress (runbook prereq)
        self.exec("command -v python3 || (apt-get update && "
                  "apt-get install -y --no-install-recommends python3)",
                  timeout=900)

    def stop(self):
        _run(["rm", "-f", self.name], check=False)

    # -- primitives ----------------------------------------------------------
    def exec(self, cmd, timeout=300, check=True):
        return _run(["exec", self.name, "bash", "-lc", cmd],
                    timeout=timeout, check=check)

    def exec_rc(self, cmd, timeout=300):
        return self.exec(cmd, timeout=timeout, check=False)

    def sha256(self, path):
        r = self.exec_rc("sha256sum %s 2>/dev/null | cut -d' ' -f1" % path)
        return (r.stdout or "").strip() or None

    def read(self, path):
        r = self.exec_rc("cat %s 2>/dev/null" % path)
        return (r.stdout or "").strip() or None

    def pid_alive(self, pid):
        r = self.exec_rc("test -d /proc/%s && echo ALIVE" % pid)
        return "ALIVE" in (r.stdout or "")

    # -- resolver-world snapshots ---------------------------------------------
    RESOLVER_SNAPSHOT_PATHS = (
        "/etc/resolv.conf",
        "/etc/resolv.conf.shomescale.bak",
        "/etc/dnsmasq.d/shomescale.conf",
    )

    def snapshot(self, paths=None):
        out = {}
        for p in (paths or self.RESOLVER_SNAPSHOT_PATHS):
            out[p] = self.read(p)
        return out

    def write_file(self, path, content):
        self.exec("cat > %s << 'QALEOF'\n%s\nQALEOF" % (path, content))
