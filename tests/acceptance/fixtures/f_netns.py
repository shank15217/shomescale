"""F1: netns testbed — ns-client <-> ns-mid <-> ns-srv over veth, nft partition.

Topology (all inside disposable `qah-*` namespaces; host netns untouched):

  qah-client                 qah-mid (router)                qah-srv
  10.240.0.1/24 --veth-- [qahbr bridge: 10.240.0.2 + 10.240.1.1] --veth-- 10.240.1.2/24

Partitioning = `nft` drop rules on the FORWARD hook inside qah-mid only.
Never run this tier on the Pi fleet or the Hetzner host (matrix section 4).
"""

import fcntl
import os
import shutil
import subprocess
import time

CLIENT = "qah-client"
MID = "qah-mid"
SRV = "qah-srv"
CLIENT_IP = "10.240.0.1"
GW_C = "10.240.0.2"
SRV_IP = "10.240.1.2"
GW_S = "10.240.1.1"

#: Host-wide mutex for the fixed-name F1 testbed (t_8fc6c2f7 / QA D-1).
#: qah-* names, the :51821 splice port and the marker-based splice sweep
#: are all host-global singletons: a second pytest run building the
#: testbed concurrently calls cleanup() on the FIRST run's namespaces
#: mid-row — the pair's relay path vanishes under a partition and NAT-04
#: fails "no relay fallback" deterministically. flock is auto-released on
#: process death, so a crashed run cannot wedge the host.
TESTBED_LOCK_PATH = os.environ.get("SHOMESCALE_QAH_LOCK",
                                   "/tmp/shomescale-qah-testbed.lock")
TESTBED_LOCK_TIMEOUT = float(os.environ.get("SHOMESCALE_QAH_LOCK_TIMEOUT",
                                            "1800"))
_lock_fd = None
_lock_depth = 0


def acquire_testbed_lock(timeout=None):
    """Take (or join, re-entrant within this process) the F1 host lock."""
    global _lock_fd, _lock_depth
    _lock_depth += 1
    if _lock_fd is not None:
        return
    timeout = TESTBED_LOCK_TIMEOUT if timeout is None else timeout
    fd = os.open(TESTBED_LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o644)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            if time.monotonic() >= deadline:
                os.close(fd)
                _lock_depth -= 1
                raise NetnsError(
                    "F1 testbed busy: another pytest run holds %s for "
                    "more than %.0fs (netns tier serialised per host, "
                    "t_8fc6c2f7)" % (TESTBED_LOCK_PATH, timeout)) from None
            time.sleep(1.0)
    try:
        os.ftruncate(fd, 0)
        os.write(fd, ("holder pid %d\n" % os.getpid()).encode())
    except OSError:
        pass
    _lock_fd = fd


def release_testbed_lock():
    """Drop one nesting level; unlock when the outermost holder leaves."""
    global _lock_fd, _lock_depth
    _lock_depth = max(0, _lock_depth - 1)
    if _lock_depth == 0 and _lock_fd is not None:
        try:
            fcntl.flock(_lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(_lock_fd)
        _lock_fd = None


class NetnsError(RuntimeError):
    pass


_CMD_TIMEOUT = 30.0  # s; healthy ip/nft calls are milliseconds (Q2, t_0e29f46d)


def _ip(*args, ns=None, check=True):
    cmd = ["ip"]
    if ns:
        cmd += ["-n", ns]
    cmd += list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=_CMD_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise NetnsError(" ".join(cmd) + " -> timed out after %.0fs"
                         % _CMD_TIMEOUT) from exc
    if check and r.returncode != 0:
        raise NetnsError(" ".join(cmd) + " -> " + r.stderr.strip())
    return r


def _nft(*args, ns=MID):
    # `ip -n NS <cmd>` only dispatches iproute2 objects; nft/ping/python3
    # are external binaries and need `ip netns exec NS <cmd>` (verified on
    # this runner: `ip -n ns nft ...` -> 'Object "nft" is unknown').
    cmd = ["ip", "netns", "exec", ns, "nft"] + list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=_CMD_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise NetnsError(" ".join(cmd) + " -> timed out after %.0fs"
                         % _CMD_TIMEOUT) from exc
    if r.returncode != 0:
        raise NetnsError(" ".join(cmd) + " -> " + r.stderr.strip())


def netns_supported():
    """Try/clean round-trip probe; returns (ok, reason_if_not)."""
    if shutil.which("ip") is None or shutil.which("nft") is None:
        return False, "ip/nft tooling missing on this runner"
    probe = "qah-probe-%d" % subprocess.os.getpid()
    try:
        r = subprocess.run(["ip", "netns", "add", probe],
                           capture_output=True, text=True,
                           timeout=_CMD_TIMEOUT)
    except subprocess.TimeoutExpired:
        return False, "ip netns add probe timed out"
    if r.returncode != 0:
        return False, ("cannot create network namespaces: "
                       + r.stderr.strip() + " (need root/CAP_NET_ADMIN)")
    subprocess.run(["ip", "netns", "del", probe], capture_output=False,
                   timeout=_CMD_TIMEOUT)
    return True, ""


class NetnsTestbed:
    """Build/partition/repair/tear down the three-namespace lab path."""

    def __init__(self, use_bridge=False):
        # default OFF: two subnets on one bridge hit Linux hairpin filtering
        # in namespaces; the plain routed two-veth topology is deterministic.
        self.use_bridge = use_bridge

    # -- lifecycle ---------------------------------------------------------
    def create(self):
        # Host-wide serialisation (t_8fc6c2f7): the qah-* names, :51821
        # and the splice sweep are host-global; two concurrent runners
        # pre-clean each other's namespaces mid-row. Held until cleanup().
        acquire_testbed_lock()
        # pre-clean leftovers from crashed runs (namespaces AND host-side
        # interface names before they move in)
        self._teardown_namespaces()
        for ifname in ("qahc0", "qahm0", "qahm1", "qahs1"):
            subprocess.run(["ip", "link", "del", ifname], capture_output=True)
        for ns in (CLIENT, MID, SRV):
            _ip("netns", "add", ns)
            _ip("netns", "exec", ns, "ip", "link", "set", "lo", "up", check=False)
        # client <-> mid link
        _ip("link", "add", "qahc0", "type", "veth", "peer", "name", "qahm0")
        _ip("link", "set", "qahc0", "netns", CLIENT)
        _ip("link", "set", "qahm0", "netns", MID)
        # mid <-> srv link
        _ip("link", "add", "qahm1", "type", "veth", "peer", "name", "qahs1")
        _ip("link", "set", "qahm1", "netns", MID)
        _ip("link", "set", "qahs1", "netns", SRV)
        if self.use_bridge:
            _ip("link", "add", "qahbr", "type", "bridge", ns=MID)
            _ip("link", "set", "qahbr", "up", ns=MID)
            _ip("link", "set", "qahm0", "master", "qahbr", ns=MID)
            _ip("link", "set", "qahm1", "master", "qahbr", ns=MID)
            mid_up, _mid_gw = "qahbr", "qahbr"
        else:
            mid_up, _mid_gw = None, None
            _ip("addr", "add", GW_C + "/24", "dev", "qahm0", ns=MID)
            _ip("link", "set", "qahm0", "up", ns=MID)
            _ip("addr", "add", GW_S + "/24", "dev", "qahm1", ns=MID)
            _ip("link", "set", "qahm1", "up", ns=MID)
        if mid_up:
            _ip("addr", "add", GW_C + "/24", "dev", mid_up, ns=MID)
            _ip("addr", "add", GW_S + "/24", "dev", mid_up, ns=MID)
            _ip("link", "set", "qahm0", "up", ns=MID)
            _ip("link", "set", "qahm1", "up", ns=MID)
        _ip("addr", "add", CLIENT_IP + "/24", "dev", "qahc0", ns=CLIENT)
        _ip("link", "set", "qahc0", "up", ns=CLIENT)
        _ip("route", "add", "default", "via", GW_C, ns=CLIENT)
        _ip("addr", "add", SRV_IP + "/24", "dev", "qahs1", ns=SRV)
        _ip("link", "set", "qahs1", "up", ns=SRV)
        _ip("route", "add", "default", "via", GW_S, ns=SRV)
        # sysctl must run via `ip netns exec` (it remounts /proc; `ip -n`
        # would write the HOST's /proc/sys)
        subprocess.run(["ip", "netns", "exec", MID, "sysctl", "-qw",
                        "net.ipv4.ip_forward=1",
                        "net.ipv4.conf.all.rp_filter=0"], check=True)

    def _teardown_namespaces(self):
        for ns in (CLIENT, MID, SRV):
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)

    def cleanup(self):
        self._teardown_namespaces()
        release_testbed_lock()

    def __enter__(self):
        self.create()
        return self

    def __exit__(self, *exc):
        self.cleanup()

    # -- traffic / fault primitives ---------------------------------------
    def ping(self, src, dst, count=2, timeout=3):
        """ICMP from one namespace to an address; True on success."""
        try:
            r = subprocess.run(["ip", "netns", "exec", src, "ping",
                                "-c", str(count), "-W", str(timeout), dst],
                               capture_output=True, text=True,
                               timeout=count * timeout + _CMD_TIMEOUT)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0

    def partition(self, direction="c2s"):
        """nft DROP on the forward path inside qah-mid. direction in
        c2s | s2c | both."""
        _nft("add", "table", "inet", "qahfilt")
        _nft("add", "chain", "inet", "qahfilt", "f",
             "{ type filter hook forward priority 0; policy accept; }")
        if direction in ("c2s", "both"):
            _nft("add", "rule", "inet", "qahfilt", "f",
                 "ip", "saddr", "10.240.0.0/24",
                 "ip", "daddr", "10.240.1.0/24", "drop")
        if direction in ("s2c", "both"):
            _nft("add", "rule", "inet", "qahfilt", "f",
                 "ip", "saddr", "10.240.1.0/24",
                 "ip", "daddr", "10.240.0.0/24", "drop")

    def repair(self):
        subprocess.run(["ip", "netns", "exec", MID, "nft", "delete",
                        "table", "inet", "qahfilt"], capture_output=True,
                       timeout=_CMD_TIMEOUT)

    def tcp_probe(self, ns, addr, port, timeout=3):
        """Return True if a TCP connect to addr:port succeeds from `ns`."""
        code = ("import socket,sys;"
                "s=socket.socket();s.settimeout(%d);"
                "sys.exit(0 if s.connect_ex(('%s',%d))==0 else 1)"
                % (timeout, addr, port))
        try:
            r = subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code],
                               capture_output=True, timeout=timeout + _CMD_TIMEOUT)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0
