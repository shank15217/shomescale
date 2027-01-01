"""shomescale S4c L2 test: real netns gateway running a tiny PCP responder.

    [root ns: PortMapper] -- veth(10.240.77.0/24) -- [s4c_gw: PCP server :5351]

Proves over a real L3 hop (task t_1cbfe699 AC3):
  1. the client obtains a mapping through the gateway namespace;
  2. the mapping is visible in a netcheck report (port_mapping='pcp' +
     candidate endpoint);
  3. an EPOCH bump on the gateway triggers EXACTLY ONE re-MAP.

SKIP-guarded: run with root, iproute2, and SHOMESCALE_NETNS_TESTS=1
(same gate as tests/test_netns_s2.py).
"""

import os
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_portmap import PortMapper

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip")),
    reason="needs root + iproute2 + SHOMESCALE_NETNS_TESTS=1"
    )
]

GW_NS = "s4c_gw"
GW_IP, CLI_IP = "10.240.77.1", "10.240.77.2"
GW_LINK, CLI_LINK = "s4cgw0", "s4ccl0"
EXT_IP = "203.0.113.77"

RESPONDER = r'''
import socket, struct, sys
bind, port, logf, epochf = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind, port))
log = open(logf, "a", buffering=1)
while True:
    data, addr = s.recvfrom(2048)
    if len(data) < 24 or data[0] != 2:
        continue
    opcode = data[1] & 0x7F
    epoch = int(open(epochf).read().strip())
    if opcode == 1:  # MAP
        lifetime = struct.unpack("!I", data[4:8])[0]
        internal, suggested = struct.unpack("!HH", data[40:44])
        ext = suggested or internal
        log.write("MAP %s %d %d %d\n" % (addr[0], internal, ext, lifetime))
        resp = struct.pack("!BBBB", 2, 0x81, 0, 0) + struct.pack("!II", lifetime, epoch) \
             + b"\x00" * 12 + data[24:36] + struct.pack("!B3x", data[36]) \
             + struct.pack("!HH", internal, ext) \
             + b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("@EXT_IP@")
        s.sendto(resp, addr)
    elif opcode == 0:  # ANNOUNCE poll
        resp = struct.pack("!BBBB", 2, 0x80, 0, 0) + struct.pack("!II", 0, epoch) \
             + b"\x00" * 36
        s.sendto(resp, addr)
'''.replace("@EXT_IP@", EXT_IP)


def _ip(*args, ns=None, check=True):
    # 'ip netns exec NS <cmd>' runs <cmd> as a BINARY, so object subcommands
    # (addr/link) need a second 'ip' inside the namespace; 'exec'-style args
    # (ns=None) are passed through unchanged (e.g. ping is a real binary).
    cmd = ["ip"] + (["netns", "exec", ns, "ip"] if ns else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def _map_count(logf):
    try:
        with open(logf) as f:
            return sum(1 for line in f if line.startswith("MAP"))
    except OSError:
        return 0


@pytest.fixture()
def pcp_netns(tmp_path):
    for ns in (GW_NS,):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    for link in (GW_LINK, CLI_LINK):
        subprocess.run(["ip", "link", "del", link], capture_output=True)
    _ip("netns", "add", GW_NS)
    _ip("link", "add", GW_LINK, "type", "veth", "peer", "name", CLI_LINK)
    _ip("link", "set", CLI_LINK, "netns", GW_NS)
    _ip("addr", "add", "%s/24" % GW_IP, "dev", CLI_LINK, ns=GW_NS)
    _ip("link", "set", CLI_LINK, "up", ns=GW_NS)
    _ip("link", "set", GW_LINK, "up")
    _ip("addr", "add", "%s/24" % CLI_IP, "dev", GW_LINK)
    assert _ip("netns", "exec", GW_NS, "ping", "-c", "1", "-W", "2",
               CLI_IP).returncode == 0, "veth path broken"

    resp_src = tmp_path / "pcp_responder.py"
    resp_src.write_text(RESPONDER)
    epoch_file = tmp_path / "epoch"
    epoch_file.write_text("700\n")
    log_file = tmp_path / "requests.log"
    log_file.touch()
    proc = subprocess.Popen(
        ["ip", "netns", "exec", GW_NS, sys.executable, str(resp_src),
         "0.0.0.0", "5351", str(log_file), str(epoch_file)])
    time.sleep(0.4)
    assert proc.poll() is None, "PCP responder failed to start"
    yield {"epoch_file": epoch_file, "log_file": log_file}
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
    _ip("netns", "del", GW_NS, check=False)
    _ip("link", "del", GW_LINK, check=False)


def test_netns_pcp_mapping_epoch_and_netcheck(pcp_netns):
    log_file, epoch_file = (pcp_netns["log_file"], pcp_netns["epoch_file"])
    m = PortMapper(gateway="%s:5351" % GW_IP, wg_listen_port=51820,
                   announce_poll_s=0.5)
    try:
        # (1) mapping obtained through the gateway namespace
        m.map_internal(internal_port=51820, external_port=51820,
                       lifetime=7200)
        assert m.wait_until_mapped(timeout=5) is True
        deadline = time.monotonic() + 5
        while _map_count(log_file) < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _map_count(log_file) == 1
        assert m.status()["endpoint"] == "%s:51820" % EXT_IP

        # (2) mapping visible in a netcheck report
        import shomescale_netcheck as ncm
        report = ncm.netcheck(servers=(), port_mapper=m, timeout=1.0)
        assert report["port_mapping"] == "pcp"
        assert report["port_mapping_endpoint"] == "%s:51820" % EXT_IP

        # (3) EPOCH bump => exactly one re-MAP
        epoch_file.write_text("801\n")
        deadline = time.monotonic() + 6
        while _map_count(log_file) < 2 and time.monotonic() < deadline:
            time.sleep(0.1)
        assert _map_count(log_file) == 2, "epoch bump did not re-MAP"
        time.sleep(1.5)  # settle: no churn, no duplicate remap
        assert _map_count(log_file) == 2, \
            "expected EXACTLY one re-MAP, log shows %d" % _map_count(log_file)
        assert m.status()["state"] == "mapped"
    finally:
        m.close()
