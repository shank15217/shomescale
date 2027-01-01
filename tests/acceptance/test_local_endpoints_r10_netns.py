"""R10-IMPL-LOCAL netns tier: R5 netns half.

A live interface (veth KIND, physical-style NAME — the R8-P1C filter
excludes veth-named segments by design) configured with a REAL /22 prefix must enumerate,
derive and advertise through the same ioctls the daemon uses (the old
"assume /24" guess is the regression this row pins). A fresh namespace
has no default route — proving the island-LAN case: advertisement is
table-driven, never probe-driven.

The end-to-end routed-local bring-up (R3: two nodes + site router
committing LAN_DIRECT/lan_routed on handshake) needs the path-engine
changes owned by R10-IMPL-PATH and lands there; this tier pins the
LOCAL-owned data plane.
"""

import subprocess
import sys
import uuid

import pytest

pytestmark = pytest.mark.netns


def _ip(*args, ns=None):
    cmd = ["ip"] + (["-n", ns] if ns else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, "ip %s failed: %s" % (" ".join(args),
                                                    r.stderr)
    return r.stdout


def test_live_if22_enumerate_derive_advertise():
    import os
    ns = "r10le-" + uuid.uuid4().hex[:8]
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..",
                                        ".."))
    _ip("netns", "add", ns)
    try:
        _ip("link", "add", "lan0", "type", "veth", "peer", "name",
            "lan1", ns=ns)
        _ip("addr", "add", "10.20.0.11/22", "dev", "lan0", ns=ns)
        _ip("addr", "add", "172.20.0.1/16", "dev", "lan1", ns=ns)
        _ip("link", "set", "lan0", "up", ns=ns)
        _ip("link", "set", "lan1", "up", ns=ns)
        code = (
            "import sys; sys.path.insert(0, %r)\n"
            "import client_candidates as cc, shared\n"
            "t = cc.iface_table()\n"
            "assert t.get('lan0') == ('10.20.0.11', 22), t\n"
            "assert t.get('lan1') == ('172.20.0.1', 16), t\n"
            "assert cc.derive_local_subnet('10.20.0.11') == '10.20.0.0/22'\n"
            "eps = cc.advertise_local_endpoints(51820,"
            " primary_ip='10.20.0.11')\n"
            "assert eps == ['10.20.0.11:51820', '172.20.0.1:51820'], eps\n"
            "# island LAN: no default route exists in a fresh namespace\n"
            "assert cc.default_gateway_ip() is None\n"
            "cands = cc.peer_local_candidates(\n"
            "    {'local_endpoints': ['10.20.1.30:51820',"
            " '172.20.0.9:51820']},\n"
            "    local_ip='10.20.0.11', local_subnet='10.20.0.0/22')\n"
            "assert [c.sub_label for c in cands] =="
            " ['lan_same_subnet', 'lan_routed'], cands\n"
            "print('netns-r5-ok')\n" % repo)
        env_runner = ["ip", "netns", "exec", ns, sys.executable, "-B",
                      "-c", code]
        r = subprocess.run(env_runner, capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "netns-r5-ok" in r.stdout
    finally:
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
