"""G4 gate: listener route enumeration (matrix section 4).

Any .py file that binds a socket must EITHER bind loopback-only OR appear
in ALLOWLIST below with a reason. New non-loopback listeners require an
explicit, review-visible allow-list edit.
"""

import os
import re

import pytest

pytestmark = pytest.mark.acceptance(id="G4")

REPO_ROOT = os.path.dirname(  # tests/acceptance -> repo root
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SKIP_DIRS = {".git", ".venv", ".worktrees", "__pycache__", "node_modules",
             ".mypy_cache", "htmlcov"}

# file basename -> why a non-loopback bind is legitimate HERE (and only here)
ALLOWLIST = {
    "server.py": "control-plane/API listener; host:port from config (docs: bind 0.0.0.0)",
    "shomescale_dns.py": "mesh DNS listener on :53 (0.0.0.0 by design until P-bindings land)",
    "test_integration.py": "test helper; start_server(host='127.0.0.1') default, ephemeral port",
    "test_acl_symmetry_policy_v3.py": "ACL-07 wire test: srv listener binds the "
        "F1 TESTBED-internal IP 10.240.1.2 and only ever runs inside the "
        "qah-srv network namespace (never a host listener); QA-P t_84f17fc8",
    "shomescale_nat_observer.py": "S4 NAT observer: passive STUN/endpoint "
        "listener must bind the routable address (config host:port, :3478) "
        "to record NAT source tuples — binding loopback defeats the feature; "
        "added on network-train stage D merge of S4",
    "test_netns_s2.py": "bind() appears inside a quoted python -c script "
        "string executed INSIDE an isolated netns testbed (never a host "
        "listener); added on network-train stage D merge of S2",
    "test_serve.py": "R2.8 Serve: ONE deliberate wildcard-address listen "
        "in test_check_backend_refuses_wildcard_listener — it EXISTS to "
        "assert check_backend REFUSES wildcard backends; the ephemeral "
        "listener is closed in the same test (fixture-scoped, no daemon)",
    "test_serve_integration.py": "R2.8 L2: ONE deliberate wildcard listen "
        "in test_add_refuses_wildcard_backend (same pattern as test_serve: "
        "exists ONLY to assert the CLI refuses wildcard backends; closed "
        "in the same test). All other binds here are 127.0.0.1/8 loopback "
        "aliases standing in for tailnet IPs.",
    "client_settings_ui.py": "P4 device-local settings UI: binds ONLY "
        "127.0.0.1 plus the reserved Quad100 stub address while client_stub "
        "has it placed /32 on loopback (bind_addresses() hard-filters every "
        "other host; 100.64.0.100 is CGNAT device-local, never a routable "
        "listener); landed on feat/quad100-stub-t_d5c2e80d",
    "test_dns_wire_conformance.py": "G4 client-source enforcement probes: "
        "bind((probe_ip, 0)) tests whether a candidate SOURCE address "
        "exists on this host (ephemeral port, outbound conformance probes), "
        "and send_udp(bind=...) sends the out-of-allow-list source that the "
        "DNSServer must DROP — no listener is created on a non-loopback "
        "address; landed with the P1 merge onto the network train",
    "client_path.py": "bind('0.0.0.0', 51821) appears inside the _SPLICE "
        "quoted python script executed by the QA-H lab harness via "
        "'ip netns exec qah-mid' (mid-router UDP splice, S4b ladder tests); "
        "never a host listener; added by S4b E2 (t_81f436ac)",
    "f_modelnat.py": "D8b L2 variance lab (F-model fixture): AF_PACKET "
        "transit/priv binds and the model control/STUN/splice listeners "
        "exist ONLY inside the d13v-* network namespaces created by "
        "tests/test_netns_d13_variance.py on a root lab runner (addresses "
        "are 10.248.0.0/24 lab-internal, veth names scoped d13*); never a "
        "host listener; added with D8b stage B (t_4dc4388a)",
    "client_punch.py": "D8 hole-punch sender: bind(('', 0)) is the spray's "
        "ONE UDP socket on an EPHEMERAL port (port 0, OS-assigned) — every "
        "probe must leave the same source tuple to open the NAT mapping and "
        "inbound reflections land on it; it is an outbound-punching socket, "
        "not a service listener, and accepts nothing unauthenticated "
        "(D8a t_4a2f3c2a)",
    "test_netns_s4b_ladder.py": "bind() appears inside quoted python splice "
        "scripts executed INSIDE the qah-* netns testbed (never a host "
        "listener); added by S4b E2 (t_81f436ac), same pattern as "
        "test_netns_s2.py",
    "shomescale_portmap.py": "ephemeral UDP CLIENT sockets (bind port 0, "
        "sendto-based, never listen()): PCP/NAT-PMP exchange with the "
        "default gateway and SSDP M-SEARCH discovery; S4c t_1cbfe699",
    "shomescale_netcheck.py": "bind((\"::\", 0)) is the IPv6-support PROBE "
        "socket — ephemeral, closed immediately, never a listener; "
        "S4c t_1cbfe699",
    "test_netns_s4c_portmap.py": "PCP responder binds 0.0.0.0:5351 INSIDE "
        "the isolated s4c_gw network namespace and is torn down with it "
        "(never a host listener); same pattern as test_netns_s2.py; "
        "S4c t_1cbfe699",
    "test_netns_exit_s3c.py": "S3-C exit-node netns rows: bind() appears "
        "only inside quoted python -c control/HTTP listener scripts "
        "executed INSIDE the isolated s3c-* network namespaces and torn "
        "down with them (never a host listener) — those listeners ARE the "
        "probe targets the bypass/kill-switch rows assert egress through; "
        "same pattern as test_netns_s2.py; S3-C2 t_db399ae0",
    "shomescale_relay.py": "S5a relay dataplane (t_8cf58e0d): bind() takes "
        "operator host:port — default is loopback (tests), deployment "
        "binds the relay's routable address (one relay per IP, no load "
        "balancer, per R1 D3); same operator-listener class as server.py",
    "relay_a.py": "S5-0 ADR bench harness (t_429aca04, docs/adr-relay-"
        "dataplane.md): developer-run A/B underlay benches; bind 0.0.0.0 "
        "to measure cross-host relay options on the lab network. Not a "
        "shipped code path (experiments/); added on S5a F1 t_2220767b",
    "relay_b.py": "S5-0 ADR bench harness (t_429aca04): see relay_a.py",
    "shim_b.py": "S5-0 ADR bench harness (t_429aca04): see relay_a.py",
    "dbg_a4.py": "S5-0 ADR bench debug script (t_429aca04): see relay_a.py",
    "dbg_a5.py": "S5-0 ADR bench debug script (t_429aca04): see relay_a.py",
    "shomescale_relayb.py": "R6.2a/t_a14951db ADR option-B UDP relay: the "
        "RelayB data-plane listener binds the relay's routable host:port "
        "(one relay per IP, same operator-listener class as the relay entry "
        "above) and ShimB binds an EPHEMERAL (port 0) underlay socket so the "
        "relay observes the node's real NAT tuple; ShimB's injection sockets "
        "are 127.0.0.1-only by construction. Added on R6.2b t_6de6296b",
    "test_netns_r62c_relayb.py": "bind() appears inside quoted python "
        "scripts (TLS splice + challenge broker) executed via 'ip netns "
        "exec' INSIDE the isolated s62_* netns testbed, torn down with the "
        "namespaces (never a host listener); same pattern as "
        "test_netns_s4b_ladder.py; R6.2c t_cd9710af",
}

LOOPBACK_TOKENS = ("127.0.0.1", "localhost", "LOOPBACK", "::1")
# Socket binds take an address TUPLE, a path STRING, or sit on an
# obviously-socket receiver. Method calls named bind() that are not
# sockets (e.g. R2.2 DeviceEngine.bind identity records) must not
# false-positive on this gate; the gate's subject is host listeners.
BIND_RE = re.compile(
    r"\.bind\(\s*[\(\"']"
    r"|\b(?:sock|socket|srv|server|listener|self\.srv|self\.server|"
    r"self\.listener)\b\s*\.bind\(",
    re.IGNORECASE)
# Belt-and-braces: DeviceEngine bind records bind an IDENTITY RECORD
# (R2.2 device key -> key), never a socket.
SOCKET_EXCLUDE_RE = re.compile(r"devices\.bind\(|\.bind\(device_id")


def _violations():
    viol = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            base = os.path.basename(dirpath)
            if base == "acceptance" and fn.startswith("test_"):
                pass  # harness self-tests are scanned too (they must be loopback)
            path = os.path.join(dirpath, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            if not BIND_RE.search(text):
                continue
            allowed = fn in ALLOWLIST
            for lineno, line in enumerate(text.splitlines(), 1):
                if not BIND_RE.search(line):
                    continue
                if SOCKET_EXCLUDE_RE.search(line):
                    continue
                if line.lstrip().startswith("#"):
                    continue  # comment-only line: no live bind can hide here
                if any(tok in line for tok in LOOPBACK_TOKENS):
                    continue
                if "connect_ex" in line or "connect(" in line:
                    continue
                if allowed:
                    continue
                viol.append("%s:%d: %s" % (
                    os.path.relpath(path, REPO_ROOT), lineno, line.strip()))
    return viol


def test_no_unallowlisted_listeners():
    bad = _violations()
    assert not bad, ("non-loopback bind() outside the G4 allow-list "
                     "(add with review or bind loopback):\n" + "\n".join(bad))


def test_allowlist_entries_still_exist():
    found = set()
    for _dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        found |= set(filenames)
    stale = [f for f in ALLOWLIST if f not in found]
    assert not stale, "stale G4 allow-list entries (remove them): %s" % stale
