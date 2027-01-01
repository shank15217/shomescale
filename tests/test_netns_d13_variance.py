"""D8b netns acceptance — L2 variance-NAT rows for the D13 harness.

Card t_4dc4388a acceptance matrix (the statistical core of the D8 design):

  AC1  direct-path success rate under a VARYING mapping: spray ON must
       beat spray OFF by >= +30 percentage points with non-overlapping
       95% Wilson intervals (N >= 50 for the citable run; the default N
       keeps the physics assertion honest on CI-sized samples).
  AC2  every spray attempt stays inside the bounded budget (ladder-level
       and per-packet accounting from the sender).
  AC3  handled in test_direct_path_success_d13.py (strict xfail -> pin).
  AC4  a symmetric\u2194symmetric pair REMAINS relay-classified with spraying
       enabled: no DIRECT_WAN rung, no spray request, no direct handshake.

Physics per attempt (fixture f_modelnat): two nested netns NATs whose
public surface is fully modelled (fresh random external port per flow,
cone acceptance) over a real ``nft masquerade random`` underlay for the
infrastructure legs. A single STUN-observed aim cannot traverse; a
birthday spray (both peers spraying each other's candidate port set)
lands with probability 1-(1-k/N)^k \u2248 98% for k=256, N=16384.

Measurement-only by design (like the D13 L1 harness): it ASSERTS the
acceptance deltas, and writes a JSON report when SHOMESCALE_D13V_REPORT
is set. Never touches namespaces without root + netns support: skips.
"""

import fcntl
import ipaddress
import json
import os
import subprocess
import sys
import time

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.abspath(os.path.join(_HERE, os.pardir))
for _p in (_REPO, os.path.join(_REPO, "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import client_path                                            # noqa: E402
import client_wireguard                                       # noqa: E402
from tests.acceptance.fixtures import f_modelnat as fm        # noqa: E402
from tests.acceptance.fixtures import f_netns                 # noqa: E402
from tests.acceptance.test_direct_path_success_d13 import wilson_ci  # noqa: E402

pytestmark = pytest.mark.netns

FIXTURE = os.path.join(_REPO, "tests", "acceptance", "fixtures",
                       "f_modelnat.py")
LOCK_PATH = "/tmp/shomescale-d13v.lock"
N_ATTEMPTS = int(os.environ.get("SHOMESCALE_D13V_N", "6"))
LAB_BUDGET = int(os.environ.get("SHOMESCALE_D13V_BUDGET", "256"))
LAB_RATE = float(os.environ.get("SHOMESCALE_D13V_RATE", "40"))
WARM_S = 14.0
WINDOW_ON = float(os.environ.get("SHOMESCALE_D13V_WINDOW", "40"))
WINDOW_OFF = 22.0

# harness timers: same spirit as the D13 _HARNESS set, scaled to netns
_TIMERS = dict(probe_interval=0.5, demote_after=4, promote_hold=1.0,
               handshake_max_age=45.0, cooldown=2.0)


def _lock():
    if os.geteuid() != 0 or not f_netns.netns_supported():
        pytest.skip("d13v variance lab needs root + netns support")
    fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        pytest.skip("d13v lab: another variance run holds %s" % LOCK_PATH)
    return fd


def _ip(a):
    return str(ipaddress.ip_address(a))


class Lab:
    """Full d13v topology + per-attempt reset machinery."""

    def __init__(self, tmpdir):
        self.tmp = str(tmpdir)
        self.models = {}
        self.splice = None
        self.stuns = []
        self._lockfd = _lock()

    # ------------------------------------------------------------ build
    @staticmethod
    def _pair(name_a, ns_a, name_b, ns_b, mac_b=None):
        fm.run("ip", "link", "add", name_a, "type", "veth",
               "peer", "name", name_b)
        if mac_b:
            fm.run("ip", "link", "set", name_b, "address", mac_b)
        if ns_a:
            fm.run("ip", "link", "set", name_a, "netns", ns_a)
        if ns_b:
            fm.run("ip", "link", "set", name_b, "netns", ns_b)

    def build(self):
        Lab._purge()                       # leftovers from a crashed run
        for mod in ("bridge", "nft_masq", "nf_nat"):
            fm.run("modprobe", mod, check=False)
        for ns in (fm.NS_T, fm.NS_N1, fm.NS_N2, fm.NS_C, fm.NS_S):
            fm.run("ip", "netns", "add", ns, check=False)
        self._pair("d13vt0", fm.NS_T, "d13h0", None)
        self._pair("d13tr-n1", fm.NS_T, "d13n1t", fm.NS_N1,
                   mac_b=fm.MAC["n1"])
        self._pair("d13tr-n2", fm.NS_T, "d13n2t", fm.NS_N2,
                   mac_b=fm.MAC["n2"])
        self._pair("d13n1p", fm.NS_N1, "d13c0", fm.NS_C, mac_b=fm.MAC["c"])
        self._pair("d13n2p", fm.NS_N2, "d13s0", fm.NS_S, mac_b=fm.MAC["s"])
        # router ns: pure L2 bridge
        fm.ns_exec(fm.NS_T, "ip", "link", "add", fm.BR, "type", "bridge")
        for port in ("d13vt0", "d13tr-n1", "d13tr-n2"):
            fm.ns_exec(fm.NS_T, "ip", "link", "set", port, "master", fm.BR)
            fm.ns_exec(fm.NS_T, "ip", "link", "set", port, "up")
        fm.ns_exec(fm.NS_T, "ip", "link", "set", fm.BR, "up")
        # host leg
        fm.run("ip", "addr", "add", fm.INFRA["host"] + "/24", "dev", "d13h0")
        for extra in (fm.INFRA["relay"], fm.INFRA["stun_c"],
                      fm.INFRA["stun_s"]):
            fm.run("ip", "addr", "add", extra + "/32", "dev", "d13h0")
        fm.run("ip", "link", "set", "d13h0", "up")
        # the model control ports live on the lab PUBLIC surface net; without
        # this the ctrl probes would leave via the real default route
        fm.run("ip", "route", "add", fm.PUB_NET, "dev", "d13h0", check=False)
        # NAT namespaces: public + infra addresses, priv gateway, model
        for key, side in (("n1", "c"), ("n2", "s")):
            ns = fm.NS_N1 if key == "n1" else fm.NS_N2
            fm.ns_exec(ns, "sysctl", "-w", "net.ipv4.ip_forward=1")
            fm.ns_exec(ns, "sysctl", "-w", "net.ipv4.conf.all.rp_filter=0")
            # the local route over the whole public surface makes peer-NAT
            # SOURCES martian: without accept_local the kernel silently
            # drops ingress punches before the model's raw socket ever sees
            # them (egress, with a private source, is unaffected — exactly
            # the egress-counted-but-nothing-lands signature).
            fm.ns_exec(ns, "sysctl", "-w", "net.ipv4.conf.all.accept_local=1")
            fm.ns_exec(ns, "sysctl", "-w",
                       "net.ipv4.conf.%s.accept_local=1" % ("d13%st" % key))
            fm.ns_exec(ns, "ip", "addr", "add", fm.PUB[key] + "/24",
                       "dev", "d13%st" % key)
            fm.ns_exec(ns, "ip", "addr", "add", fm.INFRA[key] + "/24",
                       "dev", "d13%st" % key)
            fm.ns_exec(ns, "ip", "link", "set", "d13%st" % key, "up")
            fm.ns_exec(ns, "ip", "addr", "add",
                       fm.PRIV_IP["gw_" + side] + "/24",
                       "dev", "d13%sp" % key)
            fm.ns_exec(ns, "ip", "link", "set", "d13%sp" % key, "up")
            fm.ns_exec(ns, "ip", "route", "add", "local", fm.PUB_NET,
                       "dev", "lo")
            # the card-named allocator on the infra leg (and the real
            # conntrack it implies): port-randomised masquerade
            fm.ns_exec(ns, "nft", "-f", "-", input=(
                "table ip d13nat {\n chain postrouting {\n"
                "  type nat hook postrouting priority 100;\n"
                "  ip saddr %s masquerade random\n }\n}\n"
                % fm.PRIV[side]))
        # protected peers
        for side, ns, dev in (("c", fm.NS_C, "d13c0"), ("s", fm.NS_S,
                                                        "d13s0")):
            fm.ns_exec(ns, "ip", "addr", "add",
                       fm.PRIV_IP[side] + "/24", "dev", dev)
            fm.ns_exec(ns, "ip", "link", "set", dev, "up")
            fm.ns_exec(ns, "ip", "link", "set", "lo", "up")
            fm.ns_exec(ns, "ip", "route", "add", "default", "via",
                       fm.PRIV_IP["gw_" + side])
        # infrastructure (host ns sockets on the lab bridge)
        self.stuns = [fm.StunThread(fm.INFRA["stun_c"], fm.PUB["n1"],
                                    fm.INFRA["n1"]),
                      fm.StunThread(fm.INFRA["stun_s"], fm.PUB["n2"],
                                    fm.INFRA["n2"])]
        for t in self.stuns:
            t.start()
        self._restart_splice()
        self.start_models()
        self._assert_variance()

    def _restart_splice(self):
        if self.splice:
            self.splice.stop()
            self.splice.join(timeout=2)
        self.splice = fm.RelaySplice()
        self.splice.start()

    def start_models(self):
        for name, ns, pub, peer, priv_net, tdev, tmac, pdev, hmac in (
                ("n1", fm.NS_N1, fm.PUB["n1"], fm.PUB["n2"], fm.PRIV["c"],
                 "d13n1t", fm.MAC["n1"], "d13n1p", fm.MAC["c"]),
                ("n2", fm.NS_N2, fm.PUB["n2"], fm.PUB["n1"], fm.PRIV["s"],
                 "d13n2t", fm.MAC["n2"], "d13n2p", fm.MAC["s"])):
            pidfile = os.path.join(self.tmp, "model-%s.pid" % name)
            log = os.path.join(self.tmp, "model-%s.log" % name)
            errf = open(log + ".err", "w")
            proc = subprocess.Popen(
                ["ip", "netns", "exec", ns, sys.executable, FIXTURE,
                 "--role", "nat", "--pub", pub, "--peer-pub", peer,
                 "--priv-net", priv_net, "--transit-dev", tdev,
                 "--transit-mac", tmac, "--priv-dev", pdev,
                 "--host-mac", hmac, "--log", log, "--pidfile", pidfile],
                stdout=subprocess.DEVNULL, stderr=errf)
            self.models[name] = (proc, pidfile)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if all(fm.ctrl_probe(fm.PUB[k]) for k in self.models):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("model NATs never became ready: %s" % (
                {k: (open(os.path.join(self.tmp, "model-%s.log" % k)).read()
                     [-300:]
                     + " STDERR:" + open(os.path.join(
                         self.tmp, "model-%s.log.err" % k)).read()[-500:])
                 for k in self.models},))

    def stop_models(self):
        for _name, (proc, pidfile) in self.models.items():
            try:
                with open(pidfile) as f:
                    os.kill(int(f.read().strip()), 15)
            except (OSError, ValueError):
                pass
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        self.models = {}

    def _assert_variance(self):
        """The lab must genuinely VARY the mapping, else AC1 proves nothing."""
        for ns, stun in ((fm.NS_C, fm.INFRA["stun_c"]),
                         (fm.NS_S, fm.INFRA["stun_s"])):
            probes = [fm.stun_probe(ns, stun) for _ in range(5)]
            ports = {p.rsplit(":", 1)[1] for p in probes}
            if len(ports) < 3:
                nsn = fm.NS_N1 if ns == fm.NS_C else fm.NS_N2
                raise AssertionError(
                    "variance-NAT lab is NOT varying (probes=%s): the model "
                    "or masquerade broke\nNAT nft: %s\nconntrack: %s\n"
                    "n1 ip route: %s" % (
                        probes,
                        fm.ns_exec(nsn, "nft", "list", "table", "ip",
                                   "d13nat", check=False).stdout,
                        fm.ns_exec(nsn, "conntrack", "-L", check=False).stdout
                        [:1200],
                        fm.ns_exec(ns, "ip", "route", check=False).stdout))

    # -------------------------------------------------------- per attempt
    def reset_attempt(self):
        """fresh WG identities, fresh model allocation tables, fresh relay
        map; namespaces and addresses persist."""
        for ns in (fm.NS_C, fm.NS_S):
            fm.ns_exec(ns, "ip", "link", "del", "wg0", check=False)
        self.stop_models()
        self._restart_splice()
        self.start_models()
        keys = {}
        for side, ns, mesh in (
                ("c", fm.NS_C, fm.MESH["c"]),
                ("s", fm.NS_S, fm.MESH["s"])):
            priv, pub = client_wireguard.generate_keys()
            # wireguard-tools >= 20250521 will not fopen key files (AppArmor
            # profile denies it): feed the key via bash process substitution,
            # exactly like the S4b/S2 L2 harnesses do.
            fm.ns_exec(ns, "ip", "link", "add", "wg0", "type", "wireguard")
            fm.ns_exec(ns, "bash", "-c",
                       "wg set wg0 private-key <(echo %s) listen-port %d"
                       % (priv, fm.WG_PORT))
            fm.ns_exec(ns, "ip", "addr", "add", mesh + "/32", "dev", "wg0")
            fm.ns_exec(ns, "ip", "link", "set", "wg0", "up")
            keys[side] = (priv, pub)
            keys[side + "_mesh"] = mesh
        # /32 mesh addressing needs the explicit peer routes or the mesh is
        # simply "Network is unreachable" (same pitfall as the S4b harness)
        fm.ns_exec(fm.NS_C, "ip", "route", "add",
                   fm.MESH["s"] + "/32", "dev", "wg0", check=False)
        fm.ns_exec(fm.NS_S, "ip", "route", "add",
                   fm.MESH["c"] + "/32", "dev", "wg0", check=False)
        self.keys = keys

    def wg_add_peer(self, ns, priv_side, peer_pub, endpoint):
        # allowed-ips is what makes WG route the mesh at all: without it
        # the peer carries no payload (handshake only) and mesh pings die
        remote = fm.MESH["s"] if priv_side == "c" else fm.MESH["c"]
        fm.ns_exec(ns, "wg", "set", "wg0", "peer", peer_pub, "allowed-ips",
                   remote + "/32", "endpoint", endpoint,
                   "persistent-keepalive", "25")

    def wg_set_endpoint(self, ns, peer_pub, endpoint):
        fm.ns_exec(ns, "wg", "set", "wg0", "peer", peer_pub, "endpoint",
                   endpoint)

    def wg_endpoints(self, ns):
        return fm.ns_exec(ns, "wg", "show", "wg0", "endpoints").stdout

    def runner(self, ns):
        def run(argv):
            r = fm.ns_exec(ns, *argv, check=False)
            return r.returncode, r.stdout
        return run

    @staticmethod
    def _purge():
        for ns in (fm.NS_C, fm.NS_S, fm.NS_N1, fm.NS_N2, fm.NS_T):
            fm.run("ip", "netns", "del", ns, check=False)
        fm.run("ip", "link", "del", "d13h0", check=False)

    def destroy(self):
        self.stop_models()
        for t in self.stuns:
            t.stop()
        if self.splice:
            self.splice.stop()
        Lab._purge()
        try:
            fcntl.flock(self._lockfd, fcntl.LOCK_UN)
            os.close(self._lockfd)
        except OSError:
            pass


def _start_side(lab, ns, side, peer_pub, host, ports, budget, timeout):
    priv, pub = lab.keys[side]
    cmd = [sys.executable, FIXTURE, "--role", "punch", "--priv", priv,
           "--pubkey", pub, "--peer-pubkey", peer_pub, "--host", host,
           "--budget", str(budget), "--rate", str(LAB_RATE),
           "--timeout", str(timeout)]
    if ports:
        cmd += ["--ports", ",".join(str(p) for p in ports)]
    return subprocess.Popen(["ip", "netns", "exec", ns] + cmd,
                            stdout=subprocess.PIPE, text=True)


def _poll_json(proc):
    import select
    if proc.poll() is None:
        r, _, _ = select.select([proc.stdout], [], [], 0.0)
        if not r:
            return None
    line = proc.stdout.readline().strip()
    return json.loads(line) if line else {}


def run_attempt(lab, spray_on, idx):
    """One full attempt; returns the D13-shaped outcome record."""
    lab.reset_attempt()
    obs_c = fm.stun_probe(fm.NS_C, fm.INFRA["stun_c"])
    obs_s = fm.stun_probe(fm.NS_S, fm.INFRA["stun_s"])
    host_s, port_s = obs_s.rsplit(":", 1)
    host_c, port_c = obs_c.rsplit(":", 1)
    pub_c, pub_s = lab.keys["c"][1], lab.keys["s"][1]

    lab.wg_add_peer(fm.NS_C, "c", pub_s, fm.RELAY_EP)
    lab.wg_add_peer(fm.NS_S, "s", pub_c, fm.RELAY_EP)

    pm = client_path.PathManager(runner=lab.runner(fm.NS_C), **_TIMERS,
                                 spray={"enabled": True,
                                        "budget": LAB_BUDGET,
                                        "rate_pps": 20.0}
                                 if spray_on else None)
    payload = {"name": "a", "pubkey": pub_s, "nat_type": "eim",
               "endpoint": fm.RELAY_EP, "peer_relay": None}
    # bring-up tier is the relay; the DIRECT_WAN rung only appears once the
    # relay path is proven (same sequencing as the daemon's observe->sync)
    def ctx(with_wan):
        p = dict(payload)
        if with_wan:
            p["observed_endpoint"] = obs_s
            if spray_on:
                p["observed_candidates"] = [
                    "%s:%d" % (host_s, q) for q in
                    client_path.candidate_ports(int(port_s), budget=LAB_BUDGET,
                                                rng_seed="d13v-%d" % idx)]
        return pm.peer_contexts([p], my_nat="eim")

    pm.sync(ctx(False))
    pm.take_transitions()

    # relay warm: ping until the handshake is real
    t0 = time.monotonic()
    warm_deadline = t0 + WARM_S
    warmed = False
    while time.monotonic() < warm_deadline:
        fm.ns_exec(fm.NS_C, "ping", "-c", "1", "-W", "1", fm.MESH["s"],
                   check=False)
        tr = fm.ns_exec(fm.NS_C, "wg", "show", "wg0", "transfer",
                        check=False).stdout
        for line in tr.splitlines():
            parts = line.split()
            if parts and parts[0] == pub_s and int(parts[1]) > 0:
                warmed = True
        if warmed:
            break
        time.sleep(0.5)
    if not warmed:
        raise RuntimeError("relay tier never warmed (%s): lab is broken"
                           % (fm.ns_exec(fm.NS_C, "wg", "show", "wg0",
                                         check=False).stdout,))

    pm.sync(ctx(True))
    pm.take_transitions()

    budget_seen = 0
    sent_seen = 0
    hits = []
    helpers = []
    outcome = "relay"
    t_ping = 0.0
    window = WINDOW_ON if spray_on else WINDOW_OFF
    deadline = time.monotonic() + window
    # the harness drives wg exactly like the daemon's _apply_peers: the
    # endpoint follows PathManager's AIM (without this the pair never even
    # attempts the WAN rung and off-arm "successes" are relay artifacts)
    last_aim = fm.RELAY_EP
    try:
        while time.monotonic() < deadline:
            s = pm.state_snapshot().get("a", {})
            if s.get("state") == client_path.DIRECT_WAN:
                outcome = "direct_ipv4"
                break
            ep = s.get("aim_endpoint")
            if ep and ep != last_aim:
                lab.wg_set_endpoint(fm.NS_C, pub_s, ep)
                last_aim = ep
            for name, req in pm.spray_requests().items():
                budget_seen = max(budget_seen, req["budget"],
                                  len(req["ports"]))
                if not spray_on:
                    continue
                r2 = pm.claim_spray(name)
                if r2 is None:
                    continue
                helpers.append(_start_side(
                    lab, fm.NS_C, "c", pub_s, host_s, r2["ports"],
                    r2["budget"], 12.0))
                helpers.append(_start_side(
                    lab, fm.NS_S, "s", pub_c, host_c,
                    client_path.candidate_ports(
                        int(port_c), budget=LAB_BUDGET,
                        rng_seed="d13vm-%d" % idx),
                    LAB_BUDGET, 12.0))
            for h in list(helpers):
                js = _poll_json(h)
                if js is None:
                    continue
                helpers.remove(h)
                if js.get("sent") is not None:
                    sent_seen += js["sent"]
                if js.get("hit"):
                    ep_hit = "%s:%d" % (js["hit"][0], js["hit"][1])
                    hits.append(ep_hit)
                    if ep_hit.rsplit(":", 1)[0] == host_s:
                        pm.punch_hit("a", ep_hit)
                        lab.wg_set_endpoint(fm.NS_C, pub_s, ep_hit)
                        last_aim = ep_hit
                    else:
                        lab.wg_set_endpoint(fm.NS_S, pub_c, ep_hit)
                elif not helpers:
                    # every helper of this round finished without a hit:
                    # close the attempt so a later promotion can re-spray
                    pm.spray_finished("a", sent_seen)
            if time.monotonic() - t_ping > 0.7:
                fm.ns_exec(fm.NS_C, "ping", "-c", "1", "-W", "0.5",
                           fm.MESH["s"], check=False)
                t_ping = time.monotonic()
            pm.tick()
            time.sleep(0.35)
    finally:
        for h in helpers:
            h.terminate()
        for h in helpers:
            try:
                h.wait(timeout=2)
            except subprocess.TimeoutExpired:
                h.kill()
    return {"spray": spray_on, "outcome": outcome, "budget_max": budget_seen,
            "packets_sent": sent_seen, "hits": hits,
            "elapsed": round(time.monotonic() - t0, 1),
            "state": pm.state_snapshot().get("a", {}).get("state"),
            "label": pm.path_labels().get(pub_s)}


def _rate_rows(records):
    on = [r for r in records if r["spray"]]
    off = [r for r in records if not r["spray"]]
    def agg(rows):
        k = sum(r["outcome"] == "direct_ipv4" for r in rows)
        n = len(rows)
        lo, hi = wilson_ci(k, n) if n else (0.0, 0.0)
        return {"n": n, "k": k, "rate": k / n if n else 0.0,
                "ci95": [round(lo, 4), round(hi, 4)]}
    return agg(on), agg(off)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    lb = Lab(tmp_path_factory.mktemp("d13v"))
    lb.build()
    yield lb
    lb.destroy()


def test_ac1_variance_direct_rate_delta(lab):
    """AC1: spraying must move DIRECT traversal over a varying mapping by
    >= +30 pts with disjoint Wilson CIs."""
    records = []
    for i in range(N_ATTEMPTS):
        records.append(run_attempt(lab, True, i))
        records.append(run_attempt(lab, False, i + 1000))
    on, off = _rate_rows(records)
    delta = on["rate"] - off["rate"]
    # measurement-first: the report captures the numbers even when an
    # acceptance assert below fails (a failed citable run must still be
    # diagnosable from its JSON)
    report = os.environ.get("SHOMESCALE_D13V_REPORT")
    if report:
        with open(report, "w") as f:
            json.dump({"lab": "d13v-variance-l2", "n_per_arm": N_ATTEMPTS,
                       "budget": LAB_BUDGET, "rate_pps": LAB_RATE,
                       "spray_on": on, "spray_off": off,
                       "delta": round(delta, 4), "records": records}, f,
                      indent=1)
    assert delta >= 0.30, "AC1: spray delta %.2f < 0.30 (on=%r off=%r)" % (
        delta, on, off)
    assert on["ci95"][1] < off["ci95"][0] or off["ci95"][1] < on["ci95"][0], \
        "AC1: Wilson intervals overlap (on=%r off=%r)" % (on, off)
    assert on["n"] >= 1 and off["n"] >= 1
    if N_ATTEMPTS >= 50:
        assert on["n"] >= 50 and off["n"] >= 50
    # AC2 (harness-side): the senders never exceeded the bounded budget
    for r in records:
        if r["spray"]:
            assert r["budget_max"] <= LAB_BUDGET
            # both sides spray at most budget packets per attempt window
            assert r["packets_sent"] <= 2 * LAB_BUDGET + 64, r


def test_ac4_symmetric_pair_stays_relay(lab):
    """AC4 (R10 vocabulary): symmetric<->symmetric with spraying ENABLED
    must never attempt direct traversal of the OBSERVED surface: no
    OBSERVED_DIRECT rung, no spray, no handshake toward the observed
    endpoint; the path only works over the directory endpoint (the lab
    relay). R10 D1 (t_3c1ed27c #1) moved the directory endpoint out of the
    fake RELAY_TLS slot into its own PUBLIC_DIRECT rung, so the rung NAME
    changed while the aim ADDRESS is identical to v1.0.0. RELAY_TLS is the
    reserved-empty Option-C slot and never materialises in v1.1.0."""
    lab.reset_attempt()
    pub_c, pub_s = lab.keys["c"][1], lab.keys["s"][1]
    lab.wg_add_peer(fm.NS_C, "c", pub_s, fm.RELAY_EP)
    lab.wg_add_peer(fm.NS_S, "s", pub_c, fm.RELAY_EP)
    pm = client_path.PathManager(runner=lab.runner(fm.NS_C), **_TIMERS,
                                 spray={"enabled": True, "budget": 64,
                                        "rate_pps": 20.0})
    pm.sync(pm.peer_contexts([{"name": "a", "pubkey": pub_s,
                               "nat_type": "symmetric",
                               "endpoint": fm.RELAY_EP,
                               "observed_endpoint": "10.248.0.12:40001"}],
                             my_nat="symmetric"))
    pm.take_transitions()
    snap = pm.state_snapshot()["a"]
    # v1.1.0 contract: exactly one rung — the directory endpoint under its
    # own honest name. OBSERVED_DIRECT is suppressed by the both-symmetric
    # rule; RELAY_TLS can never materialise (reserved-empty Option C).
    assert snap["ladder"] == [client_path.PUBLIC_DIRECT]
    assert client_path.RELAY_TLS not in snap["ladder"]
    t0 = time.monotonic()
    while time.monotonic() - t0 < 12.0:
        fm.ns_exec(fm.NS_C, "ping", "-c", "1", "-W", "0.5", fm.MESH["s"],
                   check=False)
        pm.tick()
        time.sleep(0.35)
    assert pm.spray_requests() == {}
    assert pm.state_snapshot()["a"]["state"] == client_path.PUBLIC_DIRECT
    assert pm.path_labels().get(pub_s) == "direct_ipv4"
    eps = lab.wg_endpoints(fm.NS_C) + lab.wg_endpoints(fm.NS_S)
    assert "10.248.0." not in eps, (
        "symmetric pair must never aim at the public surface: %s" % eps)
    # and the path genuinely works over the relay tier
    p = fm.ns_exec(fm.NS_C, "ping", "-c", "2", "-W", "1", fm.MESH["s"],
                   check=False)
    assert " 0% packet loss" in p.stdout
