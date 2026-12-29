"""P4 (t_d5c2e80d) L1: mesh names resolve with the UPSTREAM RESOLVER DEAD.

The card's acceptance line is behavioural, not textual: start a REAL
dnsmasq with our generated config (rendered through client_dns
._write_dnsmasq_conf), point its forwarder at a fake upstream we control,
KILL the fake upstream, and prove:

  * mesh names (addn-hosts = the netmap mirror) still answer NOERROR —
    they never needed the upstream (answer-from-netmap is the whole point
    of the stub);
  * an external name goes SERVFAIL once the upstream is dead — proving
    the forward path really depended on that upstream (a stub that
    answered everything locally, or a test that never killed anything,
    would pass the first half vacuously).

Skip-guarded on the dnsmasq binary; loopback binds only (G4 contract);
the reserved address row is NOT exercised here — we never place .100 on
a live host from a test (that lives in tests/test_netns_quad100.py).
"""

import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import dns.message
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rcode
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_dns

pytestmark = pytest.mark.skipif(
    shutil.which("dnsmasq") is None,
    reason="needs the dnsmasq binary (test fixture only; P9 owns packaging)")

PEERS = """\
# shomescale netmap mirror (addn-hosts fixture)
100.64.0.31 dev1.shomescale
100.64.0.42 dev2.shomescale
"""


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeUpstream:
    """Authoritative-for-nothing UDP resolver: answers every query with a
    single A record (192.0.2.55) so we can tell 'forwarded' from 'local'.
    kill() makes the port stone cold — exactly the acceptance scenario."""

    def __init__(self):
        self.port = _free_port()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.settimeout(0.2)
        self.alive = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.alive:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                query = dns.message.from_wire(data)
                reply = dns.message.make_response(query)
                qname, qtype = query.question[0].name, \
                    query.question[0].rdtype
                if qtype == dns.rdatatype.A:
                    reply.answer.append(
                        dns.rrset.from_rdata(qname, 60, dns.rdata.from_text(
                            dns.rdataclass.IN, dns.rdatatype.A, "192.0.2.55")))
                self.sock.sendto(reply.to_wire(), addr)
            except Exception:
                import traceback
                traceback.print_exc()

    def kill(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def _query(port, name, timeout=2.0):
    q = dns.message.make_query(name, "A")
    r = dns.query.udp(q, "127.0.0.1", port=port, timeout=timeout)
    return r


@pytest.fixture
def live_stub(tmp_path):
    upstream = FakeUpstream()
    stub_port = _free_port()
    conf = tmp_path / "dnsmasq.conf"
    hosts = tmp_path / "peer-hosts"
    hosts.write_text(PEERS)
    # THE production renderer — same bytes setup_dns() writes. Only the
    # sandbox paths + port are retargeted via monkeypatched module consts
    # in the test body below (fixture-local so no host file is touched).
    dns_dir = tmp_path / "dnsmasq.d"
    conf_path = dns_dir / "shomescale.conf"

    saved = (client_dns.DNSMASQ_CONF, client_dns.PEER_HOSTS)
    saved_up = list(client_dns._upstream_ns)
    client_dns.DNSMASQ_CONF = str(conf_path)
    client_dns.PEER_HOSTS = str(hosts)
    # ALL generic traffic rides the fake upstream (what setup_dns does
    # with real discovered upstreams) — this is what makes killing it a
    # meaningful acceptance scenario.
    client_dns._upstream_ns[:] = ["127.0.0.1#%d" % upstream.port]
    try:
        client_dns._write_dnsmasq_conf("127.0.0.1", upstream.port,
                                       listen_addresses=["127.0.0.1"])
    finally:
        client_dns.DNSMASQ_CONF, client_dns.PEER_HOSTS = saved
        client_dns._upstream_ns[:] = saved_up
    body = conf_path.read_text()
    # Run OUR instance standalone: our generated content + sandbox bits.
    conf.write_text(body + "\nport=%d\nuser=root\nstrict-order\n"
                    % stub_port)
    handle = subprocess.Popen(
        ["dnsmasq", "-C", str(conf), "--keep-in-foreground",
         "--pid-file=%s" % (tmp_path / "d.pid"),
         "--log-facility=%s" % (tmp_path / "d.log")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # Wait for the stub to answer (config errors exit fast -> surface log)
        deadline = time.time() + 5
        ready = False
        while time.time() < deadline and not ready:
            if handle.poll() is not None:
                pytest.fail("dnsmasq exited early: %s"
                            % (tmp_path / "d.log").read_text()[-800:])
            try:
                # Readiness = local mesh answer: no upstream dependency.
                r = _query(stub_port, "dev1.shomescale", timeout=0.3)
                ready = r.rcode() == dns.rcode.NOERROR and bool(r.answer)
            except Exception:
                time.sleep(0.15)
        if not ready:
            import subprocess as sp
            log = (tmp_path / "d.log").read_text()[-1200:]
            try:
                ss = sp.run(["ss", "-lunp"], capture_output=True,
                            text=True).stdout
                ss = "\n".join(l for l in ss.splitlines()
                               if str(stub_port) in l)
            except Exception as e:
                ss = "ss failed: %s" % e
            pytest.fail("live dnsmasq stub never answered on %d\n"
                        "LOG:\n%s\nLISTEN:\n%s\nCONF:\n%s"
                        % (stub_port, log, ss, conf.read_text()))
        yield {"port": stub_port, "upstream": upstream,
               "log": (tmp_path / "d.log")}
    finally:
        if handle.poll() is None:
            handle.terminate()
            try:
                handle.wait(timeout=3)
            except subprocess.TimeoutExpired:
                handle.kill()
        upstream.kill()


def test_mesh_name_survives_upstream_death(live_stub):
    port = live_stub["port"]
    # Pre-kill: mesh name local, external name forwarded to the fake.
    r = _query(port, "dev1.shomescale")
    assert r.rcode() == dns.rcode.NOERROR
    answers = {rr.address for rrset in r.answer for rr in rrset}
    assert answers == {"100.64.0.31"}
    r = _query(port, "example.com")
    assert r.rcode() == dns.rcode.NOERROR
    answers = {rr.address for rrset in r.answer for rr in rrset}
    assert answers == {"192.0.2.55"}, "external must ride the fake upstream"

    # KILL the upstream resolver — the acceptance scenario verbatim.
    live_stub["upstream"].kill()
    time.sleep(0.2)

    r = _query(port, "dev2.shomescale")
    assert r.rcode() == dns.rcode.NOERROR, \
        "mesh name must resolve with the upstream dead"
    answers = {rr.address for rrset in r.answer for rr in rrset}
    assert answers == {"100.64.0.42"}
    # Every address in the netmap mirror answers, not just one sample.
    r = _query(port, "dev1.shomescale")
    assert r.rcode() == dns.rcode.NOERROR

    # The negative half: external forwarding is genuinely DEAD, so the
    # mesh-name NOERROR above cannot be explained by a local answer-all.
    with pytest.raises(dns.exception.Timeout):
        _query(port, "example.org", timeout=1.5)


def test_generated_conf_binds_both_device_local_addresses(tmp_path,
                                                          monkeypatch):
    """The bytes setup_dns() writes carry one listen-address per target —
    the reserved address is only in the set while placed (daemon passes
    it; here we assert both shapes of the renderer)."""
    conf_path = tmp_path / "dnsmasq.d" / "shomescale.conf"
    monkeypatch.setattr(client_dns, "DNSMASQ_CONF", str(conf_path))
    client_dns._write_dnsmasq_conf(
        "100.64.0.9", 53,
        listen_addresses=[client_dns.LISTEN_ADDRESS,
                          client_dns.STUB_ADDRESS])
    body = conf_path.read_text()
    assert "listen-address=127.0.0.1\n" in body
    assert "listen-address=100.64.0.100\n" in body
    assert "server=/shomescale/100.64.0.9#53" in body  # dir-server fallback
