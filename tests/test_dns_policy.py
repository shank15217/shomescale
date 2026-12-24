"""P2 DNS policy document + device DNS preferences (card t_e5c44446).

L1 acceptance lines:
  * split DNS: {addr, domains:["lan"]} produces a route in the RENDERED
    resolver config and *.lan resolves ONLY through it (two fake
    resolvers on ephemeral ports, query logs as evidence);
  * override semantics asserted on the RENDERED FILE, not on mocks;
  * accept_dns=false applies nothing and rollback restores the
    pre-shomescale state BYTE-IDENTICALLY;
  * two sequential updates converge: monotonic epoch, second idempotent,
    no rewrite (=> no flap), no restart anywhere (there is no process
    call in the apply path at all);
  * G8: one audit record per change with an old/new diff;
  * G3: an empty policy yields an EMPTY peer/target set — tested as a
    property over generated names.
"""

import json
import os
import random
import socket
import threading
from types import SimpleNamespace

import dns.message
import dns.rdatatype
import pytest

import client_dns
from shomescale_dns_policy import (DnsPolicy, PolicyError, PolicyResolver,
                                   diff_policies, render_resolver_config)
from shomescale_store import PeersStore


# ---------------------------------------------------------------------------
# Fake resolvers (two, so routing is proven by EVIDENCE, not by mocks)
# ---------------------------------------------------------------------------

class FakeResolver:
    """A real UDP nameserver on 127.0.0.1:<ephemeral>. Answers A/AAAA
    from `answers` {name: ip}, NXDOMAIN otherwise. Logs every query."""

    def __init__(self, answers):
        self.answers = dict(answers)
        self.log = []
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def target(self):
        return f"127.0.0.1:{self.port}"

    def names_queried(self):
        return [n for (n, _t) in self.log]

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                req = dns.message.from_wire(data)
                qname = req.question[0].name          # absolute form
                name = str(qname).lower().rstrip(".")  # log/lookup form
                rdtype = req.question[0].rdtype
                self.log.append((name, dns.rdatatype.to_text(rdtype)))
                ip = self.answers.get(name)
                resp = dns.message.make_response(req)
                if ip:
                    rtype = ("AAAA" if ":" in ip else "A")
                    resp.answer.append(
                        dns.rrset.from_text(qname, 60, "IN", rtype, ip))
                else:
                    resp.set_rcode(dns.rcode.NXDOMAIN)
                self.sock.sendto(resp.to_wire(), addr)
            except Exception:
                pass  # torn/odd query: drop, like a cranky appliance

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


@pytest.fixture
def resolver_factory():
    made = []

    def _make(answers):
        r = FakeResolver(answers)
        made.append(r)
        return r

    yield _make
    for r in made:
        r.close()


# ---------------------------------------------------------------------------
# Split DNS (L1 line 1): rendered route + ONLY-through evidence
# ---------------------------------------------------------------------------

def test_split_dns_route_and_only_route(tmp_path, resolver_factory):
    split = resolver_factory({"router.lan": "10.9.9.1",
                              "nas.lan": "10.9.9.2"})
    public = resolver_factory({"example.test": "10.8.8.8"})
    dead_upstream = "10.255.255.1"  # black hole: if used, resolve fails

    doc = {
        "magicdns": False,
        "nameservers": [
            {"addr": split.target, "domains": ["lan"]},
            {"addr": public.target, "domains": []},
        ],
    }
    policy = DnsPolicy.from_dict(doc)

    rendered = render_resolver_config(
        policy, upstream_ns=[dead_upstream],
        hosts_file=str(tmp_path / "peer-hosts"))
    # Route line for the restricted nameserver, dnsmasq flavour.
    assert f"server=/lan/127.0.0.1#{split.port}" in rendered
    # The public name source is present, the dead upstream preserved.
    assert f"server=127.0.0.1#{public.port}" in rendered
    assert f"server={dead_upstream}" in rendered

    resolver = PolicyResolver(policy, upstream_ns=[dead_upstream],
                              hosts={"nas.lan": "199.9.9.9"})

    res = resolver.resolve("router.lan")
    assert res["rcode"] == 0
    assert res["answers"] == [{"type": "A", "data": "10.9.9.1"}]
    assert res["via"] == split.target
    # ONLY through the split resolver: the public one saw nothing for it.
    assert "router.lan" not in public.names_queried()
    assert "router.lan" in split.names_queried()

    # A public name does NOT touch the split resolver.
    res2 = resolver.resolve("example.test")
    assert res2["via"] == public.target
    assert "example.test" not in split.names_queried()

    # Longest-suffix wins: a more specific route replaces the general one.
    specific = resolver_factory({"app.lan": "10.7.7.7"})
    policy2 = DnsPolicy.from_dict({
        "magicdns": False,
        "nameservers": [
            {"addr": split.target, "domains": ["lan"]},
            {"addr": specific.target, "domains": ["app.lan"]},
        ],
    })
    r2 = PolicyResolver(policy2)
    out = r2.resolve("app.lan")
    assert out["via"] == specific.target
    assert "app.lan" not in split.names_queried()


# ---------------------------------------------------------------------------
# Override semantics (L1 line 2): asserted on the RENDERED FILE
# ---------------------------------------------------------------------------

def _apply(tmp_path, doc, upstream_ns, accept_dns=True):
    rendered = str(tmp_path / "dns-resolver.conf")
    cache = str(tmp_path / "dns_policy.json")
    st = client_dns.apply_dns_policy(
        doc, upstream_ns=upstream_ns, accept_dns=accept_dns,
        rendered_path=rendered, cache_path=cache)
    return st, rendered, cache


def test_override_true_removes_upstreams_from_rendered_file(tmp_path):
    doc = {"magicdns": False,
           "nameservers": [{"addr": "192.168.35.1", "domains": [],
                            "override": True}]}
    st, rendered, _ = _apply(tmp_path, doc, upstream_ns=["8.8.8.8"])
    assert st["applied"]
    with open(rendered) as f:
        text = f.read()
    assert "no-resolv" in text
    assert "server=8.8.8.8" not in text  # NO upstream on the public path
    assert "server=192.168.35.1#53" in text


def test_override_false_preserves_upstreams_in_rendered_file(tmp_path):
    doc = {"magicdns": False,
           "nameservers": [{"addr": "192.168.35.1", "domains": [],
                            "override": False}]}
    st, rendered, _ = _apply(tmp_path, doc, upstream_ns=["8.8.8.8"])
    assert st["applied"]
    with open(rendered) as f:
        text = f.read()
    assert "no-resolv" not in text
    assert "server=8.8.8.8" in text  # upstreams preserved
    assert "server=192.168.35.1#53" in text


# ---------------------------------------------------------------------------
# accept_dns opt-out + byte-identical rollback (L1 line 3)
# ---------------------------------------------------------------------------

PRE_EXISTING = (b"nameserver 10.61.0.1\nnameserver 1.1.1.1\n"
                b"search home.arpa corp.example\noptions timeout:2\n#\n")


def test_accept_dns_false_applies_nothing_and_rolls_back_bytes(tmp_path):
    rendered = str(tmp_path / "dns-resolver.conf")
    cache = str(tmp_path / "dns_policy.json")
    with open(rendered, "wb") as f:
        f.write(PRE_EXISTING)  # fixture: pre-shomescale state

    doc = {"magicdns": True,
           "nameservers": [{"addr": "192.168.35.1", "domains": ["lan"]}]}
    st = client_dns.apply_dns_policy(doc, upstream_ns=["8.8.8.8"],
                                     accept_dns=True, rendered_path=rendered,
                                     cache_path=cache)
    assert st["applied"] and st["changed"]
    with open(rendered, "rb") as f:
        applied = f.read()
    assert applied != PRE_EXISTING and b"shomescale" in applied

    # Opt-out: NOTHING applied; prior state restored byte-identically.
    st2 = client_dns.apply_dns_policy(doc, accept_dns=False,
                                      rendered_path=rendered,
                                      cache_path=cache)
    assert not st2["applied"]
    assert "accept_dns=false" in st2["reason"]
    with open(rendered, "rb") as f:
        assert f.read() == PRE_EXISTING      # fixture byte-compare
    assert not os.path.exists(rendered + client_dns.ORIG_BACKUP_SUFFIX)
    assert not os.path.exists(cache)         # no managed state left behind


def test_opt_out_removes_file_we_created(tmp_path):
    rendered = str(tmp_path / "dns-resolver.conf")
    cache = str(tmp_path / "dns_policy.json")
    doc = {"magicdns": False, "aliases": {"nas": "192.168.35.9"}}
    st = client_dns.apply_dns_policy(doc, rendered_path=rendered,
                                     cache_path=cache)
    assert st["applied"] and os.path.exists(rendered)
    st2 = client_dns.apply_dns_policy(doc, accept_dns=False,
                                      rendered_path=rendered,
                                      cache_path=cache)
    assert not st2["applied"]
    assert not os.path.exists(rendered)      # our file removed entirely
    assert not os.path.exists(cache)


# ---------------------------------------------------------------------------
# Store: epochs, idempotence, audit (L1 lines 4-5, G8)
# ---------------------------------------------------------------------------

def _store(tmp_path):
    return PeersStore(str(tmp_path / "peers.json"), None)


def test_two_sequential_updates_converge(tmp_path):
    store = _store(tmp_path)
    doc_a = {"magicdns": True,
             "nameservers": [{"addr": "192.168.35.1", "domains": ["lan"]}]}
    ok, r1 = store.set_dns_policy(doc_a)
    assert ok and r1["changed"] and r1["epoch"] == 1
    doc_b = dict(doc_a, search_domains=["home.lan"])
    ok, r2 = store.set_dns_policy(doc_b)
    assert ok and r2["changed"] and r2["epoch"] == 2   # monotonic

    rendered = str(tmp_path / "dns-resolver.conf")
    cache = str(tmp_path / "dns_policy.json")
    sa = client_dns.apply_dns_policy(store.get_dns_policy(),
                                     upstream_ns=["8.8.8.8"],
                                     rendered_path=rendered, cache_path=cache)
    sb = client_dns.apply_dns_policy(store.get_dns_policy(),
                                     upstream_ns=["8.8.8.8"],
                                     rendered_path=rendered, cache_path=cache)
    assert sa["changed"] and sb["applied"]

    # Third delivery of the SAME document: idempotent. No rewrite (=> no
    # reload trigger), no new audit record, epoch untouched. Nothing in
    # this path ever spawns or signals a process => no restart possible.
    doc = store.get_dns_policy()
    before = open(rendered, "rb").read()
    st = client_dns.apply_dns_policy(doc, upstream_ns=["8.8.8.8"],
                                     rendered_path=rendered, cache_path=cache)
    assert st["applied"] and not st["changed"]
    assert open(rendered, "rb").read() == before
    assert len(store.dns_audit()) == 2

    # Epoch survives a store reload (durability of the monotonic counter).
    store2 = _store(tmp_path)
    assert store2.get_dns_policy()["epoch"] == 2


def test_audit_one_record_per_change_with_diff(tmp_path):
    store = _store(tmp_path)
    base = store.get_dns_policy()
    doc = {"magicdns": True, "search_domains": ["lab.lan"],
           "nameservers": [{"addr": "192.168.35.1", "domains": ["lan"]}]}
    ok, resp = store.set_dns_policy(doc, actor="admin:test")
    assert ok and resp["changed"]
    ok2, resp2 = store.set_dns_policy(doc)  # idempotent: no record
    assert ok2 and not resp2["changed"]

    audit = store.dns_audit()
    assert len(audit) == 1
    rec = audit[0]
    assert rec["actor"] == "admin:test"
    assert rec["dns_epoch"] == 1
    assert rec["old"] == base and rec["new"] == store.get_dns_policy()
    diff = rec["diff"]
    assert set(diff) == {"search_domains", "nameservers"}
    assert diff["search_domains"] == {"old": [], "new": ["lab.lan"]}


def test_set_policy_rejects_epoch_and_invalid_docs(tmp_path):
    store = _store(tmp_path)
    ok, resp = store.set_dns_policy({"epoch": 99, "magicdns": True})
    assert not ok and "server-assigned" in resp["msg"]
    ok, resp = store.set_dns_policy({"bogus_field": 1})
    assert not ok
    ok, resp = store.set_dns_policy(
        {"nameservers": [{"addr": "1.1.1.1", "domains": ["la\nnen"]}]})
    assert not ok and "invalid" in resp["msg"]


def test_validation_rejects_injection_and_junk():
    with pytest.raises(PolicyError):
        DnsPolicy.from_dict({"zone": "ok", "extra_key": True})
    with pytest.raises(PolicyError):       # newline = config injection
        DnsPolicy.from_dict(
            {"nameservers": [{"addr": "1.1.1.1",
                              "domains": ["lan\naddn-hosts=/etc/passwd"]}]})
    with pytest.raises(PolicyError):       # unusable target
        DnsPolicy.from_dict({"nameservers": [{"addr": "0.0.0.0"}]})
    with pytest.raises(PolicyError):
        DnsPolicy.from_dict({"nameservers": [{"addr": "not-an-ip"}]})
    with pytest.raises(PolicyError):       # nameserver key unknown
        DnsPolicy.from_dict(
            {"nameservers": [{"addr": "1.1.1.1", "evil": True}]})
    with pytest.raises(PolicyError):
        DnsPolicy.from_dict({"negative_ttl": 99999999})
    # canonicalisation is fine; octal-ambiguous octets are refused
    p = DnsPolicy.from_dict({"zone": "Home.NET.",
                             "aliases": {"NAS": "192.168.35.9"}})
    assert p.zone == "home.net" and p.aliases["nas"] == "192.168.35.9"
    with pytest.raises(PolicyError):
        DnsPolicy.from_dict({"aliases": {"x": "192.168.035.9"}})


# ---------------------------------------------------------------------------
# G3: empty policy => EMPTY peer set (property)
# ---------------------------------------------------------------------------

@pytest.mark.property
def test_empty_policy_denies_everything_property(tmp_path):
    empty = DnsPolicy.empty()
    assert empty.grants_dns() is False
    upstreams = ["8.8.8.8", "1.1.1.1:5353"]
    rendered = render_resolver_config(
        empty, upstream_ns=upstreams, hosts_file="/var/lib/x/peer-hosts",
        zone_server="10.0.0.1")
    for line in rendered.splitlines():
        assert not line.startswith(("server=", "address=/", "addn-hosts=")), \
            f"empty policy wired in a name source: {line!r}"

    rnd = random.Random(20261222)
    labels = ["a", "zz9", "svc", "node-x", "1"]
    suffixes = ["", ".lan", ".shomescale", ".com", ".home.net",
                ".deep.sub.lan", "."]
    for _ in range(200):
        name = rnd.choice(labels) + rnd.choice(suffixes)
        if name.endswith("."):
            name = name + rnd.choice(["net", "lan", "shomescale"])
        resolver = PolicyResolver(empty, upstream_ns=upstreams,
                                  hosts={"node-x": "10.1.2.3"},
                                  zone_server="10.0.0.1")
        assert resolver.targets_for(name) == [], name
        res = resolver.resolve(name)
        assert res["error"] == "no-servers" and res["via"] is None
    # hosts cache warm + zone names + upstreams: STILL nothing.
    assert diff_policies(empty.to_dict(),
                         DnsPolicy.default().to_dict())["magicdns"] == \
        {"old": False, "new": True}


# ---------------------------------------------------------------------------
# Device prefs: partial update, identity-bound, wired through dispatch
# ---------------------------------------------------------------------------

def _register(store, name):
    ok, resp = store.register(name, f"pub-{name}", "1.2.3.4:51820")
    assert ok
    return resp["uuid"]


def test_device_prefs_partial_update(tmp_path):
    store = _store(tmp_path)
    uid = _register(store, "phone")
    assert store.get_device_prefs("phone") == {"accept_dns": True}
    ok, resp = store.set_device_prefs(uid, {"accept_dns": False})
    assert ok and resp["prefs"] == {"accept_dns": False}
    ok, resp = store.set_device_prefs(uid, {"accept_dns": False})  # idem
    assert ok
    ok, resp = store.set_device_prefs(uid, {"accept_dns": True})
    assert ok and store.get_device_prefs("phone")["accept_dns"] is True
    # allow-list: unknown field refuses the WHOLE request
    ok, resp = store.set_device_prefs(uid, {"name": "evil",
                                            "accept_dns": False})
    assert not ok and "unknown pref" in resp["msg"]
    assert store.get_device_prefs("phone")["accept_dns"] is True
    ok, resp = store.set_device_prefs("ghost", {"accept_dns": False})
    assert not ok


def test_netmap_carries_policy_and_prefs_verb_is_identity_bound(tmp_path):
    import server as server_mod
    store = _store(tmp_path)
    uid_a = _register(store, "laptop")
    _register(store, "nas")

    resp = server_mod._dispatch_admin(
        "set_dns_policy", {"policy": {"nameservers": [
            {"addr": "192.168.35.1", "domains": ["lan"]}]},
            "admin_id": "tst"}, store)
    assert resp["status"] == "ok" and resp["changed"] \
        and resp["netmap_epoch"]

    peers_resp = server_mod._dispatch_peer(
        "get_peers", {}, {"uuid": uid_a}, ("1.2.3.4", 1234), store)
    assert peers_resp["status"] == "ok"
    assert peers_resp["dns"]["epoch"] == 1        # rides the netmap
    assert peers_resp["dns"]["nameservers"][0]["domains"] == ["lan"]

    # A peer edits ITS OWN prefs (authenticated uid, not client-claimed):
    server_mod._dispatch_peer(
        "set_device_prefs", {"prefs": {"accept_dns": False}},
        {"uuid": uid_a}, ("1.2.3.4", 1234), store)
    st = server_mod._dispatch_admin("get_dns_policy", {}, store)
    assert st["status"] == "ok"
    audit = server_mod._dispatch_admin("get_dns_audit", {"limit": 5}, store)
    assert audit["status"] == "ok" and len(audit["audit"]) == 1
    # The verb has no name/uuid input at all — cross-device writes are
    # structurally impossible; another peer's prefs stay at the default.
    other = [u for u, p in store.peers.items() if p["name"] == "nas"][0]
    assert store.get_device_prefs(other) == {"accept_dns": True}


# ---------------------------------------------------------------------------
# CLI surfaces: `dns status` / `dns query` (JSON), `--accept-dns` parsing
# ---------------------------------------------------------------------------

def _client_paths(tmp_path):
    cfg = {"uuid": "u", "privkey": "k", "name": "laptop",
           "internal_ip": "100.64.0.2", "server": "192.168.35.10"}
    with open(tmp_path / "config.json", "w") as f:
        json.dump(cfg, f)
    return {"config": str(tmp_path / "config.json")}


def test_cli_dns_status_json(tmp_path, monkeypatch, capsys):
    import client
    doc = {"epoch": 3, "magicdns": True, "zone": "home.net",
           "nameservers": [{"addr": "192.168.35.1", "domains": ["lan"],
                            "override": False, "use_with_exit_node": False}],
           "search_domains": ["lab.lan"], "aliases": {},
           "negative_ttl": 30, "rebind_protection": True}
    cache = tmp_path / "dns_policy.json"
    with open(cache, "w") as f:
        json.dump(doc, f)
    rendered = tmp_path / "dns-resolver.conf"
    rendered.write_text("# rendered\n")
    monkeypatch.setattr(client_dns, "DNS_POLICY_CACHE", str(cache))
    monkeypatch.setattr(client_dns, "RENDERED_POLICY_CONF", str(rendered))
    paths = _client_paths(tmp_path)
    args = SimpleNamespace(dns_command="status", json=True)
    assert client.cmd_dns(args, paths) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["accept_dns"] is True and out["policy_epoch"] == 3
    assert out["nameservers"][0]["domains"] == ["lan"]
    assert out["search_domains"] == ["lab.lan"]
    assert out["rendered_present"] is True
    assert out["upstreams_kept"] is True

    # Opt-out reflected from config.json
    cfg = json.loads((tmp_path / "config.json").read_text())
    cfg["accept_dns"] = False
    with open(tmp_path / "config.json", "w") as f:
        json.dump(cfg, f)
    assert client.cmd_dns(args, paths) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["accept_dns"] is False


def test_cli_dns_query_json(tmp_path, monkeypatch, capsys, resolver_factory):
    import client
    split = resolver_factory({"router.lan": "10.9.9.1"})
    doc = {"epoch": 1, "magicdns": False, "zone": "home.net",
           "aliases": {}, "search_domains": [], "negative_ttl": 30,
           "rebind_protection": True,
           "nameservers": [{"addr": split.target, "domains": ["lan"],
                            "override": False,
                            "use_with_exit_node": False}]}
    cache = tmp_path / "dns_policy.json"
    with open(cache, "w") as f:
        json.dump(doc, f)
    monkeypatch.setattr(client_dns, "DNS_POLICY_CACHE", str(cache))
    monkeypatch.setattr(client_dns, "RENDERED_POLICY_CONF",
                        str(tmp_path / "none.conf"))
    monkeypatch.setattr(client_dns, "get_upstream_ns", lambda: [])
    paths = _client_paths(tmp_path)
    args = SimpleNamespace(dns_command="query", name="router.lan",
                           type="A", json=True)
    assert client.cmd_dns(args, paths) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["via"] == split.target
    assert out["answers"] == [{"type": "A", "data": "10.9.9.1"}]

    # Opted-out device: the CLI refuses to resolve (deny, not fallback).
    cfg = json.loads((tmp_path / "config.json").read_text())
    cfg["accept_dns"] = False
    with open(tmp_path / "config.json", "w") as f:
        json.dump(cfg, f)
    assert client.cmd_dns(args, paths) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["via"] is None and "opted out" in out2["error"]


def test_cli_tristate_strict():
    import argparse

    import client
    assert client._tristate("true") is True
    assert client._tristate("FALSE") is False
    with pytest.raises(argparse.ArgumentTypeError):
        client._tristate("maybe")


# ---------------------------------------------------------------------------
# Extras: aliases, magicdns host cache, rebind protection, daemon boot path
# ---------------------------------------------------------------------------

def test_alias_and_materialised_hosts_and_zone(tmp_path, resolver_factory):
    zone_ns = resolver_factory({"laptop.home.net": "100.64.0.5"})
    policy = DnsPolicy.from_dict({
        "magicdns": True, "zone": "home.net",
        "aliases": {"nas": "192.168.35.9"},
        "nameservers": [],
    })
    resolver = PolicyResolver(policy, hosts={"printer.home.net": "192.168.35.7"},
                              zone_server="127.0.0.1",
                              zone_dns_port=zone_ns.port)
    a = resolver.resolve("nas")
    assert a["via"] == "policy-alias" and a["answers"][0]["data"] == \
        "192.168.35.9"
    b = resolver.resolve("printer")
    assert b["via"] == "materialised"
    c = resolver.resolve("laptop.home.net")
    assert c["via"] == zone_ns.target and "laptop.home.net" in \
        zone_ns.names_queried()
    rendered = render_resolver_config(policy, hosts_file="/x/hosts",
                                      zone_server="127.0.0.1",
                                      zone_dns_port=zone_ns.port)
    assert f"server=/home.net/127.0.0.1#{zone_ns.port}" in rendered
    assert "address=/nas.home.net/192.168.35.9" in rendered
    assert "addn-hosts=/x/hosts" in rendered


def test_rebind_protection_filters_public_path(tmp_path, resolver_factory):
    public = resolver_factory({"evil.test": "10.0.0.1",
                               "good.test": "93.184.216.34"})
    policy = DnsPolicy.from_dict({
        "magicdns": False, "rebind_protection": True,
        "nameservers": [{"addr": public.target, "domains": [],
                         "override": True}]})
    resolver = PolicyResolver(policy)
    bad = resolver.resolve("evil.test")
    assert bad["error"] == "rebind-blocked" and bad["rcode"] == 5
    good = resolver.resolve("good.test")
    assert good["rcode"] == 0 and not good.get("error")
    # Restricted (split) paths are trusted: private answers pass.
    lan = resolver_factory({"box.lan": "10.9.9.9"})
    p2 = DnsPolicy.from_dict({"magicdns": False, "nameservers": [
        {"addr": lan.target, "domains": ["lan"]}]})
    out = PolicyResolver(p2).resolve("box.lan")
    assert out["answers"][0]["data"] == "10.9.9.9"
