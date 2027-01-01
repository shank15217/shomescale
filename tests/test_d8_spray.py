"""D8a unit pins — birthday-spray seam, punch protocol, spray sender, variance.

Card CARD-d8-birthday-spraying.md items 1-4 + test item 5 (unit half):
seeded determinism, budget/caps, rate limiting, protocol auth rejection,
mapping-variance classification. The netns AC1-4 rows and the ladder
wiring are D8b — nothing here touches namespaces or the ladder machine.
"""

import base64
import hashlib

import pytest

import client_path
import client_punch
import shomescale_netcheck as nc
import shomescale_protocol as protocol
from shomescale_auth import x25519_pub


def _kp(i):
    """A deterministic WG-style keypair (b64 priv scalar, b64 pub)."""
    priv = hashlib.sha256(b"d8-kp-%d" % i).digest()
    return (base64.b64encode(priv).decode(),
            base64.b64encode(x25519_pub(priv)).decode())


PRIV_A, PUB_A = _kp(1)
PRIV_B, PUB_B = _kp(2)
PRIV_X, PUB_X = _kp(3)          # an intruder keypair


class FakeSock:
    """Records sendto, replays queued recvfrom — no real packets ever."""

    def __init__(self):
        self.sent = []          # [(bytes, (host, port))]
        self.rx = []
        self.timeout = None

    def sendto(self, data, addr):
        self.sent.append((bytes(data), addr))

    def settimeout(self, t):
        self.timeout = t

    def recvfrom(self, _n):
        import socket as _s
        if not self.rx:
            raise _s.timeout("empty")
        return self.rx.pop(0)

    def close(self):
        pass


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _puncher(peer_pub=None, host="203.0.113.9", sock=None, rate=10.0,
             budget=128):
    ppub = peer_pub if peer_pub is not None else PUB_B
    s = sock or FakeSock()
    return client_punch.Puncher(PRIV_A, PUB_A, ppub, host,
                                budget=budget, rate=rate,
                                sock=s, clock=s_clock.clock, sleep=s_clock.sleep)


s_clock = FakeClock()


@pytest.fixture(autouse=True)
def _fresh_clock():
    global s_clock
    s_clock = FakeClock()


# ----------------------------------------------------------- candidate_ports

def test_candidate_ports_seeded_determinism():
    a = client_path.candidate_ports("198.51.100.9:51820", budget=64, rng_seed=42)
    b = client_path.candidate_ports("198.51.100.9:51820", budget=64, rng_seed=42)
    c = client_path.candidate_ports("198.51.100.9:51820", budget=64, rng_seed=43)
    assert a == b                       # same seed -> same spray, every run
    assert a != c                       # different seed -> different spray
    assert a[0] == 51820                # observed endpoint pinned first
    assert len(a) == 64 and len(set(a)) == 64   # bounded and distinct


def test_candidate_ports_budget_is_birthday_math():
    space = client_path.SPRAY_PORT_SPACE
    k50 = client_path.birthday_budget(space, 0.5)
    k90 = client_path.birthday_budget(space, 0.9)
    assert k50 < k90                    # monotone in target
    assert k50 == 107                   # sqrt-law pin: ceil(sqrt(16384*ln2))
    assert k90 == 195                   # ceil(sqrt(16384*ln10))
    # sqrt-law, NOT linear: 90 % coverage costs ~1 % of the port space
    assert k90 < space * 0.02
    assert client_path.birthday_budget(space, 0.0) == 0
    with pytest.raises(ValueError):
        client_path.birthday_budget(space, 1.0)
    p = client_path.candidate_ports(51820, budget=0.5, rng_seed=1)
    assert len(p) == k50                # probability budget resolves via the law


def test_candidate_ports_caps_and_bounds():
    ports = client_path.candidate_ports(51820, budget=10 ** 6, rng_seed=0)
    assert len(ports) == client_path.SPRAY_PACKET_CAP       # AC2: capped
    assert len(ports) == len(set(ports))
    assert all(49152 <= p <= 65535 for p in ports[1:])      # sampling space
    assert len(client_path.candidate_ports(22, budget=8, rng_seed=0)) == 8
    assert client_path.candidate_ports(22, budget=1, rng_seed=0) == [22]
    assert len(client_path.candidate_ports(51820, budget=600, rng_seed=0,
                                           cap=100)) == 100  # custom cap
    for bad in (0, -5, 0.0):
        with pytest.raises(ValueError):
            client_path.candidate_ports(51820, budget=bad, rng_seed=0)
    with pytest.raises(ValueError):
        client_path.candidate_ports("nope", budget=4, rng_seed=0)


def test_candidate_ports_no_duplicates_when_observed_in_space():
    # 51820 sits INSIDE the sampled space; it must still appear exactly once.
    ports = client_path.candidate_ports(51820, budget=200, rng_seed=7)
    assert ports.count(51820) == 1


# ------------------------------------------------------------ punch protocol

def test_punch_secret_is_symmetric_and_keyed_on_wg_identity():
    assert protocol.punch_secret(PRIV_A, PUB_B) == protocol.punch_secret(PRIV_B,
                                                                         PUB_A)
    assert protocol.punch_secret(PRIV_A, PUB_B) != protocol.punch_secret(PRIV_A,
                                                                         PUB_X)


def _lookup_known(sender):
    return b"secret" if base64.b64encode(sender).decode() == PUB_A else None


def test_punch_codec_roundtrip_and_auth_rejection():
    nonce = bytes(range(16))
    for kind in (protocol.PUNCH_PING, protocol.PUNCH_PONG):
        pkt = protocol.encode_punch(kind, PUB_A, nonce, b"secret")
        assert len(pkt) == 69
        msg = protocol.parse_punch(pkt, _lookup_known)
        assert msg == {"kind": kind, "sender": PUB_A, "nonce": nonce}

    pkt = protocol.encode_punch(protocol.PUNCH_PING, PUB_A, nonce, b"secret")
    bad = bytearray(pkt)
    bad[-1] ^= 1                          # tamper the tag
    with pytest.raises(protocol.PunchAuthError) as e:
        protocol.parse_punch(bytes(bad), _lookup_known)
    assert e.value.reason == "bad_tag"

    bad2 = bytearray(pkt)
    bad2[4] = 0x7F                        # unknown message kind
    with pytest.raises(protocol.PunchAuthError) as e:
        protocol.parse_punch(bytes(bad2), _lookup_known)
    assert e.value.reason == "unknown_type"

    with pytest.raises(protocol.PunchAuthError) as e:
        protocol.parse_punch(pkt[:-1], _lookup_known)   # truncated
    assert e.value.reason == "short"

    with pytest.raises(protocol.PunchAuthError) as e:  # unknown sender
        protocol.parse_punch(pkt, lambda _s: None)
    assert e.value.reason == "unknown_peer"

    with pytest.raises(protocol.PunchAuthError) as e:
        protocol.parse_punch(b"junkjunk" + pkt[8:], _lookup_known)
    assert e.value.reason == "bad_magic"

    with pytest.raises(protocol.PunchAuthError):
        protocol.encode_punch("PING", PUB_A, nonce, b"secret")  # not a type


# ------------------------------------------------------------------- spray

def test_spray_is_rate_limited_and_bounded():
    sock = FakeSock()
    p = _puncher(sock=sock, rate=10.0, budget=128)
    n = p.spray(range(49152, 49202))       # 50 candidate ports
    assert n == 50 == len(sock.sent)
    # pacing: 50 probes at 10 pps span >= (50-1)/10 = 4.9 s of clock
    assert s_clock.t == pytest.approx(4.9, abs=1e-9)
    sent_ports = [addr[1] for _pkt, addr in sock.sent]
    assert sent_ports == list(range(49152, 49202))
    # every probe authenticates as our PING under the real pair secret
    secret = protocol.punch_secret(PRIV_A, PUB_B)
    for pkt, _addr in sock.sent:
        msg = protocol.parse_punch(pkt, lambda s: secret if base64.b64encode(s).decode() == PUB_A else None)
        assert msg["kind"] == protocol.PUNCH_PING


def test_spray_respects_packet_budget():
    sock = FakeSock()
    p = _puncher(sock=sock, rate=1000.0, budget=64)
    assert p.spray(range(49152, 49352)) == 64      # 200 ports, 64-packet cap
    assert len(sock.sent) == 64
    assert p.spray(range(49152, 49162), budget=5) == 5   # per-call, capped
    assert p.spray([], budget=10) == 0


def test_reflection_creates_reply_and_hits_record():
    # B listens; A probes.
    a_sock, b_sock = FakeSock(), FakeSock()
    a = _puncher(sock=a_sock)
    b = client_punch.Puncher(PRIV_B, PUB_B, PUB_A, "198.51.100.9",
                             sock=b_sock, clock=FakeClock().clock,
                             sleep=lambda _s: None)
    a.spray([50001])
    ping, src = a_sock.sent[0]

    pong = b.handle(ping, src)             # reflection: victim side replies
    assert pong is not None
    assert b_sock.sent == [(pong, src)]
    ab_secret = protocol.punch_secret(PRIV_A, PUB_B)
    msg = protocol.parse_punch(pong, lambda s: ab_secret if base64.b64encode(s).decode() == PUB_B else None)
    assert msg["kind"] == protocol.PUNCH_PONG
    assert msg["nonce"] == protocol.parse_punch(ping, lambda _s: ab_secret)["nonce"]

    assert a.handle(pong, src) is None     # A records the hit, no reply
    assert a.hits == {(src[0], src[1])}
    assert a.stats["rx_pong"] == 1


def test_punch_socket_rejects_unauthenticated_everything():
    sock = FakeSock()
    p = _puncher(sock=sock)
    nonce = bytes(16)
    cases = [
        b"garbage" * 9,                                   # junk
        protocol.encode_punch(protocol.PUNCH_PING, PUB_X, nonce,
                              protocol.punch_secret(PRIV_X, PUB_A)),  # wrong peer
        protocol.encode_punch(protocol.PUNCH_PING, PUB_A, nonce,
                              b"wrong-secret"),           # bad tag
        protocol.encode_punch(protocol.PUNCH_PING, PUB_A, nonce,
                              protocol.punch_secret(PRIV_A, PUB_B))[:-1],  # short
    ]
    before = len(sock.sent)
    for pkt in cases:
        assert p.handle(pkt, ("203.0.113.9", 40000)) is None
    assert len(sock.sent) == before        # answered NOTHING
    assert p.stats["rejected"] == len(cases)
    assert p.stats["sent"] == 0 and p.hits == set()


def test_listen_once_timeout_path_is_quiet():
    sock = FakeSock()
    p = _puncher(sock=sock)
    assert p.listen_once(0.01) is None     # empty rx -> socket.timeout
    assert p.stats["rejected"] == 0


# --------------------------------------------------------------- variance

def test_mapping_variance_classes():
    stable = nc.mapping_variance(["1.2.3.4:5000", "1.2.3.4:5000",
                                  "1.2.3.4:5000"])
    assert stable["kind"] == nc.VARIANCE_STABLE
    assert stable["spray_viable"] is False
    assert stable["candidate_budget"] is None

    varying = nc.mapping_variance(["1.2.3.4:5000", "1.2.3.4:5100",
                                   "1.2.3.4:5200"])
    assert varying["kind"] == nc.VARIANCE_EIM_VARYING
    assert varying["spray_viable"] is True
    assert varying["port_span"] == 201
    from client_path import birthday_budget
    assert varying["candidate_budget"] == max(3, min(512, birthday_budget(201, 0.9)))
    assert varying["candidate_budget"] <= 512

    # AC4 pin: symmetric (address itself moves) => spray NOT viable,
    # NO candidate budget => ctx stays [observed_endpoint] => relay.
    symm = nc.mapping_variance(["1.2.3.4:5000", "5.6.7.8:5001"])
    assert symm["kind"] == nc.VARIANCE_ENDPOINT_DEPENDENT
    assert symm["spray_viable"] is False
    assert symm["candidate_budget"] is None

    for short in ([], ["1.2.3.4:5000"], None, ["junk", "1.2.3.4:notaport"]):
        assert nc.mapping_variance(short)["kind"] == nc.VARIANCE_INSUFFICIENT


# ------------------------------------------------------------ ctx seam

def _peer_payload(**over):
    p = {"name": "peer-b", "pubkey": PUB_B, "nat_type": "eim",
         "endpoint": "203.0.113.5:51820",
         "observed_endpoint": "198.51.100.9:50000"}
    p.update(over)
    return p


def test_peer_contexts_observed_candidates_fallback():
    pm = client_path.PathManager(runner=lambda argv: (1, ""))
    ctx = pm.peer_contexts([_peer_payload()], my_nat="eim")[0]
    # wire-compat: absent observed_candidates => exactly [observed_endpoint]
    assert ctx["observed_candidates"] == ["198.51.100.9:50000"]
    pm.sync([ctx])
    assert pm.observed_candidates() == {"peer-b": ["198.51.100.9:50000"]}


def test_peer_contexts_observed_candidates_from_control_plane():
    cands = ["198.51.100.9:50000", "198.51.100.9:50777"]
    pm = client_path.PathManager(runner=lambda argv: (1, ""))
    ctx = pm.peer_contexts([_peer_payload(observed_candidates=cands)],
                           my_nat="eim")[0]
    assert ctx["observed_candidates"] == cands
    pm.sync([ctx])
    assert pm.observed_candidates() == {"peer-b": cands}
    # a candidate SET never becomes a second ladder rung on its own:
    # the ladder still has exactly the one DIRECT_WAN endpoint (D8b wires
    # the spray; AC4: no false-direct rung here). R10: the second rung is
    # the honest PUBLIC_DIRECT (the directory endpoint), not a fake relay.
    snap = pm.state_snapshot()["peer-b"]
    assert snap["ladder"] == [client_path.DIRECT_WAN,
                              client_path.PUBLIC_DIRECT]
