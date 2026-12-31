"""P4 (t_d5c2e80d): client_stub — device-local reserved address.

Fake-runner world (P3 convention): every iproute2 command is recorded,
never executed. The suite pins the STRUCTURAL guarantees:
  * placement is exactly `ip addr add <reserved>/32 dev lo` — this
    module contains no route/rule programming at all (asserted over the
    recorded argv);
  * nothing but reserved register entries can ever be placed, and only
    on loopback;
  * ownership: clean removes only what WE recorded placing;
  * degradation: no iproute2 -> explicit refusal (userspace-networking
    mode), never a half-claim.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import client_stub


class Recorder:
    """Fake iproute2: records argv, scripted answers per subcommand."""

    def __init__(self, placed=False, fail_add=False, fail_del=False,
                 del_gone=False):
        self.argv = []
        self.placed = placed
        self.fail_add = fail_add
        self.fail_del = fail_del
        self.del_gone = del_gone

    def __call__(self, argv):
        self.argv.append(list(argv))
        if argv[:3] == ["ip", "-o", "addr"]:
            out = ("2: lo    inet %s/32 scope global lo" % shared.STUB_ADDRESS
                   if self.placed else
                   "1: lo    inet 127.0.0.1/8 scope global lo")
            return 0, out
        if argv[:2] == ["ip", "addr"] and argv[2] == "add":
            if self.fail_add:
                return 2, "RTNETLINK answers: Operation not permitted"
            self.placed = True
            return 0, ""
        if argv[:2] == ["ip", "addr"] and argv[2] == "del":
            if self.fail_del:
                return 2, "RTNETLINK answers: Operation not permitted"
            if self.del_gone:
                return 2, "RTNETLINK answers: Cannot assign requested address"
            self.placed = False
            return 0, ""
        raise AssertionError("client_stub issued unexpected command: %r"
                             % argv)


@pytest.fixture
def state(tmp_path, monkeypatch):
    path = str(tmp_path / "stub.json")
    monkeypatch.setattr(client_stub, "STUB_STATE", path)
    return path


def test_place_emits_only_loopback_addr_add(state):
    r = Recorder()
    assert client_stub.place(runner=r, state_path=state)["ok"]
    # is_placed probe + the add, nothing else. NO route/rule commands.
    add = ["ip", "addr", "add", "%s/32" % shared.STUB_ADDRESS,
           "dev", "lo"]
    assert add in r.argv
    assert all("route" not in a and "rule" not in a for a in r.argv)
    assert json.load(open(state))["placed_by"] == "shomescale"


def test_place_refuses_non_reserved_address(state):
    r = Recorder()
    st = client_stub.place(addr="100.64.0.77", runner=r, state_path=state)
    assert not st["ok"] and "not a reserved" in st["reason"]
    assert r.argv == [], "refusal must issue zero commands"


def test_place_idempotent_no_second_add(state):
    r = Recorder()
    assert client_stub.place(runner=r, state_path=state)["ok"]
    r.argv.clear()
    st = client_stub.place(runner=r, state_path=state)
    assert st["ok"] and st.get("already")
    assert not any(a[:3] == ["ip", "addr", "add"] for a in r.argv)


def test_place_refused_without_iproute2(state, monkeypatch):
    # Userspace-networking / container world: explicit refusal, and the
    # caller (client_dns / daemon) degrades to loopback-only stub.
    monkeypatch.setattr(client_stub.shutil, "which", lambda name: None)
    st = client_stub.place(state_path=state)
    assert not st["ok"] and "unsupported" in st["reason"]
    assert not os.path.exists(state)


def test_place_failure_records_nothing(state):
    r = Recorder(fail_add=True)
    st = client_stub.place(runner=r, state_path=state)
    assert not st["ok"] and "not permitted" in st["reason"]
    assert not os.path.exists(state), "failed placement must not claim " \
                                      "ownership"


def test_remove_only_undoes_our_own_placement(state):
    r = Recorder()
    # Nothing recorded: leave the address exactly as found.
    st = client_stub.remove(runner=r, state_path=state)
    assert st["ok"] and not st["removed"]
    assert not any(a[:3] == ["ip", "addr", "del"] for a in r.argv)
    # After a real place: removal happens and state is cleared.
    client_stub.place(runner=r, state_path=state)
    r.argv.clear()
    st = client_stub.remove(runner=r, state_path=state)
    assert st["ok"] and st["removed"]
    assert ["ip", "addr", "del", "%s/32" % shared.STUB_ADDRESS,
            "dev", "lo"] in r.argv
    assert not os.path.exists(state)


def test_remove_failure_keeps_ownership_for_retry(state):
    # R8-P2F: a failing `ip addr del` must NOT burn the ownership claim.
    # The /32 is still on lo; if state vanished here, the retry would
    # answer "not placed by shomescale" and strand the address forever.
    r = Recorder()
    client_stub.place(runner=r, state_path=state)
    r.argv.clear()
    r.fail_del = True
    st = client_stub.remove(runner=r, state_path=state)
    assert not st["ok"] and not st["removed"]
    assert os.path.exists(state), "failed removal must keep ownership"
    assert r.placed, "address is still on the interface"
    # Transient failure clears: the retry sees our state and succeeds.
    r.fail_del = False
    st = client_stub.remove(runner=r, state_path=state)
    assert st["ok"] and st["removed"]
    assert not os.path.exists(state)
    assert not r.placed


def test_remove_known_gone_error_clears_state(state):
    # `ip addr del` on an already-absent address answers rc!=0 with
    # "Cannot assign requested address": that IS our removal landing.
    r = Recorder()
    client_stub.place(runner=r, state_path=state)
    r.del_gone = True
    st = client_stub.remove(runner=r, state_path=state)
    assert st["ok"] and st["removed"]
    assert not os.path.exists(state)


def test_listen_addresses_follow_placement(state):
    r_off = Recorder(placed=False)
    assert client_stub.stub_listen_addresses(runner=r_off) == ["127.0.0.1"]
    r_on = Recorder(placed=True)
    assert client_stub.stub_listen_addresses(runner=r_on) == \
        ["127.0.0.1", shared.STUB_ADDRESS]


def test_module_contains_no_route_programming():
    """Structural gate for 'never programmed as a route off-host':
    the placement module may only ever shell out to `ip ... addr`."""
    src = open(client_stub.__file__).read()
    assert '"route"' not in src and '"rule"' not in src
