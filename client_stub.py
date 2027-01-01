"""Device-local stub surface: the reserved Quad100 address (P4, t_d5c2e80d).

Vendor pattern (R3 §6 decision 1): every node serves the stub resolver and
the per-device settings UI on ``shared.STUB_ADDRESS`` (100.64.0.100), an
address inside the tailnet's own CGNAT block that the allocator register
(ADR-0014, S6b) guarantees is never handed out to a device.

How it stays device-local
-------------------------
The address is placed as ``/32`` on LOOPBACK, never on the mesh
interface. ``ip addr add ... dev lo`` installs an entry in the kernel
LOCAL routing table, which is consulted before main — so even while
main routes 100.64.0.0/24 out via wg0 (peer AllowedIPs), every locally
generated packet for 100.64.0.100 terminates on this host. Nothing ever
egresses wg0 for it, and `dig @100.64.0.100 name` has a stable target on
every device.

This module NEVER programs routes: there is deliberately no
``ip route``/``ip rule`` call anywhere here, and ``place()`` refuses any
interface other than loopback. Off-host routing of the reserved block
belongs to peer AllowedIPs only — and the stub address is excluded from
every peer view by the allocator register, so no node ever learns a
route to another node's stub (a peer cannot reach it: its own local
route absorbs the attempt on ITS lo first).

Userspace-networking modes are UNSUPPORTED (documented): this surface
requires the kernel data plane and iproute2. When ``ip`` is missing or
the placement is refused, callers must degrade to the loopback-only stub
— never claim the reserved address works.
"""

import json
import logging
import os
import shutil

import shared

logger = logging.getLogger("shomescale-stub")

# Recorded placement (so clean removes ONLY what we ourselves placed).
STUB_STATE = "/var/lib/shomescale/stub_address.json"

# Placement target — loopback ONLY, by construction.
STUB_INTERFACE = "lo"


def default_runner(argv):
    """Run an iproute2 command; returns (rc, stdout+stderr).

    Deliberately narrow: this module only ever shells out to ``ip`` for
    address placement on loopback. Tests inject their own runner (P3
    fake-world pattern) and assert the exact command sequence. The
    shared facade bounds every call (R11-Q1): a hung ``ip`` returns
    (124, msg) instead of wedging the apply loop.
    """
    return shared.tool_runner(argv, timeout=shared.TOOL_TIMEOUT_DEFAULT,
                              stderr="always")


def _load_state(path=None):
    try:
        with open(path or STUB_STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _save_state(info, path=None):
    path = path or STUB_STATE
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shared.write_private_json(path, info)
        return True
    except OSError as e:
        logger.warning("stub state not persisted (%s): %s", path, e)
        return False


def _clear_state(path=None):
    try:
        os.remove(path or STUB_STATE)
        return True
    except OSError:
        return False


def is_placed(addr=None, runner=None):
    """True if the stub address is a local address on this host."""
    addr = addr or shared.STUB_ADDRESS
    runner = runner or default_runner
    if not shutil.which("ip"):
        return False
    rc, out = runner(["ip", "-o", "addr", "show", "dev", STUB_INTERFACE])
    return rc == 0 and ("%s " % addr in out or "%s/" % addr in out)


def place(addr=None, runner=None, state_path=None):
    """Place the reserved stub address /32 on loopback (idempotent).

    Returns {ok, reason?}. NEVER raises. Refuses:
      * any address other than the reserved register entry,
      * any interface other than loopback (this is device-local surface),
      * hosts without iproute2 (caller degrades to loopback-only stub).
    """
    addr = addr or shared.STUB_ADDRESS
    runner = runner or default_runner
    if addr not in shared.RESERVED_MESH_IPS:
        return {"ok": False,
                "reason": "%s is not a reserved device-local address" % addr}
    if not shutil.which("ip"):
        return {"ok": False, "reason": "iproute2 not available (unsupported "
                                       "in userspace-networking mode)"}
    if is_placed(addr, runner=runner):
        _save_state({"addr": addr, "interface": STUB_INTERFACE,
                     "placed_by": "shomescale"}, state_path)
        return {"ok": True, "already": True}
    rc, out = runner(["ip", "addr", "add", "%s/32" % addr,
                      "dev", STUB_INTERFACE])
    if rc != 0 and "File exists" not in out:
        logger.warning("stub address placement failed (rc=%d): %s", rc, out)
        return {"ok": False, "reason": out.strip() or "ip addr add failed"}
    _save_state({"addr": addr, "interface": STUB_INTERFACE,
                 "placed_by": "shomescale"}, state_path)
    logger.info("Stub address %s/32 placed on %s (device-local)",
                addr, STUB_INTERFACE)
    return {"ok": True}


def remove(addr=None, runner=None, state_path=None):
    """Remove the stub address from loopback IFF we recorded placing it.

    Idempotent; never touches an address another process placed (P3
    ownership discipline: we undo only our own mutations).
    """
    addr = addr or shared.STUB_ADDRESS
    runner = runner or default_runner
    state = _load_state(state_path)
    if not state or state.get("placed_by") != "shomescale":
        return {"ok": True, "removed": False,
                "reason": "not placed by shomescale; leaving as found"}
    if not is_placed(addr, runner=runner):
        _clear_state(state_path)
        return {"ok": True, "removed": False, "reason": "already gone"}
    rc, out = runner(["ip", "addr", "del", "%s/32" % addr,
                      "dev", STUB_INTERFACE])
    gone = rc != 0 and ("Cannot assign" in out or "not found" in out)
    if rc != 0 and not gone:
        # Real failure: the /32 is still ours. Clearing state here would
        # make every later remove answer "not placed by shomescale" and
        # strand the address (R8-P2F). Keep the claim so a retry works.
        logger.warning("stub address removal failed (rc=%d): %s", rc, out)
        return {"ok": False, "removed": False, "reason": out.strip()}
    _clear_state(state_path)
    logger.info("Stub address %s removed from %s", addr, STUB_INTERFACE)
    return {"ok": True, "removed": True}


def stub_listen_addresses(addr=None, runner=None):
    """Canonical bind set for the stub resolver + settings UI:
    loopback first, reserved address only when actually placed."""
    hosts = ["127.0.0.1"]
    if is_placed(addr, runner=runner):
        hosts.append(addr or shared.STUB_ADDRESS)
    return hosts
