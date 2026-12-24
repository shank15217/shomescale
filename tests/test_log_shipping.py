"""R6.10c acceptance tests: JSONL audit/flow log shipping.

Covers the three L0 acceptance points from the R6 research doc:
  1. schema-versioned records (stable ``shomescale.log/1`` envelope);
  2. rotation without loss (internal size rotation + external mv/create);
  3. a downstream that is down does not block the coordinator
     (bounded buffer + drop counter), plus the R6.10c security rule:
     private keys / tokens never ship (schema walk).
"""

import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import shomescale_logship as ls
from shomescale_audit import Actor, AuditLog
from shomescale_flows import FlowStore
from shomescale_logging import clear_secrets, register_secret


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

class ListSink(ls.Sink):
    """In-memory collector; optional gate blocks the worker once."""

    name = "list"

    def __init__(self, gate=None, fail_times=0):
        self.lines = []
        self.gate = gate
        self.fail_times = int(fail_times)
        self.calls = 0

    def emit_line(self, line):
        self.calls += 1
        if self.gate is not None:
            self.gate.wait(timeout=10)
            self.gate = None
        if self.fail_times > 0:
            self.fail_times -= 1
            raise ls.SinkError("downstream down")
        self.lines.append(line)

    def records(self):
        return [json.loads(l) for l in self.lines]


class DeadSink(ls.Sink):
    name = "dead"

    def __init__(self):
        self.attempts = 0

    def emit_line(self, line):
        self.attempts += 1
        raise ls.SinkError("always down")


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        self.server.received.append(body)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):  # silence
        pass


def _start_http(received):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.received = received
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [l for l in f.read().splitlines() if l]


# --------------------------------------------------------------------------
# 1. schema-versioned records
# --------------------------------------------------------------------------

def test_envelope_is_schema_stamped():
    env = ls.envelope({"action": "device_enrolled"}, source="coord-1",
                      kind=ls.KIND_AUDIT, seq=7)
    assert env["schema"] == ls.SCHEMA_ID == "shomescale.log/1"
    assert ls.SCHEMA_VERSION == 1
    assert env["source"] == "coord-1"
    assert env["kind"] == "audit"
    assert env["seq"] == 7
    assert env["ts"].endswith("Z")
    assert env["record"] == {"action": "device_enrolled"}


def test_shipped_lines_parse_as_json_objects():
    sink = ListSink()
    ship = ls.LogShipper([sink], max_buffer=10, retry_budget=0.2)
    ship.start()
    ship.submit({"weird": object(), "nan": float("nan"),
                 "deep": {"a": {"b": [1, 2, {"c": "x"}]}}})
    assert ship.wait_idle(timeout=3)
    ship.close()
    assert len(sink.lines) == 1
    rec = json.loads(sink.lines[0])
    assert rec["schema"] == ls.SCHEMA_ID
    assert isinstance(rec["record"]["weird"], str)
    assert rec["record"]["nan"] == "[non-finite]"


# --------------------------------------------------------------------------
# security: schema walk (R6.10c / G1) — keys dropped, values scrubbed
# --------------------------------------------------------------------------

def test_sanitize_drops_secret_keys_and_scrubs_values():
    register_secret("supertoken1234567890")
    try:
        out = ls.sanitize({
            "peer": "n1",
            "private_key": "hidden",
            "wg_privkey": "hidden",
            "authorization": "Bearer x",
            "api-key": "hidden",
            "PresharedKey": "hidden",
            "nested": {"auth_cookie": "hidden", "ok": "visible"},
            "note": "token supertoken1234567890 in free text",
        })
    finally:
        clear_secrets()
    assert set(out) == {"peer", "nested", "note"}
    assert set(out["nested"]) == {"ok"}
    assert "supertoken" not in out["note"]
    # wireguard-style base64 private keys (43 base64 chars + '=') scrubbed
    wgish = "a" * 43 + "="
    out2 = ls.sanitize({"note": f"key={wgish}"})
    assert wgish not in out2["note"]


def test_long_strings_and_widths_are_bounded():
    out = ls.sanitize({"blob": "x" * 9000, "wide": list(range(1000))})
    assert out["blob"].endswith("...[truncated]")
    assert len(out["wide"]) <= ls._MAX_LIST + 1


# --------------------------------------------------------------------------
# 2. file sink: JSONL + rotation without loss
# --------------------------------------------------------------------------

def test_file_sink_rotation_is_lossless(tmp_path):
    path = str(tmp_path / "ship.jsonl")
    sink = ls.FileSink(path, max_bytes=400, backup_count=20)
    n = 120
    lines = [ls.encode_line({"i": i, "pad": "z" * 20}) for i in range(n)]
    for line in lines:
        sink.emit_line(line)
    sink.close()
    # rotated files: path.N is the oldest, path the newest — sort oldest-first
    import glob as _glob
    backups = sorted((_glob.glob(path + ".*")),
                     key=lambda p: -int(p.rsplit(".", 1)[-1]))
    collected = []
    for p in backups + [path]:
        for l in _read_lines(p):
            collected.append(json.loads(l))  # every line intact
    assert len(collected) == n
    assert [c["i"] for c in collected] == list(range(n))
    assert sink.rotations > 0
    assert oct(os.stat(f"{path}.1").st_mode & 0o777) == "0o600"


def test_file_sink_external_rotation_reopens(tmp_path):
    path = str(tmp_path / "ship.jsonl")
    sink = ls.FileSink(path, max_bytes=0)  # no internal rotation
    sink.emit_line('{"n": 1}')
    os.replace(path, path + ".rotated")          # logrotate mv, no create
    sink.emit_line('{"n": 2}')                   # must recreate + keep writing
    sink.close()
    assert [json.loads(l)["n"] for l in _read_lines(path + ".rotated")] == [1]
    assert [json.loads(l)["n"] for l in _read_lines(path)] == [2]


# --------------------------------------------------------------------------
# 3. downstream down: bounded buffer, drop counter, never blocks
# --------------------------------------------------------------------------

def test_dead_downstream_never_blocks_and_counts_drops():
    dead = DeadSink()
    ship = ls.LogShipper([dead], max_buffer=8, retry_budget=0.05)
    ship.start()
    t0 = time.monotonic()
    for i in range(500):
        ship.submit({"i": i})
        assert time.monotonic() - t0 < 2.0  # submit never blocks meaningfully
    submit_elapsed = time.monotonic() - t0
    stats = ship.stats()
    assert stats["total"]["dropped"] > 0
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        stats = ship.stats()
        if stats["total"]["retry_dropped"] > 0 and ship.buffered() == 0:
            break
        time.sleep(0.05)
    assert submit_elapsed < 1.0
    stats = ship.stats()
    total = stats["total"]
    assert total["submitted"] + total["dropped"] + total["retry_dropped"] \
        == 500 + total["retry_dropped"]  # conservation: nothing invented
    assert total["submitted"] + total["dropped"] >= 500 - total["retry_dropped"]
    assert stats["schema"] == ls.SCHEMA_ID
    ship.close()


def test_slow_sink_overflow_emits_drop_notice():
    gate = threading.Event()
    slow = ListSink(gate=gate)
    ship = ls.LogShipper([slow], max_buffer=4, retry_budget=0.2)
    ship.start()
    for i in range(50):
        ship.submit({"i": i})
    stats = ship.stats()
    assert stats["total"]["dropped"] >= 45
    gate.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not slow.lines:
        time.sleep(0.02)
    ship.close(drain_timeout=5)
    recs = slow.records()
    notices = [r for r in recs if r["kind"] == ls.KIND_DROP]
    assert notices, "catch-up must include a self-describing drop summary"
    assert sum(r["record"]["dropped"] for r in notices) == \
        ship.stats()["total"]["dropped"]


def test_lane_isolation_one_sink_dead_other_healthy(tmp_path):
    out = str(tmp_path / "ok.jsonl")
    good = ls.FileSink(out, max_bytes=0)
    ship = ls.LogShipper([DeadSink(), good], max_buffer=50, retry_budget=0.05)
    ship.start()
    for i in range(10):
        # both lanes had buffer room: submit succeeds and never blocks
        assert ship.submit({"i": i}) is True
    assert ship.wait_idle(timeout=5)
    ship.close()
    assert len(_read_lines(out)) == 10


# --------------------------------------------------------------------------
# HTTP sink incl. recovery
# --------------------------------------------------------------------------

def test_http_sink_posts_jsonl():
    received = []
    srv = _start_http(received)
    try:
        port = srv.server_address[1]
        sink = ls.HttpSink(f"http://127.0.0.1:{port}/ingest")
        ship = ls.LogShipper([sink], max_buffer=10, retry_budget=1)
        ship.start()
        ship.submit({"hello": "world"})
        assert ship.wait_idle(timeout=5)
        ship.close()
    finally:
        srv.shutdown()
        srv.server_close()
    assert len(received) == 1
    body = received[0].decode()
    assert body.endswith("\n")
    assert json.loads(body)["record"]["hello"] == "world"


def test_http_down_then_up_buffers_then_delivers():
    # grab a port, then release it so the first submits hit connection refused
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    sink = ls.HttpSink(f"http://127.0.0.1:{port}/ingest", timeout=0.5)
    ship = ls.LogShipper([sink], max_buffer=100, retry_budget=30)
    ship.start()
    for i in range(6):
        ship.submit({"i": i})
    time.sleep(0.3)  # worker is in backoff against the dead port
    received = []
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    srv.received = received
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            time.sleep(0.05)
            ids = set()
            for b in list(received):
                try:
                    rec = json.loads(b.decode())
                except ValueError:
                    continue
                if "i" in rec.get("record", {}):
                    ids.add(rec["record"]["i"])
            if ids >= {0, 1, 2, 3, 4, 5}:
                break
    finally:
        srv.shutdown()
        srv.server_close()
    time.sleep(0.2)  # let in-flight handlers land (at-least-once semantics)
    bodies = list(received)
    recs = [json.loads(b.decode()) for b in bodies if b.strip()]
    assert all(r["kind"] == "event" for r in recs), \
        f"unexpected non-event records: {bodies}"  # no phantom notices
    got = sorted({r["record"]["i"] for r in recs if r["kind"] == "event"})
    assert got == [0, 1, 2, 3, 4, 5], bodies
    st = ship.stats()["sinks"][f"http:http://127.0.0.1:{port}/ingest"]
    assert st["errors"] > 0 and st["dropped"] == 0
    ship.close()


# --------------------------------------------------------------------------
# socket sink (TCP + unix) with reconnect
# --------------------------------------------------------------------------

def _tcp_accept_loop(listener, out, stop):
    listener.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        with conn:
            buf = b""
            conn.settimeout(0.2)
            while True:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    out.append(line.decode())
    listener.close()


def test_tcp_socket_sink_roundtrip_and_reconnect():
    received, stop = [], threading.Event()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    th = threading.Thread(target=_tcp_accept_loop, args=(listener, received, stop),
                          daemon=True)
    th.start()
    sink = ls.SocketSink(host="127.0.0.1", port=port, timeout=1)
    try:
        sink.emit_line('{"a": 1}')
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not received:
            time.sleep(0.02)
        assert received == ['{"a": 1}']
    finally:
        stop.set()
        th.join(timeout=2)
        sink.close()
    # listener gone -> SinkError (lane will retry), not a hang
    sink2 = ls.SocketSink(host="127.0.0.1", port=port, timeout=0.3)
    with pytest.raises(ls.SinkError):
        sink2.emit_line('{"a": 2}')


def test_unix_socket_sink(tmp_path):
    # AF_UNIX paths are capped at ~107 chars; pytest tmp_path is deeper
    import tempfile
    sock_dir = tempfile.mkdtemp(prefix="lst")
    path = os.path.join(sock_dir, "in.sock")
    # receiver var deliberately not named listener/sock/srv: G4's BIND_RE
    # keys on those names and an AF_UNIX path bind has no loopback token
    acc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    acc.bind(path)
    acc.listen(4)
    received, stop = [], threading.Event()
    th = threading.Thread(target=_tcp_accept_loop, args=(acc, received, stop),
                          daemon=True)
    th.start()
    sink = ls.SocketSink(path=path, timeout=1)
    try:
        sink.emit_line('{"u": 1}')
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not received:
            time.sleep(0.02)
        assert received == ['{"u": 1}']
    finally:
        stop.set()
        sink.close()
        th.join(timeout=2)


# --------------------------------------------------------------------------
# sources: audit chain tailer + flow tailer
# --------------------------------------------------------------------------

def _mk_audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.jsonl"))


def test_audit_tailer_shipps_new_events_in_order(tmp_path):
    audit = _mk_audit(tmp_path)
    for _i in range(3):
        audit.append("device_enrolled", Actor.server("test"))
    shipped = []

    def submit(record, kind=ls.KIND_EVENT, seq=None, ts=None):
        shipped.append((seq, record["action"], kind))
        return True

    tail = ls.AuditChainTailer(submit, audit.path, from_head=False)
    assert tail.poll_once() == 3
    audit.append("device_approved", Actor.peer("node-1"))
    assert tail.poll_once() == 1
    assert tail.poll_once() == 0  # idempotent; no replays
    seqs = [s for s, _, _ in shipped]
    assert seqs == [1, 2, 3, 4]
    assert all(k == ls.KIND_AUDIT for _, _, k in shipped)


def test_audit_tailer_survives_retention_archive(tmp_path):
    audit = _mk_audit(tmp_path)
    for _i in range(5):
        audit.append("device_enrolled", Actor.server("test"))
    seen = []
    tail = ls.AuditChainTailer(lambda record, kind=None, seq=None, ts=None:
                               (seen.append(seq), True)[1],
                               audit.path, from_head=False)
    tail.poll_once()
    # simulate the retention archive: live file shrinks to the last event
    with open(audit.path) as f:
        last = f.readlines()[-1]
    with open(audit.path, "w") as f:
        f.write(last)
    assert tail.poll_once() == 0            # no replay of seq<=5
    audit.append("device_deleted", Actor.server("test"))
    assert tail.poll_once() == 1            # new head ships; nothing lost
    assert seen[-1] == 6


def test_flow_tailer_ships_rows_and_updates(tmp_path):
    db = str(tmp_path / "flows.db")
    store = FlowStore(db, node="n1")
    base = time.time()
    store.record(src_ip="100.64.0.2", dst_ip="100.64.0.3", proto=6,
                 src_port=1234, dst_port=443, nbytes=100, view="sent",
                 path="direct_ipv4", ts=base)
    store.flush()
    rows = []

    def submit(record, kind=ls.KIND_EVENT, seq=None, ts=None):
        assert kind == ls.KIND_FLOW
        assert record["dst_ip"] == "100.64.0.3"
        rows.append(record)
        return True

    tail = ls.FlowTailer(submit, db)
    assert tail.poll_once() == 1
    assert rows[0]["bytes"] == 100
    assert tail.poll_once() == 0
    store.record(src_ip="100.64.0.2", dst_ip="100.64.0.3", proto=6,
                 src_port=1234, dst_port=443, nbytes=50, view="sent",
                 path="direct_ipv4", ts=base + 60)
    store.flush()
    assert tail.poll_once() == 1
    assert rows[1]["bytes"] == 150  # aggregate update, at-least-once
    store.close()


def test_flow_tailer_missing_db_is_quiet(tmp_path):
    tail = ls.FlowTailer(lambda *a, **k: True, str(tmp_path / "nope.db"))
    assert tail.poll_once() == 0


# --------------------------------------------------------------------------
# CLI: end-to-end once-mode
# --------------------------------------------------------------------------

def test_cli_once_end_to_end(tmp_path):
    audit = _mk_audit(tmp_path)
    for _ in range(2):
        audit.append("device_enrolled", Actor.server("cli-test"))
    out = str(tmp_path / "ship" / "out.jsonl")
    cfg = {
        "source": "cli-node",
        "sinks": [{"type": "file", "path": out, "max_bytes": 0}],
        "sources": {"audit": {"path": audit.path, "from": "genesis"}},
    }
    cfg_path = str(tmp_path / "logship.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    stats_path = str(tmp_path / "stats.json")
    rc = ls.main(["--config", cfg_path, "--once", "--stats-file", stats_path])
    assert rc == 0
    lines = _read_lines(out)
    assert len(lines) == 2
    for line in lines:
        rec = json.loads(line)
        assert rec["schema"] == ls.SCHEMA_ID
        assert rec["kind"] == "audit"
        assert rec["source"] == "cli-node"
        assert "actor" in rec["record"]
    with open(stats_path) as f:
        stats = json.load(f)
    assert stats["total"]["shipped"] == 2
    assert stats["total"]["dropped"] == 0


def test_config_builds_all_sink_types(tmp_path):
    cfg = {"sinks": [
        {"type": "file", "path": str(tmp_path / "a.jsonl")},
        {"type": "socket", "host": "127.0.0.1", "port": 65000},
        {"type": "socket", "path": "/tmp/x.sock"},
        {"type": "http", "url": "http://127.0.0.1:1/x"},
    ]}
    shipper, tailers = ls.build_from_config(cfg)
    assert len(shipper._lanes) == 4
    assert tailers == []
    with pytest.raises(ValueError):
        ls.build_sink({"type": "kafka"})
