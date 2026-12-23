"""F2: fake DNS world.

* Two in-process dnspython UDP stub resolvers on 127.0.0.1 ephemeral ports
  (upstream-A / upstream-B) serving tiny in-memory zones.
* A decoy "dnsmasq": a long-lived process launched with argv[0] ==
  "dnsmasq" (argv[0] spoof via Popen(args=[...], executable=...)),
  whose PID must survive client start/stop assertions. Never the real
  dnsmasq binary; binds nothing.
"""

import shutil
import socket
import subprocess
import threading
import time

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

LOOPBACK = "127.0.0.1"


def _with_rcode(msg, rcode):
    """Serialize `msg` and force header rcode bits (wire-level truth)."""
    w = bytearray(msg.to_wire())
    w[2] |= 0x80                      # ensure QR
    w[3] = (w[3] & 0xF0) | (int(rcode) & 0x0F)
    return bytes(w)


class FakeUpstream(threading.Thread):
    """Minimal authoritative-ish UDP DNS stub answering from `zone`.

    zone: {"node.mesh.test": {"A": "10.80.0.5", "AAAA": "fd60::5"}}
    Unknown names -> NXDOMAIN. TCP_NOTIMP not attempted; UDP only.
    """

    def __init__(self, zone, name="fake-upstream"):
        super().__init__(daemon=True, name=name)
        self.zone = zone
        self.name_label = name
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LOOPBACK, 0))  # ephemeral, loopback ONLY
        self.port = self.sock.getsockname()[1]
        self.requests = []  # list of dns.message.Message received
        self.stop_evt = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                q = dns.message.from_wire(data)
            except Exception:
                continue
            self.requests.append(q)
            try:
                resp = self._respond(q)
                payload = resp if isinstance(resp, bytes) else resp.to_wire()
                self.sock.sendto(payload, addr)
            except Exception:
                pass

    def _respond(self, q):
        resp = dns.message.make_response(q)
        if not q.question:
            return _with_rcode(resp, dns.rcode.FORMERR)
        qname, rdtype = q.question[0].name, q.question[0].rdtype
        key = str(qname).rstrip(".")
        rec = self.zone.get(key)
        want = dns.rdatatype.to_text(rdtype)
        if rec is None or want not in rec:
            # dnspython 2.7 make_response returns a QueryMessage that drops
            # rcode in to_wire; patch the header nibble on the wire instead.
            return _with_rcode(resp, dns.rcode.NXDOMAIN)
        rr = dns.rrset.from_text(qname, 30, "IN", want, rec[want])
        resp.answer.append(rr)
        resp.flags |= dns.flags.AA
        return resp

    def stop(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=2)


class DecoyDnsmasq:
    """A live process that looks like dnsmasq in /proc/<pid>/cmdline.

    argv[0] is spoofed by passing args[0]="dnsmasq" with executable=sleep.
    The carrier must NOT be python: on Python <3.11 the interpreter derives
    its stdlib prefix from argv[0], so a "python" launched as argv[0]=
    "dnsmasq" resolves that name on PATH as its own executable and dies at
    startup (fatal "Could not find platform independent libraries").
    coreutils sleep ignores argv[0] entirely. It serves no traffic; it
    exists purely for PID-survival assertions.
    """

    def __init__(self):
        self.proc = None

    def start(self):
        sleep_bin = shutil.which("sleep") or "/bin/sleep"
        self.proc = subprocess.Popen(
            ["dnsmasq", "3600"],           # argv[0] spoof; sleep ignores argv[0]
            executable=sleep_bin,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # cmdline is momentarily empty between fork and execve
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                if self.cmdline_argv0():
                    break
            except OSError:
                pass
            time.sleep(0.02)
        return self.proc.pid

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def cmdline_argv0(self):
        with open("/proc/%d/cmdline" % self.pid, "rb") as f:
            raw = f.read()
        parts = [p.decode(errors="replace") for p in raw.split(b"\x00") if p]
        return parts[0] if parts else ""

    def stop(self):
        if self.proc and self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
