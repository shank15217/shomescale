"""F5 hostile corpus — deterministic generator (regression-locked by hash).

CORPUS.sha256 in this directory locks every entry. Editing/adding payloads
without updating the lock makes test_f5_corpus.py FAIL on purpose; that is
the regression lock (matrix 2/F5). Regenerate deliberately with:

  uv run --no-project --with dnspython python -m tests.acceptance.corpus.generate --write-lock
"""

import os

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import json

BASE_NAME = "node.mesh.test"


def _q(name=BASE_NAME, rdtype="A"):
    q = dns.message.make_query(name, rdtype)
    q.id = 0x4D4D  # deterministic wire bytes (hash lock requires it)
    return q


def dns_packets():
    """Return list of (entry_name, packet_bytes). Deterministic — no RNG."""
    out = []

    # --- truncated (TC=1) response with partial answers
    q = _q()
    r = dns.message.make_response(q)
    for i in range(5):
        r.answer.append(dns.rrset.from_text(BASE_NAME + ".", 30, "IN", "A",
                                            "10.80.0.%d" % i))
    r.flags |= dns.flags.TC | dns.flags.QR
    out.append(("dns-truncated-tc1", r.to_wire()))

    # --- header count mismatches (qdcount / ancount lies)
    w = bytearray(_q().to_wire())
    w[4:6] = (0).to_bytes(2, "big")
    out.append(("dns-qdcount-0", bytes(w)))
    w = bytearray(_q().to_wire())
    w[4:6] = (3).to_bytes(2, "big")  # claims 3 questions, has 1
    out.append(("dns-qdcount-3-lie", bytes(w)))
    w = bytearray(_q().to_wire())
    w[6:8] = (1000).to_bytes(2, "big")  # ancount lie on a query
    out.append(("dns-ancount-1000-lie", bytes(w)))

    # --- oversized: TXT padding past 64 KiB (stream of two max-size
    # responses — dnspython correctly refuses >65535 in ONE message, so the
    # hostile case is an oversized stream, plus a lying 2-byte length prefix)
    import struct
    r = dns.message.make_response(_q("big.mesh.test.", "TXT"))
    blob = "x" * 255
    good = r.to_wire()
    for _i in range(260):
        r.answer.append(dns.rrset.from_text("big.mesh.test.", 30, "IN", "TXT",
                                            '"%s"' % blob))
        try:
            good = r.to_wire()
        except Exception:
            break
    out.append(("dns-oversized-64kib", good + good))
    one = _q().to_wire()
    out.append(("dns-length-prefix-lie-65535",
                struct.pack("!H", 65535) + one))

    # --- EDNS0 fuzz set
    q = _q()
    q.use_edns(edns=0, payload=65535)
    w = bytearray(q.to_wire())
    w[-9] = 255  # OPT version nibble region -> bogus version
    out.append(("dns-edns0-version-255", bytes(w)))
    q = _q()
    q.use_edns(options=[dns.edns.GenericOption(65535, b"\xff" * 8)])
    w = bytearray(q.to_wire())
    w[4:6] = (0).to_bytes(2, "big")  # qdcount=0 but question present + OPT
    out.append(("dns-edns0-qd0", bytes(w)))
    w = bytearray(_q().to_wire()) + b"\x00\x00\x29\x00\x02"  # truncated OPT
    out.append(("dns-edns0-truncated-opt", bytes(w)))

    # --- malformed label / compression-pointer loops
    qw = _q().to_wire()
    out.append(("dns-compression-loop", qw + b"\xc0\x0c\xc0\x0c"))
    w = bytearray(qw)
    w[12] = 0x3F  # label length pointing past the end
    out.append(("dns-label-len-overrun", bytes(w)))
    out.append(("dns-header-only-12", qw[:12]))
    out.append(("dns-empty", b""))
    out.append(("dns-random-garbage-64", bytes((i * 37 + 11) & 0xFF for i in range(64))))

    # --- qtype fuzz (hand-rolled header so exotic qtypes are exact)
    import struct
    qname = dns.name.from_text(BASE_NAME).to_digestable()
    for qt in (0, 99, 255, 65280, 65535):
        pkt = (struct.pack("!HHHHHH", 0x4D4D, 0, 1, 0, 0, 0)
               + qname + struct.pack("!HH", dns.rdataclass.IN, qt))
        out.append(("dns-qtype-%d" % qt, pkt))
    return out


def json_payloads():
    """JSON/hostile control-plane payload corpus (string payloads).

    Depth bomb is generated programmatically so it stays deterministic and
    hash-lockable without a 100 KB literal in git.
    """
    payloads = {
        "json-depth-bomb-100k": "[" * 100000 + "]" * 100000,
        # Byte-identical to json.dumps(_nest(1000)) ("["*d + '"leaf"' +
        # "]"*d) but built iteratively without the C encoder: recursive
        # encoding of 1000 nesting levels exhausts sys.recursionlimit
        # (1000) on Python <3.12, where the JSON encoder counts each level
        # against it (3.12+ has a separate 5000-level C recursion budget),
        # and the corpus must stay deterministic and hash-lockable across
        # interpreter versions. This also fixes the F5 corpus gate drift on
        # recent CPython 3.11.x patch releases (C recursion guard rejected
        # json.dumps; failed F5 on every branch, S4b E2 t_81f436ac).
        # Do NOT switch back to json.dumps — it breaks the 3.9-3.11 CI legs.
        "json-depth-bomb-1k-list": "[" * 1000 + '"leaf"' + "]" * 1000,
        "json-key-huge": json.dumps({"k" * 100000: 1}),
        "json-ctrl-chars": '{"name": "a\x00b\x1bc\t"}',
        "json-name-traversal": json.dumps({"name": "../../etc/passwd"}),
        "json-name-newline": json.dumps({"name": "ok\n:wq !rm -rf /\n"}),
        "json-name-quotes": json.dumps({"name": 'p" | $(shutdown) `x`'}),
        "json-listen-addr-0": json.dumps({"listen": "0.0.0.0:53"}),
        "json-nan-inf": '{"lat": NaN, "lon": Infinity}',
        "json-dup-keys": '{"name": "a", "name": "b"}',
        "json-empty": "",
        "json-truncated": '{"name": "alice", "pubkey"',
        "json-not-json": "not json at all \x00\xff",
        "json-number-overflow": '{"port": ' + "9" * 1000 + "}",
        # protocol/version mismatch vectors
        "proto-version-999": json.dumps({"v": 999, "type": "hello",
                                         "name": "alice", "pubkey": "AAA"}),
        "proto-version-0": json.dumps({"v": 0, "type": "hello"}),
        "proto-version-string": json.dumps({"v": "latest", "type": "hello"}),
        "proto-type-unknown": json.dumps({"v": 1, "type": "\0"*4}),
    }
    return list(payloads.items())


def _nest(depth):
    """Kept for provenance: the 1k depth vector is now built as a literal
    string (recursion-safe on Python < 3.12). Do not json.dumps() the
    result — the encoder overflows the stack at this depth."""
    out = "leaf"
    for _ in range(depth):
        out = [out]
    return out



def manifest_lines():
    lines = []
    import hashlib
    for name, data in dns_packets():
        lines.append("%s  %s" % (hashlib.sha256(data).hexdigest(), name))
    for name, text in json_payloads():
        lines.append("%s  %s" % (hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(), name))
    return lines


LOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CORPUS.sha256")

if __name__ == "__main__":
    import sys
    if "--write-lock" in sys.argv:
        with open(LOCK, "w") as f:
            f.write("\n".join(manifest_lines()) + "\n")
        print("wrote", LOCK)
    else:
        print("\n".join(manifest_lines()))
