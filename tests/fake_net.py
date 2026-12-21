"""Fake iproute2/nft/wg/sysctl environment for route-dataplane tests.

Implements just enough of `ip -j route|rule|addr`, `ip route|rule|addr ...`,
`nft list|flush|-f`, `wg showconf` and `sysctl -n|-p` for the route manager
and shomescale-net to run against, with kernel behaviours that matter:

- manual `ip route add/replace` without proto records protocol ``boot``;
  ``proto static`` only when given explicitly.
- adding a route for an interface address's subnet is refused as
  ``RTNETLINK answers: File exists`` style duplicate (rc 2) only for
  identical (dst, table) — replace overwrites.
- ``sysctl -p`` applies lines IN ORDER, and — per the kernel ip-sysctl docs —
  writing net.ipv4.ip_forward first RESETS other conf/* values to defaults,
  so a file that does not set ip_forward first lands wrong values.
"""

import copy
import json


class FakeNet:
    SYSCTL_DEFAULTS = {
        "net.ipv4.conf.all.rp_filter": "2",
        "net.ipv4.conf.default.rp_filter": "0",
        "net.ipv4.conf.wg0.rp_filter": "0",
        "net.ipv4.conf.wg-exit0.rp_filter": "0",
        "net.ipv4.conf.all.src_valid_mark": "0",
        "net.ipv4.conf.all.forwarding": "0",
        "net.ipv4.conf.all.send_redirects": "1",
        "net.ipv4.conf.default.send_redirects": "1",
    }

    def __init__(self):
        self.routes = []
        self.rules = []
        self.addrs = []          # [{ifname, addr_info:[...]}]
        self.nft = ""
        self.sysctl = {"net.ipv4.ip_forward": "0"}
        self.sysctl.update(self.SYSCTL_DEFAULTS)
        self.wg_confs = {}       # iface -> showconf text
        self.calls = []          # every argv seen
        self.fail_route_ops = False   # when True, route add/replace succeed but do not stick
        self.drop_rule_add = False

    # ------------------------------------------------------------ mutation helpers
    def add_route(self, dst, dev=None, protocol="kernel", scope="global",
                  prefsrc=None, metric=None, gateway=None, table=None):
        entry = {"dst": dst}
        if dev:
            entry["dev"] = dev
        entry["protocol"] = protocol
        entry["scope"] = scope
        if prefsrc:
            entry["prefsrc"] = prefsrc
        if metric is not None:
            entry["metric"] = metric
        if gateway:
            entry["gateway"] = gateway
        if table:
            entry["table"] = table
        self.routes = [r for r in self.routes
                       if not (r.get("dst") == dst and r.get("table") == table)]
        self.routes.append(entry)

    def remove_route(self, dst, dev=None):
        self.routes = [r for r in self.routes
                       if not (r.get("dst") == dst and (dev is None or r.get("dev") == dev))]

    def add_rule(self, priority, src=None, dst=None, table=None, fwmark=None,
                 type_=None, suppress_prefixlength=None):
        rule = {"priority": priority}
        if src:
            rule["src"] = src
        if dst:
            rule["dst"] = dst
        if table is not None:
            rule["table"] = str(table)
        if fwmark:
            rule["fwmark"] = fwmark
        if type_:
            rule["type"] = type_
        if suppress_prefixlength is not None:
            rule["suppress_prefixlength"] = suppress_prefixlength
        self.rules = [r for r in self.rules if r.get("priority") != priority]
        self.rules.append(rule)

    def add_addr(self, ifname, local, prefixlen, family="inet"):
        for iface in self.addrs:
            if iface["ifname"] == ifname:
                break
        else:
            iface = {"ifname": ifname, "addr_info": []}
            self.addrs.append(iface)
        iface["addr_info"].append({"family": family, "local": local,
                                   "prefixlen": prefixlen, "scope": "global"})

    # ---------------------------------------------------------------- dispatcher
    def run(self, argv):
        """runner(argv) -> (rc, stdout)."""
        argv = [str(a) for a in argv]
        self.calls.append(list(argv))
        cmd = argv[0] if argv else ""
        if cmd == "ip":
            return self._ip(argv[1:])
        if cmd == "nft":
            return self._nft(argv[1:])
        if cmd == "wg":
            return self._wg(argv[1:])
        if cmd == "sysctl":
            return self._sysctl(argv[1:])
        return 127, "fake: unsupported command %s" % " ".join(argv)

    # ----------------------------------------------------------------------- ip
    def _ip(self, rest):
        if rest[:3] == ["-j", "route", "show"]:
            routes = self.routes
            if len(rest) > 3 and rest[3] == "dev":
                routes = [r for r in routes if r.get("dev") == rest[4]]
            return 0, json.dumps(copy.deepcopy(routes))
        if rest[:3] == ["-j", "rule", "show"]:
            return 0, json.dumps(copy.deepcopy(
                sorted(self.rules, key=lambda r: r.get("priority", 0))))
        if rest[:3] == ["-j", "addr", "show"]:
            return 0, json.dumps(copy.deepcopy(self.addrs))
        if rest[:2] == ["route", "replace"] or rest[:2] == ["route", "add"]:
            entry, err = self._parse_route(argv_kind="add", rest=rest[2:])
            if err:
                return 2, err
            if self.fail_route_ops:
                return 0, ""  # kernel "accepts" but nothing sticks (verify must catch)
            entry.pop("__replace__", None)
            self.add_route(**entry)
            return 0, ""
        if rest[:2] == ["route", "del"]:
            entry, err = self._parse_route(argv_kind="del", rest=rest[2:])
            if err:
                return 2, err
            dst = entry["dst"]
            before = len(self.routes)
            self.routes = [r for r in self.routes
                           if not (r.get("dst") == dst
                                   and (entry.get("dev") is None
                                        or r.get("dev") == entry.get("dev")))]
            if self.fail_route_ops:
                return 0, ""
            if len(self.routes) == before:
                return 2, "RTNETLINK answers: No such process\n"
            return 0, ""
        if rest[:2] == ["rule", "add"]:
            rule, err = self._parse_rule(rest[2:])
            if err:
                return 2, err
            if self.drop_rule_add:
                return 2, "fake: rule add refused\n"
            self.add_rule(**rule)
            return 0, ""
        if rest[:2] == ["rule", "del"]:
            if rest[2:3] not in (["prio"], ["priority"]):
                return 2, "fake: need prio\n"
            prio = int(rest[3])
            before = len(self.rules)
            removed = False
            kept = []
            for r in self.rules:
                if not removed and r.get("priority") == prio:
                    removed = True
                    continue
                kept.append(r)
            self.rules = kept
            if len(self.rules) == before:
                return 2, "Fake message: No such file or directory\n"
            return 0, ""
        if rest[:2] == ["addr", "add"]:
            cidr = rest[2]
            dev = rest[rest.index("dev") + 1] if "dev" in rest else None
            if not dev or "/" not in cidr:
                return 2, "fake: bad addr spec\n"
            local, _, pfx = cidr.partition("/")
            self.add_addr(dev, local, int(pfx))
            return 0, ""
        return 127, "fake: unsupported ip %s" % " ".join(rest)

    @staticmethod
    def _parse_route(rest, argv_kind):
        if not rest:
            return None, "fake: missing dst\n"
        entry = {"dst": rest[0]}
        i = 1
        while i < len(rest):
            tok = rest[i]
            if tok in ("dev", "proto", "scope", "src", "metric", "table", "via"):
                if i + 1 >= len(rest):
                    return None, "fake: dangling %s\n" % tok
                value = rest[i + 1]
                if tok == "proto":
                    entry["protocol"] = value
                elif tok == "src":
                    entry["prefsrc"] = value
                elif tok == "via":
                    entry["gateway"] = value
                elif tok == "metric":
                    entry["metric"] = int(value)
                else:
                    entry[tok] = value
                i += 2
                continue
            return None, "fake: unsupported route token %s\n" % tok
        entry.setdefault("protocol", "boot")
        if argv_kind == "add":
            entry.setdefault("scope", "global" if entry.get("protocol") != "kernel" else "link")
        return entry, None

    @staticmethod
    def _parse_rule(rest):
        rule = {}
        i = 0
        prio = None
        while i < len(rest):
            tok = rest[i]
            if tok in ("from", "to", "table", "fwmark", "type"):
                key = {"to": "dst", "from": "src"}.get(tok, tok)
                rule[key] = rest[i + 1]
                i += 2
            elif tok == "prio" or tok == "priority":
                prio = int(rest[i + 1])
                i += 2
            elif tok == "suppress_prefixlength":
                rule["suppress_prefixlength"] = int(rest[i + 1])
                i += 2
            else:
                return None, "fake: unsupported rule token %s\n" % tok
        if prio is None:
            return None, "fake: rule needs prio\n"
        rule["priority"] = prio
        return rule, None

    # ---------------------------------------------------------------------- nft
    def _nft(self, rest):
        if rest == ["list", "ruleset"]:
            return 0, self.nft
        if rest == ["flush", "ruleset"]:
            self.nft = ""
            return 0, ""
        if rest[:1] == ["-f"]:
            try:
                with open(rest[1]) as f:
                    self.nft = f.read()
                return 0, ""
            except OSError as e:
                return 1, str(e)
        if rest[:3] == ["delete", "table", "inet"]:
            self.nft = ""
            return 0, ""
        return 127, "fake: unsupported nft %s" % " ".join(rest)

    # ----------------------------------------------------------------------- wg
    def _wg(self, rest):
        if rest[:1] == ["showconf"]:
            iface = rest[1] if len(rest) > 1 else "wg0"
            if iface in self.wg_confs:
                return 0, self.wg_confs[iface]
            return 2, "Unable to read interface %s: No such device\n" % iface
        if rest[:1] == ["show"]:
            return 0, "fake wg show\n"
        return 127, "fake: unsupported wg %s" % " ".join(rest)

    # ------------------------------------------------------------------- sysctl
    def _sysctl(self, rest):
        if rest[:1] == ["-n"] and len(rest) == 2:
            key = rest[1]
            if key in self.sysctl:
                return 0, self.sysctl[key] + "\n"
            return 255, "key %s missing\n" % key
        if rest[:1] == ["-p"]:
            path = rest[1] if len(rest) > 1 else "/etc/sysctl.conf"
            try:
                with open(path) as f:
                    lines = f.readlines()
            except OSError as e:
                return 1, str(e)
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip()
                self.sysctl[key] = value
                if key == "net.ipv4.ip_forward":
                    # Kernel ip-sysctl docs: writing ip_forward resets other
                    # conf/* values to defaults. Files that set it first pay
                    # nothing; files that set it later land defaults.
                    for dkey, dvalue in self.SYSCTL_DEFAULTS.items():
                        self.sysctl[dkey] = dvalue
            return 0, ""
        return 127, "fake: unsupported sysctl %s" % " ".join(rest)
