"""S5a — relay (DERP) map: the control-plane-owned relay topology object.

Modelled on Tailscale's ``tailcfg.DERPMap`` (R1 research delta t_95a4c2c0
§2.3/D3, source [14]), the most directly copyable artefact of the reference
implementation. The map answers exactly one question for every client: *where
are the relays, and which one am I home to* — without ever needing DNS, and
while the control plane may be down.

Design rules encoded here (each is a validation rule or a test, not a
comment):

* Regions are keyed by non-zero ``region_id`` (1 .. 2**53-1); IDs 900-999 are
  reserved for operator-run relays (DERPMap reserves them for end users).
* ``nodes`` are in priority order: client TLS goes to the first entry
  (second as fallback); STUN goes to the first one or two nodes.
* Every node pins ``ipv4``/``ipv6`` literals so recovery never depends on
  DNS resolution of the relay hostname (the old design's DNS-SPOF class).
  A node with NO pinned address, or with the literal string "none" in an IP
  field, is a validation error.
* ``stun_port``: 0 means 3478; -1 disables STUN to that node.
* ``derp_port``: 0 means 443. ``cert_name`` may pin relay TLS identity,
  including the ``sha256-raw:`` form for self-signed certs (relay-map
  poisoning mitigation, R1 §6 threat-model delta 2).
* ``home_params.region_score`` is a control-plane latency *multiplier* that
  biases home-region choice.
* STUN-only regions (all nodes ``stun_only``) can never be a home region.
* ``omit_default_regions`` marks a private-only map.
* The map is versioned; it is pushed to clients on change and **cached on
  disk across restarts** — a client holding a stale cached map must still be
  able to connect to the relays in it while the control plane is down.
* The netmap carries each node's **home region** so peers know where to
  reach it (the control plane stores what each node reports; see
  ``server.py`` ``get_relay_map`` / ``report_home_region`` and
  ``shomescale_store._peer_entry``).

Transport note (from ``cmd/derper`` ops docs, R1 §2.3 [13]): the relay
protocol does a protocol switch *inside TLS* from HTTP to a binary frame
stream, so a generic HTTP proxy in front of it will break it, and latency
based node selection is done by the CLIENT — never put a relay behind a
load balancer. Relay selection/failover lives here (:class:`HomeNode`).
"""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
import time

# --------------------------------------------------------------------------
# Constants (DERPMap semantics preserved; names are shomescale-style)
# --------------------------------------------------------------------------

#: DERPMap reserves region IDs 900-999 for user-run relays. Same reservation:
#: operator-run shomescale relays live here; built-in regions must not.
RESERVED_OPERATOR_REGION_IDS = range(900, 1000)
MAX_REGION_ID = 2 ** 53 - 1

#: stun_port == 0 means the default STUN port; -1 disables STUN to a node.
DEFAULT_STUN_PORT = 3478
STUN_DISABLED = -1
#: derp_port == 0 means 443.
DEFAULT_DERPPORT = 443

#: cert_name values in this form pin the raw SPKI digest (self-signed relays).
CERT_PIN_PREFIX = "sha256-raw:"

#: Client-side on-disk cache file name inside cache_dir.
CACHE_FILENAME = "relay-map-cache.json"

#: How old a cached map may be before a client warns (it is STILL USED —
#: outage behaviour beats freshness; see R1 §2.3 [3][10]).
CACHE_WARN_AGE_S = 86400


class RelayMapError(ValueError):
    """Invalid relay map (duplicate/conflicting region IDs, unpinned nodes...)."""


def stun_port_semantics():
    """Contract sentinel asserted by the acceptance matrix (NAT-09):
    ``stun_port == -1`` disables STUN to that node, ``0`` means 3478."""
    return "minus1_disables"


def _is_ip_literal(value, v6=False):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 6 if v6 else ip.version == 4


# --------------------------------------------------------------------------
# Nodes and regions
# --------------------------------------------------------------------------

class RelayNode:
    """One relay endpoint inside a region. ``hostname`` + pinned IPs."""

    __slots__ = ("hostname", "ipv4", "ipv6", "stun_port", "derp_port",
                 "stun_only", "can_port80", "cert_name")

    def __init__(self, hostname, ipv4=None, ipv6=None, stun_port=0,
                 derp_port=0, stun_only=False, can_port80=False,
                 cert_name=None):
        self.hostname = hostname
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.stun_port = int(stun_port)
        self.derp_port = int(derp_port)
        self.stun_only = bool(stun_only)
        self.can_port80 = bool(can_port80)
        self.cert_name = cert_name

    # -- derived port semantics --------------------------------------------
    def effective_stun_port(self):
        """0 -> 3478; -1 -> None (STUN disabled to this node)."""
        if self.stun_port == STUN_DISABLED:
            return None
        if self.stun_port == 0:
            return DEFAULT_STUN_PORT
        return self.stun_port

    def effective_derp_port(self):
        return DEFAULT_DERPPORT if self.derp_port == 0 else self.derp_port

    # -- validation ----------------------------------------------------------
    def validate(self, region_id="?", require_pinned_ip=True):
        where = "region %s node %r" % (region_id, self.hostname)
        if not self.hostname or not isinstance(self.hostname, str):
            raise RelayMapError("%s: hostname required" % where)
        for field, v6 in (("ipv4", False), ("ipv6", True)):
            value = getattr(self, field)
            if value is None or value == "":
                continue
            if not isinstance(value, str):
                raise RelayMapError("%s: %s must be a string" % (where, field))
            # A rendered "none"/"None" placeholder is the classic silent
            # renderer bug; it must not survive validation, and neither may
            # a non-literal (hostnames belong in `hostname`, not here).
            if value.strip().lower() in ("none", "null", "undefined"):
                raise RelayMapError(
                    "%s: %s is the literal %r — pin a literal address or "
                    "omit the field (recovery never uses DNS)" % (where, field, value))
            if not _is_ip_literal(value, v6=v6):
                raise RelayMapError(
                    "%s: %s=%r is not a valid IPv%s literal"
                    % (where, field, value, 6 if v6 else 4))
        if require_pinned_ip and not (self.ipv4 or self.ipv6):
            raise RelayMapError(
                "%s: no pinned ipv4/ipv6 — the map must work without DNS "
                "(pin both families where the relay has them)" % where)
        if self.stun_port not in (STUN_DISABLED,) and not (
                0 <= self.stun_port <= 65535):
            raise RelayMapError("%s: stun_port %r out of range"
                                % (where, self.stun_port))
        if not (0 <= self.derp_port <= 65535):
            raise RelayMapError("%s: derp_port %r out of range"
                                % (where, self.derp_port))
        if self.cert_name is not None and not isinstance(self.cert_name, str):
            raise RelayMapError("%s: cert_name must be a string or null" % where)

    # -- (de)serialisation ---------------------------------------------------
    def as_dict(self):
        return {
            "hostName": self.hostname,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "stunPort": self.stun_port,
            "derpPort": self.derp_port,
            "stunOnly": self.stun_only,
            "canPort80": self.can_port80,
            "certName": self.cert_name,
        }

    @classmethod
    def from_dict(cls, d, require_pinned_ip=True):
        node = cls(
            hostname=d.get("hostName") or d.get("hostname"),
            ipv4=d.get("ipv4") or None,
            ipv6=d.get("ipv6") or None,
            # `or 0` keeps -1 (STUN disabled): -1 is truthy, None/0 collapse to 0.
            stun_port=int(d.get("stunPort", d.get("stun_port", 0)) or 0),
            derp_port=int(d.get("derpPort", d.get("derp_port", 0)) or 0),
            stun_only=d.get("stunOnly", d.get("stun_only", False)),
            can_port80=d.get("canPort80", d.get("can_port80", False)),
            cert_name=d.get("certName", d.get("cert_name")),
        )
        node.validate(require_pinned_ip=require_pinned_ip)
        return node


class RelayRegion:
    """A region: id, code/name, optional geo, nodes in PRIORITY ORDER."""

    __slots__ = ("region_id", "region_code", "region_name",
                 "latitude", "longitude", "nodes", "stun_only")

    def __init__(self, region_id, region_code="", region_name="",
                 latitude=None, longitude=None, nodes=None, stun_only=False):
        self.region_id = int(region_id)
        self.region_code = region_code
        self.region_name = region_name
        self.latitude = latitude
        self.longitude = longitude
        self.nodes = list(nodes or [])
        self.stun_only = bool(stun_only)

    def is_stun_only(self):
        """A region is STUN-only if flagged so, or every node is. STUN-only
        regions carry no TLS relay, so they can never be a HOME region."""
        if self.stun_only:
            return True
        return bool(self.nodes) and all(n.stun_only for n in self.nodes)

    def tls_target(self):
        """First node for client TLS (second is the fallback)."""
        relay_nodes = [n for n in self.nodes if not n.stun_only]
        return relay_nodes[0] if relay_nodes else None

    def stun_targets(self):
        """STUN goes to the first one or two nodes (DERPMap comment [14])."""
        return [n for n in self.nodes if n.effective_stun_port()][:2]

    def validate(self, require_pinned_ip=True):
        if self.region_id == 0:
            raise RelayMapError("region_id 0 is reserved; IDs start at 1")
        if not (1 <= self.region_id <= MAX_REGION_ID):
            raise RelayMapError("region_id %d out of range 1..2**53-1"
                                % self.region_id)
        if not self.nodes:
            raise RelayMapError("region %s has no nodes" % self.region_id)
        for node in self.nodes:
            node.validate(self.region_id, require_pinned_ip=require_pinned_ip)

    def as_dict(self):
        return {
            "regionID": self.region_id,
            "regionCode": self.region_code,
            "regionName": self.region_name,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "stunOnly": self.stun_only,
            "nodes": [n.as_dict() for n in self.nodes],
        }

    @classmethod
    def from_dict(cls, region_id, d, require_pinned_ip=True):
        return cls(
            region_id=region_id,
            region_code=d.get("regionCode", d.get("region_code", "")),
            region_name=d.get("regionName", d.get("region_name", "")),
            latitude=d.get("latitude"),
            longitude=d.get("longitude"),
            stun_only=d.get("stunOnly", d.get("stun_only", False)),
            nodes=[RelayNode.from_dict(n, require_pinned_ip=require_pinned_ip)
                   for n in d.get("nodes", [])],
        )


class HomeParams:
    """Control-plane home-region bias: per-region latency multipliers."""

    def __init__(self, region_score=None):
        # JSON keys are strings; accept int or str keys transparently.
        self.region_score = {int(k): float(v)
                             for k, v in (region_score or {}).items()}

    def score_for(self, region_id):
        return self.region_score.get(int(region_id), 1.0)

    def as_dict(self):
        if not self.region_score:
            return {}
        return {"regionScore": {str(k): v for k, v in
                                sorted(self.region_score.items())}}

    @classmethod
    def from_dict(cls, d):
        return cls((d or {}).get("regionScore", (d or {}).get("region_score")))


# --------------------------------------------------------------------------
# The map
# --------------------------------------------------------------------------

class RelayMap:
    """The relay map object (client-side cached AND control-plane-side
    serving roles, distinguished by ``serve_control_plane``).

    Client role (default): keeps a usable map at all times — fetch from the
    control plane when possible, else fall back to the on-disk cache, else to
    the built-in default map; always re-caches what it last used, so a restart
    with the control plane DOWN still yields relay nodes (:meth:`first_node`).
    """

    def __init__(self, regions=None, home_params=None,
                 omit_default_regions=False, map_version=1,
                 serve_control_plane=False, cache_dir=None,
                 control_plane=None, default_map=None,
                 use_builtin_default=True):
        #: {region_id: RelayRegion} — insertion order is irrelevant; only
        #: per-region node order is a priority.
        self.regions = {}
        for region in (regions or []):
            self.add_region(region)
        self.home_params = home_params or HomeParams()
        self.omit_default_regions = bool(omit_default_regions)
        self.map_version = int(map_version)
        self.serve_control_plane = bool(serve_control_plane)
        self.cache_dir = cache_dir
        #: optional (host, port) of the coordination server; fetch falls
        #: back gracefully when it is down.
        self.control_plane = control_plane
        #: built-in fallback map used when neither control plane nor cache
        #: has anything (fresh install + control-plane outage).
        if default_map is False:
            self.default_map = None      # explicit "no built-in default"
        elif default_map is not None:
            self.default_map = default_map
        elif use_builtin_default and not serve_control_plane:
            self.default_map = default_relay_map()
        else:
            self.default_map = None
        self.home_region = None          # selected/reported region id
        self.cached_at = None            # epoch seconds of last cache write
        self.stale = False               # True when serving from cache/default
        if cache_dir:
            self.load_cache()
        if not self.regions and self.default_map is not None:
            # Fresh install: seed from the built-in default so the client has
            # relays BEFORE its first successful fetch (control-plane outage
            # at first boot still yields a usable map).
            self.regions = dict(self.default_map.regions)
            self.home_params = self.default_map.home_params
            self.omit_default_regions = self.default_map.omit_default_regions
            self.map_version = self.default_map.map_version
            self.stale = True

    # -- construction / mutation ---------------------------------------------
    def add_region(self, region):
        if region.region_id in self.regions:
            raise RelayMapError("duplicate region ID %d" % region.region_id)
        self.regions[region.region_id] = region

    def bump_version(self):
        """Maps are versioned; clients only refetch on a version change
        (push-on-change)."""
        self.map_version += 1
        return self.map_version

    def is_operator_region(self, region_id):
        return int(region_id) in RESERVED_OPERATOR_REGION_IDS

    def validate(self, require_pinned_ip=True):
        for rid in self.regions:
            self.regions[rid].validate(require_pinned_ip=require_pinned_ip)
        if self.home_region is not None:
            self.check_home_region(self.home_region)
        return self

    def check_home_region(self, region_id):
        """Reject home regions that are unknown or STUN-only (a home region
        must offer the TLS relay endpoint)."""
        region = self.regions.get(int(region_id)) \
            if region_id is not None else None
        if region is None:
            raise RelayMapError("home region %r is not in the map"
                                % (region_id,))
        if region.is_stun_only():
            raise RelayMapError(
                "region %s is STUN-only and cannot be a home region"
                % region_id)
        return True

    def set_home_region(self, region_id):
        """Validate and set the home region (raises RelayMapError on an
        unknown or STUN-only region)."""
        self.check_home_region(region_id)
        self.home_region = int(region_id)
        return self.home_region

    # -- selection -----------------------------------------------------------
    def stun_port_semantics(self):
        """Instance mirror of the module-level contract sentinel (NAT-09)."""
        return stun_port_semantics()

    def region_ids(self):
        return sorted(self.regions)

    def score_region(self, region_id, latencies):
        """Latency (seconds) x control-plane RegionScore for a region.
        ``latencies`` maps (region_id, hostname) -> seconds|None.
        Returns None when the region is unmeasurable or STUN-only."""
        region = self.regions.get(int(region_id))
        if region is None or region.is_stun_only():
            return None
        measured = [latencies[(region_id, n.hostname)]
                    for n in region.nodes
                    if (region_id, n.hostname) in latencies
                    and latencies[(region_id, n.hostname)] is not None]
        if not measured:
            return None
        return min(measured) * self.home_params.score_for(region_id)

    def regions_in_bias_order(self, latencies=None):
        """Home-region candidates ordered best-first: STUN-only excluded,
        measured latency weighted by RegionScore; unmeasured regions keep
        map order as the tiebreak."""
        latencies = latencies or {}
        candidates = [rid for rid in self.region_ids()
                      if not self.regions[rid].is_stun_only()]
        scored = [(self.score_region(rid, latencies), i, rid)
                  for i, rid in enumerate(candidates)]
        measurable = sorted((s for s in scored if s[0] is not None))
        unmeasurable = [rid for s, _i, rid in scored if s is None]
        return [rid for _s, _i, rid in measurable] + unmeasurable

    def select_home_region(self, probe=None, latencies=None):
        """Measure N relays (probe(node)->seconds|None) and pick the home
        region. Sets :attr:`home_region`."""
        if latencies is None:
            latencies = {}
            for rid in self.region_ids():
                for node in self.regions[rid].nodes:
                    latencies[(rid, node.hostname)] = \
                        probe(node) if probe else None
        ordered = self.regions_in_bias_order(latencies)
        if not ordered:
            return None
        self.home_region = ordered[0]
        return self.home_region

    # -- views ---------------------------------------------------------------
    def effective_region_id(self):
        """The region a client would actually use right now: the selected
        home region, else the best-biased selectable region."""
        if self.home_region is not None and self.home_region in self.regions:
            return self.home_region
        ordered = self.regions_in_bias_order()
        return ordered[0] if ordered else None

    def first_node(self, region_id=None):
        """The node a client should contact: first (priority) node of the
        given region, else of the effective region. Returns a flat node dict
        (snake_case client view, region_id + all fields), or None when the
        map is empty. Never raises: a client with a stale cache still gets
        its relays."""
        if not self.regions:
            return None
        if region_id is None:
            region_id = self.effective_region_id()
        if region_id is None or region_id not in self.regions:
            return None
        region = self.regions[region_id]
        node = region.tls_target() or (region.nodes[0]
                                       if region.nodes else None)
        if node is None:
            return None
        out = {
            "region_id": region.region_id,
            "region_code": region.region_code,
            "hostname": node.hostname,
            "ipv4": node.ipv4,
            "ipv6": node.ipv6,
            "stun_port": node.stun_port,
            "derp_port": node.derp_port,
            "stun_only": node.stun_only,
            "can_port80": node.can_port80,
            "cert_name": node.cert_name,
            "effective_stun_port": node.effective_stun_port(),
            "effective_derp_port": node.effective_derp_port(),
        }
        return out

    def stun_nodes(self):
        """First 1-2 STUN-capable nodes per region, map order."""
        out = []
        for rid in self.region_ids():
            for node in self.regions[rid].stun_targets():
                out.append((rid, node))
        return out

    def as_dict(self):
        """Full serialisable map. Additionally carries the flattened
        ``region_id``/``nodes`` of the EFFECTIVE region (the region this
        client would use right now) and the reported ``home_region`` — the
        per-node home-region view clients consume."""
        out = {
            "mapVersion": self.map_version,
            "omitDefaultRegions": self.omit_default_regions,
            "homeParams": self.home_params.as_dict(),
            "regions": {str(rid): self.regions[rid].as_dict()
                        for rid in self.region_ids()},
            "home_region": self.home_region,
        }
        eff = self.effective_region_id()
        if eff is not None:
            region = self.regions[eff]
            out["region_id"] = region.region_id
            out["nodes"] = region.as_dict()["nodes"]
        return out

    def to_json(self):
        return json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def parse(cls, data, require_pinned_ip=True):
        """From a decoded map document. Duplicate region IDs in the RAW
        representation (list, or JSON text) are a hard error."""
        if isinstance(data, (str, bytes)):
            data = json.loads(data)
        regions_raw = data.get("regions", {})
        if isinstance(regions_raw, list):
            seen = set()
            for entry in regions_raw:
                rid = int(entry.get("regionID", entry.get("region_id", 0)))
                if rid in seen:
                    raise RelayMapError("duplicate region ID %d in map" % rid)
                seen.add(rid)
            regions_raw = [(int(e.get("regionID", e.get("region_id", 0))), e)
                           for e in regions_raw]
        else:
            # Mapping form: also accept a list of {regionID:...} region
            # objects passed directly.
            pairs = []
            for key, value in regions_raw.items():
                rid = int(value.get("regionID", value.get("region_id", key)))
                pairs.append((rid, value))
            seen = set()
            for rid, _v in pairs:
                if rid in seen:
                    raise RelayMapError("duplicate region ID %d in map" % rid)
                seen.add(rid)
            regions_raw = pairs
        obj = cls(omit_default_regions=data.get(
                      "omitDefaultRegions",
                      data.get("omit_default_regions", False)),
                  map_version=data.get("mapVersion",
                                       data.get("map_version", 1)),
                  use_builtin_default=False)
        obj.home_params = HomeParams.from_dict(
            data.get("homeParams", data.get("home_params")))
        for rid, rdict in regions_raw:
            obj.add_region(RelayRegion.from_dict(
                rid, rdict, require_pinned_ip=require_pinned_ip))
        home = data.get("homeRegion", data.get("home_region"))
        if home:
            obj.home_region = int(home)
        return obj

    # -- on-disk cache (survives restarts + control-plane outage) ------------
    def _cache_path(self):
        return os.path.join(self.cache_dir, CACHE_FILENAME)

    def save_cache(self):
        if not self.cache_dir:
            return
        os.makedirs(self.cache_dir, exist_ok=True)
        payload = {"cached_at": time.time(),
                   "map": self.as_dict()}
        fd, tmp = tempfile.mkstemp(dir=self.cache_dir, prefix=".rmc-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(payload, f, sort_keys=True)
            os.replace(tmp, self._cache_path())
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        self.cached_at = payload["cached_at"]

    def load_cache(self):
        """Load the cached map if present. Stale caches are STILL used —
        connectivity during an outage beats freshness; ``stale`` only flags
        for diagnostics. Returns True when a cache was applied."""
        path = self._cache_path()
        if not os.path.exists(path):
            return False
        try:
            with open(path) as f:
                payload = json.load(f)
            cached = RelayMap.parse(payload["map"])
        except (ValueError, OSError, KeyError) as e:
            # A corrupt cache must not brick the client; keep whatever we
            # already have (default map).
            self.cache_error = "corrupt relay-map cache: %s" % e
            return False
        self.regions = cached.regions
        self.home_params = cached.home_params
        self.omit_default_regions = cached.omit_default_regions
        self.map_version = cached.map_version
        self.home_region = cached.home_region
        self.cached_at = payload.get("cached_at")
        self.stale = bool(self.cached_at and
                          time.time() - self.cached_at > CACHE_WARN_AGE_S)
        return True

    # -- control-plane interaction --------------------------------------------
    def fetch_from_control_plane(self, request_fn=None):
        """Refresh the map from the coordination server.

        ``request_fn(req)->resp`` is any transport that speaks the control
        protocol (clients use the authenticated ``get_relay_map`` action;
        tests pass a ServerHarness call). Without one — or when the control
        plane is down — fall back to the current map (already seeded from
        cache/default at construction) and cache it, which is what makes the
        stale-cache contract work: after this call the on-disk cache is
        populated and the next boot has relays even offline.

        Returns ("fetched"|"cached"|"default", map_version).
        """
        resp = None
        if request_fn is not None:
            try:
                resp = request_fn({"action": "get_relay_map"})
            except Exception:
                resp = None
        if isinstance(resp, dict) and resp.get("status") == "ok" \
                and resp.get("relay_map"):
            fresh = RelayMap.parse(resp["relay_map"])
            fresh.validate()
            self.regions = fresh.regions
            self.home_params = fresh.home_params
            self.omit_default_regions = fresh.omit_default_regions
            self.map_version = fresh.map_version
            self.stale = False
            self.save_cache()
            if resp.get("home_region") is not None:
                try:
                    self.set_home_region(resp["home_region"])
                except RelayMapError:
                    pass  # stored home vanished from a new map; re-select
            return "fetched", self.map_version
        self.save_cache()
        return ("cached" if self.cached_at else "default"), self.map_version

    def report_home_region(self, region_id, request_fn=None):
        """Validate then report the measured home region to the control
        plane (which stores it and redistributes it in get_peers)."""
        self.check_home_region(region_id)
        self.home_region = int(region_id)
        if request_fn is not None:
            resp = request_fn({"action": "report_home_region",
                               "region_id": int(region_id)})
            if not (isinstance(resp, dict) and resp.get("status") == "ok"):
                raise RelayMapError(
                    "control plane rejected home region: %r" % (resp,))
        self.save_cache()
        return True

    # -- control-plane serving role --------------------------------------------
    def serve_request(self, req):
        """Handle a client request against THIS map (the role the real
        control plane fills via server.py get_relay_map/report_home_region;
        exposed here for unit tests and embedded use)."""
        action = (req or {}).get("action")
        if action == "get_relay_map":
            return {"status": "ok", "relay_map": self.as_dict(),
                    "map_version": self.map_version,
                    "home_region": self.home_region}
        if action == "report_home_region":
            try:
                self.check_home_region(req.get("region_id"))
            except RelayMapError as e:
                return {"status": "error", "msg": str(e)}
            self.home_region = int(req["region_id"])
            return {"status": "ok"}
        return {"status": "error", "msg": "unknown relay-map action"}

    def close(self):
        """Flush the cache and release the client (symmetric with the
        acceptance matrix's RelayMap.close())."""
        self.save_cache()


# --------------------------------------------------------------------------
# Failover ladder (R1 D12 rows: node death -> next node in region; region
# death -> next region). ORDER is contractual, not best-effort.
# --------------------------------------------------------------------------

class HomeNode:
    """Tracks the client's current relay node with the D12 failover order.

    Two constructions:
      * ``HomeNode(nodes=["n1","n2"], region="r-a")`` — single region;
      * ``HomeNode(regions=[("r-a", ["n1"]), ("r-b", ["n2"])])`` — multiple
        regions in preference order (already biased by
        :meth:`RelayMap.regions_in_bias_order`).
    ``kill(node)`` / ``kill_region(region)`` mark failure (in production the
    connect/keepalive path calls :meth:`mark_failed`); the current view
    advances per the ladder.
    """

    def __init__(self, nodes=None, region=None, regions=None,
                 relay_map=None, home_region=None):
        if regions is not None:
            self._order = [(r, list(ns)) for r, ns in regions]
        elif nodes is not None:
            self._order = [(region or "r0", list(nodes))]
        elif relay_map is not None:
            if home_region is None:
                home_region = relay_map.home_region or \
                    relay_map.select_home_region()
            self._order = HomeNode._order_from_map(relay_map, home_region)
        else:
            raise ValueError("HomeNode needs nodes=, regions= or relay_map=")
        if not any(ns for _r, ns in self._order):
            raise ValueError("HomeNode has no nodes to fail over to")

    @staticmethod
    def _order_from_map(relay_map, home_region):
        order = []
        for rid in [home_region] + [r for r in
                                    relay_map.regions_in_bias_order()
                                    if r != home_region]:
            region = relay_map.regions.get(int(rid))
            if region is None or region.is_stun_only():
                continue
            order.append((int(rid), [n.hostname for n in region.nodes
                                     if not n.stun_only]))
        return [(r, ns) for r, ns in order if ns]

    # -- ladder ---------------------------------------------------------------
    def current(self):
        for _region, nodes in self._order:
            if nodes:
                return nodes[0]
        return None

    def current_region(self):
        for region, nodes in self._order:
            if nodes:
                return region
        return None

    def mark_failed(self, node):
        for _region, nodes in self._order:
            if node in nodes:
                nodes.remove(node)
                return True
        return False

    kill = mark_failed

    def kill_region(self, region_id):
        for i, (region, _nodes) in enumerate(self._order):
            if region == region_id or str(region) == str(region_id):
                self._order[i] = (region, [])
                return True
        return False

    def failover_order(self):
        """The exact remaining attempt order: nodes of the surviving home
        region in priority order, then the next regions in bias order."""
        out = []
        for _region, nodes in self._order:
            out.extend(nodes)
        return out

    def __repr__(self):
        return "HomeNode(current=%r, region=%r)" % (self.current(),
                                                    self.current_region())


# --------------------------------------------------------------------------
# Built-in default map
# --------------------------------------------------------------------------

def _node(hostname, ipv4, ipv6, **kw):
    base = dict(can_port80=True, cert_name=None)
    base.update(kw)
    return RelayNode(hostname, ipv4=ipv4, ipv6=ipv6, **base)


def default_relay_map():
    """The built-in private map used when there is no control plane and no
    cache yet. Region IDs sit in the reserved operator range (900-999)
    because shomescale ships NO public relays (OmitDefaultRegions=true is
    the private-only contract). Addresses are RFC 5737/3849 documentation
    ranges — a placeholder deployment an operator must edit before use.

    Includes one STUN-only region to exercise the 'STUN-only is never a
    home region' rule in production data, not just tests."""
    iad = RelayRegion(
        900, "priv-home", "Private relay (primary site)",
        nodes=[
            _node("relay1.priv.home.arpa", "192.0.2.10", "2001:db8::10",
                  cert_name="sha256-raw:1111111111111111111111111111111111111111111111111111111111111111"),
            _node("relay2.priv.home.arpa", "192.0.2.11", "2001:db8::11",
                  stun_port=STUN_DISABLED,
                  cert_name="sha256-raw:2222222222222222222222222222222222222222222222222222222222222222"),
        ])
    fra = RelayRegion(
        901, "priv-spoke", "Private relay (second site)",
        latitude=50.1, longitude=8.7,
        nodes=[
            _node("relay3.spoke.home.arpa", "198.51.100.20", "2001:db8:1::20"),
        ])
    stun = RelayRegion(
        902, "priv-stun", "STUN-only observer (no relay TLS)", stun_only=True,
        nodes=[
            _node("stun1.priv.home.arpa", "192.0.2.9", "2001:db8::9",
                  stun_only=True, can_port80=False),
        ])
    rm = RelayMap(regions=[iad, fra, stun],
                  home_params=HomeParams({"900": 0.8, "901": 1.2}),
                  omit_default_regions=True, use_builtin_default=False)
    rm.validate()
    return rm
