"""shomescale shared constants.

Used by both server and client modules.
"""

import os

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
INTERNAL_NETWORK = "100.64.0.0"
INTERNAL_NETMASK = 24

# ---------------------------------------------------------------------------
# Server ports
# ---------------------------------------------------------------------------
DEFAULT_PORT = 10000       # TCP coordination
DEFAULT_DNS_PORT = 53      # DNS (requires setcap or root)
DEFAULT_WEB_HOST = "127.0.0.1"  # Dashboard binds loopback by default
DEFAULT_WEB_PORT = 8080    # Web dashboard
WEB_TOKEN_ENV_VAR = "SHOMESCALE_WEB_TOKEN"  # Dashboard access token (public binds)

# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------
HEARTBEAT_INTERVAL = 30         # seconds between heartbeats
PEER_CHECK_INTERVAL = 60        # seconds between peer list checks
RECONNECT_BASE_DELAY = 5        # seconds, base for exponential backoff
RECONNECT_MAX_DELAY = 120       # seconds, max reconnect delay
HEARTBEAT_TIMEOUT = 60          # server: seconds before peer considered offline
CHECK_INTERVAL = 30             # server: seconds between timeout checks
SOCKET_TIMEOUT = 15             # server: per-connection read/write deadline (seconds)
MAX_CONCURRENT_CLIENTS = 64     # server: hard cap on simultaneously handled connections

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
DNS_DOMAIN = "shomescale"       # .shomescale TLD

# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------
WG_INTERFACE = "wg0"
WG_CONF_MODE = 0o600

# ---------------------------------------------------------------------------
# Admin authorization
# ---------------------------------------------------------------------------
# Admin auth is scoped credentials (AdminEngine, `server admin create`).
# The legacy SHOMESCALE_ADMIN_TOKEN shared-secret path was REMOVED during the
# security-train integration (P0-3); only the id/secret env hints below are
# used by the revoke/unrevoke CLI.
ADMIN_ID_ENV = "SHOMESCALE_ADMIN_ID"
ADMIN_SECRET_ENV = "SHOMESCALE_ADMIN_SECRET"

# ---------------------------------------------------------------------------
# Files (overwritten in main() with absolute paths)
# ---------------------------------------------------------------------------
SCRIPT_DIR = "./"


# ---------------------------------------------------------------------------
# Secret-file persistence helper
# ---------------------------------------------------------------------------
def write_private_json(path, data):
    """Atomically persist `data` as JSON at `path`, owner-readable only.

    The temp file is created with O_CREAT|O_WRONLY|O_EXCL and mode 0600,
    so it is NEVER momentarily world-readable: the classic
    "write(open(path,'w')) then chmod" pattern exposes the secret for the
    whole write window (and to any reader racing the chmod). Because the
    fd is opened 0600 from the start, the renamed file is 0600 with no
    chmod needed at all.

    O_EXCL also refuses to follow a pre-planted symlink or clobber an
    attacker-created .tmp (classic TOCTOU on predictable temp names); a
    stale .tmp from a crashed run is removed and retried once.
    """
    tmp = path + ".tmp"
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            import json as _json  # local: shared.py stays stdlib-lean
            _json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

