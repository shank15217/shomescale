"""Shared pytest fixtures for the HA store tests (S6).

Provides an EPHEMERAL Postgres cluster (initdb + pg_ctl on a random
port, torn down at session end) so the store contract runs against the
real database, not a mock. Skips cleanly when Postgres binaries or a
driver are absent so the JSON-only suite stays green anywhere.
"""

import os
import pwd
import random
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

PG_TEST_USER = "pgtest"


def _find_pg_bin():
    import glob
    pats = ["/usr/lib/postgresql/*/bin", "/usr/pgsql-*/bin",
            "/usr/local/pgsql/bin"]
    candidates = []
    for pat in pats:
        candidates.extend(glob.glob(pat))
    for d in candidates:
        if (os.path.exists(os.path.join(d, "initdb"))
                and os.path.exists(os.path.join(d, "pg_ctl"))):
            return d
    from shutil import which
    if which("initdb") and which("pg_ctl"):
        return None  # on PATH
    return False


def _driver_available():
    try:
        import psycopg  # noqa: F401
        return True
    except ImportError:
        pass
    try:
        import psycopg2  # noqa: F401
        return True
    except ImportError:
        return False


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _cluster_port():
    """A free port in the dynamic range that won't overflow when offset."""
    while True:
        p = _free_port()
        if 1024 < p < 60000:
            return p + 4096


def _ensure_user():
    try:
        pwd.getpwnam(PG_TEST_USER)
    except KeyError:
        subprocess.run(["useradd", "-M", "-N", PG_TEST_USER], check=True)
    return pwd.getpwnam(PG_TEST_USER).pw_uid


@pytest.fixture(scope="session")
def pg_dsn(tmp_path_factory):
    """Ephemeral cluster DSN, or skip if env lacks Postgres/driver."""
    bindir = _find_pg_bin()
    if bindir is False:
        pytest.skip("no Postgres binaries on this host")
    if not _driver_available():
        pytest.skip("no Postgres driver (psycopg/psycopg2) installed")

    if os.geteuid() == 0:
        uid = _ensure_user()
        run_as = lambda cmd: ["su", PG_TEST_USER, "-c", cmd]  # noqa: E731
    else:
        uid = None
        run_as = lambda cmd: cmd  # noqa: E731

    def sh(cmd, check=True):
        full = " ".join(f"'{c}'" for c in cmd)
        argv = run_as(full) if uid is not None else cmd
        env = dict(os.environ, HOME=str(root), TMPDIR="/tmp")
        return subprocess.run(argv, check=check, capture_output=True,
                              text=True, env=env)

    # pytest's tmp dirs live under a 0700-root home that the server user
    # cannot traverse; use a private /tmp root (world-traversable parent,
    # dir itself chowned 0700 to the server user).
    root = Path(tempfile.mkdtemp(prefix="s6pg-", dir="/tmp"))
    pgdata = root / "data"
    sockdir = root / "sock"
    sockdir.mkdir()
    # chown AFTER sockdir exists: a root-owned sock dir inside a 0700
    # pgtest home makes the server user unable to write its lock file.
    if uid is not None:
        os.chown(root, uid, -1)
        os.chmod(root, 0o700)
        os.chown(sockdir, uid, -1)
        os.chmod(sockdir, 0o700)
    port = _cluster_port()

    bindir = bindir or ""
    initdb = os.path.join(bindir, "initdb") if bindir else "initdb"
    pg_ctl = os.path.join(bindir, "pg_ctl") if bindir else "pg_ctl"

    sh([initdb, "-D", str(pgdata), "-U", "pgtest", "--auth=trust"],
       check=False)
    if not os.path.exists(pgdata / "PG_VERSION"):
        probe = sh([initdb, "-D", str(pgdata) + "-probe", "-U", "pgtest",
                    "--auth=trust"], check=False)
        pytest.skip("initdb failed: "
                    f"rc={probe.returncode} err={(probe.stderr or probe.stdout)[-400:]}")

    started = sh([pg_ctl, "-D", str(pgdata), "-w", "-t", "30",
                  "-o", f"-p {port} -k {sockdir} -c listen_addresses=127.0.0.1",
                  "-l", str(root / "pg.log"), "start"], check=False)
    if started.returncode != 0:
        logtail = ""
        try:
            logtail = (root / "pg.log").read_text()[-300:]
        except OSError:
            pass
        pytest.skip(f"pg_ctl start failed: {started.stderr[:200]} "
                    f"log: {logtail}")

    dsn = (f"host=127.0.0.1 port={port} user=pgtest "
           f"dbname=postgres connect_timeout=3")
    try:
        yield dsn
    finally:
        sh([pg_ctl, "-D", str(pgdata), "-m", "immediate", "stop"],
           check=False)
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture()
def clean_pg_dsn(pg_dsn):
    """Per-test: wipe HA tables so each test starts from epoch 0."""
    from shomescale_store_pg import PgStore
    store = PgStore(pg_dsn)
    conn = store._connect()
    cur = conn.cursor()
    cur.execute("TRUNCATE keys, approvals, ip_leases, peers CASCADE")
    cur.execute("UPDATE meta SET config_epoch = 0 WHERE id = 1")
    conn.commit()
    cur.close()
    return pg_dsn
