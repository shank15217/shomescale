#!/usr/bin/env python3
"""shomescaled — the foreground service entry point (systemd Type=simple).

This is what the shipped unit runs. It never double-forks (systemd owns the
process lifecycle), reads its identity from the StateDirectory-backed state
file, and honours extra flags passed via ``SHOMESCALED_ARGS`` in
``/etc/default/shomescaled`` (``EnvironmentFile=-`` in the unit).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys


def main() -> None:
    import shomescale_state
    from client import _resolve_paths

    parser = argparse.ArgumentParser(description="shomescale daemon (foreground)")
    parser.add_argument("--config", help="state file override (default: StateDirectory state.json)")
    parser.add_argument("--encrypt-state", action="store_true",
                        help="TPM-2.0-sealed state (refuses without TPM 2.0)")
    parser.add_argument("--ephemeral", action="store_true",
                        help="memory-only identity; nothing written to disk")
    parser.add_argument("--version", action="version",
                        version="shomescaled " + _version())
    args = parser.parse_args()

    try:
        shomescale_state.assert_encrypt_state_allowed(args.encrypt_state)
    except shomescale_state.TpmSealError as e:
        print(f"shomescaled: {e}", file=sys.stderr)
        sys.exit(2)
    if args.ephemeral:
        shomescale_state.set_ephemeral(True)

    logging.basicConfig(
        level=os.environ.get("SHOMESCALE_LOG", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )

    import client_daemon
    paths = _resolve_paths()
    config_file = args.config or paths["config"]
    config = client_daemon.load_config(config_file)
    if not config:
        print(f"shomescaled: no state at {config_file}; run "
              "'shomescale register …' first", file=sys.stderr)
        sys.exit(1)
    # systemd owns the foreground process; publish its PID so `shomescale
    # status` (and the health object) see the daemon as running rather than
    # reporting daemon_stopped just because the unit never double-forks.
    pid_file = paths["pid"]
    try:
        with open(pid_file, "w") as f:
            f.write(str(os.getpid()))
        client_daemon.run(config, config_file)
    finally:
        try:
            if os.path.exists(pid_file):
                with open(pid_file) as f:
                    if f.read().strip() == str(os.getpid()):
                        os.remove(pid_file)
        except OSError:
            pass


def _version() -> str:
    import shared
    return shared.VERSION


if __name__ == "__main__":
    main()
