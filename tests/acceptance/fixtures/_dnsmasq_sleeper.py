import time

# Decoy dnsmasq (F2). Launched with argv[0] spoofed to "dnsmasq".
# Serves nothing; sleeps until terminated. Exit code 0 on SIGTERM.
import signal
import sys

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
while True:
    time.sleep(3600)
