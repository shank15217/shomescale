# F7 resolver world 1: plain systemd-resolved (no NM, no dhclient hook).
# Operator-built at L2; never built on the Pi fleet / Hetzner host.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-resolved iproute2 kmod ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# client snapshot points per matrix F7:
#   /etc/resolv.conf  /run/systemd/resolve/*  foreign dnsmasq PIDs
ENTRYPOINT ["/sbin/init"]
