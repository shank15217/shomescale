# F7 resolver world 2: NetworkManager + systemd-resolved (the "NM owns
# resolv.conf" case that must not clobber shomescale DNS state).
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-resolved network-manager dbus iproute2 kmod \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/sbin/init"]
