# F7 resolver world 3: plain dhclient — resolv.conf rewritten by DHCP;
# the worst-case resolver churn the P3 client must survive / restore from.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        isc-dhcp-client iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
