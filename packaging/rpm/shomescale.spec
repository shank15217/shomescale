Name:           shomescale
Version:        1.0.0
Release:        1%{?dist}
Summary:        shomescale mesh VPN client daemon
License:        MIT
BuildArch:      noarch
Requires:       python3 >= 3.9, wireguard-tools, iproute2
Recommends:     dnsmasq, tpm2-tools, openssl

%description
Self-hosted WireGuard mesh client: directory-server peer sync, DNS policy
with resolver adapters and crash-proof state, systemd service and
shomescale-online.target.

%install
rm -rf %{buildroot}
bash %{_sourcedir}/install-tree.sh %{buildroot}

%preun
# Resolver adapter revert BEFORE removal (same contract as the deb prerm).
if [ $1 -eq 0 ] && [ -x /usr/bin/shomescale ]; then
    /usr/bin/shomescale uninstall-dns || true
    systemctl --no-reload stop shomescaled.service || true
    systemctl --no-reload stop shomescale-server.service || true
    systemctl --no-reload stop shomescale-online.service || true
fi

%post
install -d -m 0700 /var/lib/shomescale
install -d -m 0755 /etc/shomescale
systemctl daemon-reload || true

%postun
if [ $1 -eq 0 ]; then
    rm -f /etc/ssh/sshd_config.d/shomescale.conf
    rm -f /etc/default/shomescaled
    rm -f /etc/default/shomescale-server
    systemctl daemon-reload || true
fi

%files
/usr/lib/shomescale
/usr/bin/shomescale
/usr/bin/shomescaled
/usr/bin/shomescale-server
/usr/lib/systemd/system/shomescaled.service
/usr/lib/systemd/system/shomescale-server.service
/usr/lib/systemd/system/shomescale-online.service
/usr/lib/systemd/system/shomescale-online.target
/usr/share/shomescale
%config(noreplace) /etc/default/shomescaled
%config(noreplace) /etc/default/shomescale-server
