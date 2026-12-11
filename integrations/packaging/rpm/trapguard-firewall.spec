Name:           trapguard-firewall
Version:        6.4.0
Release:        1%{?dist}
Summary:        Zero-dependency passive web-log exploit firewall & threat-intel agent
License:        MIT
URL:            https://trapguardfirewall.com
Source0:        https://trapguardfirewall.com/downloads/trapguard-latest.tar.gz
BuildArch:      noarch
Requires:       perl-interpreter, bash, curl

%description
TrapGuard passively tails Apache, NGINX, LiteSpeed, OpenLiteSpeed, Caddy,
Traefik, HAProxy, and IIS access logs with zero added HTTP latency and
enforces bans via CSF, Imunify360, fail2ban, nftables, ipset, firewalld, or iptables.

%prep
%setup -q -n trapguard

%install
mkdir -p %{buildroot}/usr/local/trapguard %{buildroot}/usr/local/bin %{buildroot}/etc/trapguard %{buildroot}%{_unitdir}
cp -a bin lib completions docs %{buildroot}/usr/local/trapguard/
cp -a config/* %{buildroot}/etc/trapguard/
install -m 0644 systemd/trapguard.service %{buildroot}%{_unitdir}/trapguard.service
ln -sf /usr/local/trapguard/bin/trapguard-ctl %{buildroot}/usr/local/bin/trapguard-ctl

%files
/usr/local/trapguard
/usr/local/bin/trapguard-ctl
%config(noreplace) /etc/trapguard/*
%{_unitdir}/trapguard.service
