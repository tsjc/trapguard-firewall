package TrapGuard::CloudflareRealIP;

use strict;
use warnings;
use File::Spec ();
use File::Basename qw(dirname);
use File::Path qw(make_path);
use POSIX qw(strftime WNOHANG);

use TrapGuard::Config ();
use TrapGuard::IP ();

# Detects whether installed web servers (Apache EA4 / Apache deb / httpd rpm /
# NGINX / ea-nginx / LiteSpeed / OpenLiteSpeed) are configured to restore real
# visitor IPs from Cloudflare's CF-Connecting-IP header, and safely installs
# or removes TrapGuard-managed drop-in configs with pre-reload configtest and
# automatic rollback on syntax error.

our $MANAGED_FILENAME = 'trapguard-cloudflare-realip.conf';
our $MANAGED_MARKER   = '# Managed by TrapGuard (Cloudflare Real-IP)';

sub _default_env {
    return {
        cpanel_apache_conf_dir => $ENV{TRAPGUARD_CPANEL_APACHE_CONFD} || '/etc/apache2/conf.d',
        cpanel_apache_mod_dirs => [
            '/etc/apache2/conf.modules.d',
            '/usr/lib64/apache2/modules',
            '/usr/lib/apache2/modules',
        ],
        deb_apache_dir         => $ENV{TRAPGUARD_DEB_APACHE_DIR}      || '/etc/apache2',
        rpm_httpd_dir          => $ENV{TRAPGUARD_RPM_HTTPD_DIR}       || '/etc/httpd',
        nginx_dir              => $ENV{TRAPGUARD_NGINX_DIR}           || '/etc/nginx',
        lsws_dir               => $ENV{TRAPGUARD_LSWS_DIR}            || '/usr/local/lsws',
        is_cpanel              => defined $ENV{TRAPGUARD_TEST_IS_CPANEL}
            ? $ENV{TRAPGUARD_TEST_IS_CPANEL}
            : ((-d '/var/cpanel' && -d '/etc/apache2/conf.d') ? 1 : 0),
        runner                 => undef,
    };
}

sub generate_apache_conf {
    my ($cidrs) = @_;
    $cidrs ||= TrapGuard::IP::cloudflare_cidrs();
    my $ts = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());

    my @lines = (
        $MANAGED_MARKER,
        "# Generated: $ts",
        '# Restores real visitor IPs behind Cloudflare using mod_remoteip.',
        '# Safe to remove via: trapguard-ctl cloudflare-realip remove',
        '',
        '<IfModule mod_remoteip.c>',
        '    RemoteIPHeader CF-Connecting-IP',
        (map { "    RemoteIPTrustedProxy $_" } @{$cidrs}),
        '</IfModule>',
    );
    return join("\n", @lines) . "\n";
}

sub generate_nginx_conf {
    my ($cidrs) = @_;
    $cidrs ||= TrapGuard::IP::cloudflare_cidrs();
    my $ts = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());

    my @lines = (
        $MANAGED_MARKER,
        "# Generated: $ts",
        '# Restores real visitor IPs behind Cloudflare using ngx_http_realip_module.',
        '# Safe to remove via: trapguard-ctl cloudflare-realip remove',
        '',
        (map { "set_real_ip_from $_;" } @{$cidrs}),
        'real_ip_header CF-Connecting-IP;',
    );
    return join("\n", @lines) . "\n";
}

sub generate_litespeed_trusted_list {
    my ($cidrs) = @_;
    $cidrs ||= TrapGuard::IP::cloudflare_cidrs();
    return 'ALL, ' . join(', ', map { "${_}T" } @{$cidrs});
}

sub detect {
    my (%opts) = @_;
    my $env = { %{_default_env()}, %opts };
    my @servers;

    # 1. Apache (cPanel EasyApache 4, Debian/Ubuntu apache2, or RHEL/Alma/Rocky httpd)
    if ($env->{is_cpanel} && -d $env->{cpanel_apache_conf_dir}) {
        push @servers, _inspect_apache_cpanel($env);
    }
    elsif (-d File::Spec->catdir($env->{deb_apache_dir}, 'conf-available')
        || -d File::Spec->catdir($env->{deb_apache_dir}, 'mods-available'))
    {
        push @servers, _inspect_apache_deb($env);
    }
    elsif (-d File::Spec->catdir($env->{rpm_httpd_dir}, 'conf.d')) {
        push @servers, _inspect_apache_rpm($env);
    }

    # 2. NGINX (standalone or cPanel ea-nginx)
    if (-d File::Spec->catdir($env->{nginx_dir}, 'conf.d') || -f File::Spec->catfile($env->{nginx_dir}, 'nginx.conf')) {
        push @servers, _inspect_nginx($env);
    }

    # 3. LiteSpeed Enterprise / OpenLiteSpeed
    if (-d File::Spec->catdir($env->{lsws_dir}, 'conf')) {
        push @servers, _inspect_lsws($env, \@servers);
    }

    my $any_missing     = scalar(grep { !$_->{configured} } @servers) ? 1 : 0;
    my $any_installable = scalar(grep { !$_->{configured} && $_->{can_install} } @servers) ? 1 : 0;
    my $any_managed     = scalar(grep { $_->{managed} } @servers) ? 1 : 0;

    return {
        servers         => \@servers,
        any_missing     => $any_missing,
        any_installable => $any_installable,
        any_managed     => $any_managed,
    };
}

sub _inspect_apache_cpanel {
    my ($env) = @_;
    my $conf_d = $env->{cpanel_apache_conf_dir};
    my $target = File::Spec->catfile($conf_d, $MANAGED_FILENAME);

    my @scan_files = _collect_conf_files(
        $conf_d,
        File::Spec->catdir($conf_d, 'includes'),
        File::Spec->catfile(dirname($conf_d), 'conf', 'httpd.conf'),
    );

    my ($configured, $source_file, $managed) = _scan_apache_realip(\@scan_files);
    my $mod_present = _apache_remoteip_module_present($env, 'cpanel');

    return {
        id          => 'apache_cpanel',
        label       => 'Apache (cPanel EasyApache 4)',
        configured  => $configured,
        managed     => $managed,
        source_file => $source_file,
        target_file => $target,
        module_ok   => $mod_present,
        can_install => 1,
        note        => $configured
            ? ($managed ? "Configured via TrapGuard ($source_file)" : "Already configured ($source_file)")
            : ($mod_present
                ? 'mod_remoteip detected, but CF-Connecting-IP + Cloudflare proxies are not configured'
                : 'ea-apache24-mod_remoteip not detected yet (installer can install module + Cloudflare config)'),
    };
}

sub _inspect_apache_deb {
    my ($env) = @_;
    my $base      = $env->{deb_apache_dir};
    my $avail     = File::Spec->catfile($base, 'conf-available', $MANAGED_FILENAME);
    my $enabled   = File::Spec->catfile($base, 'conf-enabled',   $MANAGED_FILENAME);

    my @scan_files = _collect_conf_files(
        File::Spec->catdir($base, 'conf-enabled'),
        File::Spec->catdir($base, 'sites-enabled'),
        File::Spec->catfile($base, 'apache2.conf'),
    );

    my ($configured, $source_file, $managed) = _scan_apache_realip(\@scan_files);
    my $mod_enabled = -e File::Spec->catfile($base, 'mods-enabled', 'remoteip.load') ? 1 : 0;
    my $mod_avail   = -e File::Spec->catfile($base, 'mods-available', 'remoteip.load') ? 1 : 0;

    return {
        id           => 'apache_deb',
        label        => 'Apache (Debian/Ubuntu)',
        configured   => ($configured && ($mod_enabled || !$mod_avail)) ? 1 : 0,
        managed      => $managed,
        source_file  => $source_file,
        target_file  => $avail,
        enable_link  => $enabled,
        module_ok    => $mod_enabled,
        can_install  => ($mod_enabled || $mod_avail) ? 1 : 0,
        note         => $configured
            ? ($mod_enabled ? ($managed ? "Configured via TrapGuard ($source_file)" : "Already configured ($source_file)")
                            : "Config found ($source_file), but mod_remoteip is not enabled (run a2enmod remoteip)")
            : ($mod_enabled
                ? 'mod_remoteip enabled, but Cloudflare Real-IP config is missing'
                : 'mod_remoteip is available — TrapGuard can enable it and add Cloudflare Real-IP config'),
    };
}

sub _inspect_apache_rpm {
    my ($env) = @_;
    my $base   = $env->{rpm_httpd_dir};
    my $conf_d = File::Spec->catdir($base, 'conf.d');
    my $target = File::Spec->catfile($conf_d, $MANAGED_FILENAME);

    my @scan_files = _collect_conf_files(
        $conf_d,
        File::Spec->catfile($base, 'conf', 'httpd.conf'),
    );

    my ($configured, $source_file, $managed) = _scan_apache_realip(\@scan_files);
    my $mod_present = _apache_remoteip_module_present($env, 'rpm');

    return {
        id          => 'apache_rpm',
        label       => 'Apache / httpd (RHEL/Alma/Rocky)',
        configured  => $configured,
        managed     => $managed,
        source_file => $source_file,
        target_file => $target,
        module_ok   => $mod_present,
        can_install => $mod_present ? 1 : 0,
        note        => $configured
            ? ($managed ? "Configured via TrapGuard ($source_file)" : "Already configured ($source_file)")
            : ($mod_present
                ? 'mod_remoteip available, but Cloudflare Real-IP config is missing'
                : 'mod_remoteip module not found in httpd modules directory'),
    };
}

sub _inspect_nginx {
    my ($env) = @_;
    my $base   = $env->{nginx_dir};
    my $conf_d = File::Spec->catdir($base, 'conf.d');
    my $target = File::Spec->catfile($conf_d, $MANAGED_FILENAME);

    my @scan_files = _collect_conf_files(
        $conf_d,
        File::Spec->catdir($conf_d, 'includes-optional'),
        File::Spec->catdir($base, 'sites-enabled'),
        File::Spec->catfile($base, 'nginx.conf'),
    );

    my ($has_header, $has_cf_proxy, $source_file, $managed) = (0, 0, undef, 0);
    for my $f (@scan_files) {
        my $txt = TrapGuard::Config::read_text_file($f);
        my $clean = _strip_comments($txt);
        if ($clean =~ /\breal_ip_header\s+(?:CF-Connecting-IP|X-Forwarded-For)\s*;/i) {
            $has_header  = 1;
            $source_file //= $f;
        }
        if ($clean =~ /\bset_real_ip_from\s+(?:173\.245\.48\.0\/20|104\.16\.0\.0\/13|162\.158\.0\.0\/15|2606:4700::\/32)\s*;/i) {
            $has_cf_proxy = 1;
            $source_file  = $f;
            $managed      = 1 if index($txt, $MANAGED_MARKER) >= 0;
        }
    }

    my $configured = ($has_header && $has_cf_proxy) ? 1 : 0;
    my $label = (-d File::Spec->catdir($base, 'ea-nginx') || -f File::Spec->catfile($conf_d, 'ea-nginx.conf'))
        ? 'NGINX (cPanel ea-nginx)'
        : 'NGINX';

    my $note;
    if ($configured) {
        $note = $managed ? "Configured via TrapGuard ($source_file)" : "Already configured ($source_file)";
    }
    elsif ($has_header && !$has_cf_proxy) {
        $note = "real_ip_header already set in $source_file (add Cloudflare set_real_ip_from ranges there to avoid duplicate real_ip_header)";
    }
    else {
        $note = 'Cloudflare set_real_ip_from + real_ip_header CF-Connecting-IP not configured';
    }

    return {
        id          => 'nginx',
        label       => $label,
        configured  => $configured,
        managed     => $managed,
        source_file => $source_file,
        target_file => $target,
        module_ok   => 1,
        # Avoid creating duplicate real_ip_header directive if another file already defines real_ip_header
        can_install => (!$configured && !$has_header && -d $conf_d) ? 1 : 0,
        note        => $note,
    };
}

sub _inspect_lsws {
    my ($env, $earlier_servers) = @_;
    my $conf_dir = File::Spec->catdir($env->{lsws_dir}, 'conf');
    my $ols_conf = File::Spec->catfile($conf_dir, 'httpd_config.conf');
    my $ent_xml  = File::Spec->catfile($conf_dir, 'httpd_config.xml');

    my $is_ols = (-f $ols_conf && !-f $ent_xml) ? 1 : 0;
    my $file   = -f $ent_xml ? $ent_xml : (-f $ols_conf ? $ols_conf : undef);

    my ($configured, $note) = (0, 'Not configured for Cloudflare trusted proxy headers');
    if (defined $file && -f $file) {
        my $txt = TrapGuard::Config::read_text_file($file);
        my $proxy_on = ($txt =~ /<useIpInProxyHeader>\s*[123]\s*<\/useIpInProxyHeader>/i
                     || $txt =~ /^\s*useIpInProxyHeader\s+[123]\b/im) ? 1 : 0;
        my $has_cf_t = ($txt =~ /(?:173\.245\.48\.0\/20|104\.16\.0\.0\/13|162\.158\.0\.0\/15)T/i) ? 1 : 0;

        if ($proxy_on && $has_cf_t) {
            $configured = 1;
            $note       = "Trusted IP proxy header enabled ($file)";
        }
        elsif (!$is_ols && grep { $_->{id} =~ /^apache_/ && $_->{configured} } @{$earlier_servers}) {
            $configured = 1;
            $note       = 'Inherits Cloudflare mod_remoteip config from Apache';
        }
        elsif ($proxy_on) {
            $note = "useIpInProxyHeader is enabled in $file, but Cloudflare trusted CIDRs (T-suffixed) were not detected";
        }
        else {
            $note = 'Set "Use Client IP in Header" = "Trusted IP Only" and add Cloudflare T-suffixed CIDRs in WebAdmin';
        }
    }

    return {
        id          => $is_ols ? 'openlitespeed' : 'litespeed',
        label       => $is_ols ? 'OpenLiteSpeed' : 'LiteSpeed Enterprise (LSWS)',
        configured  => $configured,
        managed     => 0,
        source_file => $file,
        target_file => $file,
        module_ok   => 1,
        can_install => 0,    # Configured via WebAdmin or inherited from Apache on LSWS Enterprise
        note        => $note,
    };
}

sub _scan_apache_realip {
    my ($files) = @_;
    my ($has_header, $has_cf_proxy, $source_file, $managed) = (0, 0, undef, 0);

    for my $f (@{$files}) {
        my $txt   = TrapGuard::Config::read_text_file($f);
        my $clean = _strip_comments($txt);
        if ($clean =~ /\bRemoteIPHeader\s+(?:CF-Connecting-IP|X-Forwarded-For)\b/i) {
            $has_header  = 1;
            $source_file //= $f;
        }
        if ($clean =~ /\bRemoteIP(?:Trusted|Internal)Proxy\s+(?:173\.245\.48\.0\/20|104\.16\.0\.0\/13|162\.158\.0\.0\/15|2606:4700::\/32)\b/i) {
            $has_cf_proxy = 1;
            $source_file  = $f;
            $managed      = 1 if index($txt, $MANAGED_MARKER) >= 0;
        }
    }

    return (($has_header && $has_cf_proxy) ? 1 : 0, $source_file, $managed);
}

sub _apache_remoteip_module_present {
    my ($env, $flavor) = @_;
    if ($flavor eq 'cpanel') {
        for my $dir (@{$env->{cpanel_apache_mod_dirs} || []}) {
            return 1 if -e File::Spec->catfile($dir, 'mod_remoteip.so');
            if (-d $dir && opendir(my $dh, $dir)) {
                my @m = grep { /remoteip/i } readdir($dh);
                closedir $dh;
                return 1 if @m;
            }
        }
        return 0;
    }
    if ($flavor eq 'rpm') {
        my $base = $env->{rpm_httpd_dir};
        return 1 if -e File::Spec->catfile($base, 'modules', 'mod_remoteip.so')
                 || -e '/usr/lib64/httpd/modules/mod_remoteip.so';
        my $mod_d = File::Spec->catdir($base, 'conf.modules.d');
        if (-d $mod_d && opendir(my $dh, $mod_d)) {
            for my $f (readdir($dh)) {
                next unless $f =~ /\.conf\z/;
                my $txt = TrapGuard::Config::read_text_file(File::Spec->catfile($mod_d, $f));
                if ($txt =~ /^\s*LoadModule\s+remoteip_module\b/m) {
                    closedir $dh;
                    return 1;
                }
            }
            closedir $dh;
        }
        return 0;
    }
    return 0;
}

sub _collect_conf_files {
    my (@inputs) = @_;
    my (@files, %seen);
    for my $item (@inputs) {
        next unless defined $item && $item ne '';
        if (-f $item) {
            push @files, $item unless $seen{$item}++;
        }
        elsif (-d $item && opendir(my $dh, $item)) {
            for my $entry (sort readdir($dh)) {
                next if $entry =~ /\A\./;
                my $full = File::Spec->catfile($item, $entry);
                next unless -f $full;
                next unless $entry =~ /\.(?:conf|load)\z/i || $item =~ /sites-enabled\z/;
                push @files, $full unless $seen{$full}++;
            }
            closedir $dh;
        }
    }
    return @files;
}

sub _strip_comments {
    my ($txt) = @_;
    return '' unless defined $txt;
    $txt =~ s/^\s*#.*$//mg;
    return $txt;
}

# ---------------------------------------------------------------------------
# Safe Installer & Remover (always runs configtest before reload, rolls back on error)
# ---------------------------------------------------------------------------

sub install {
    my (%opts) = @_;
    my $env        = { %{_default_env()}, %opts };
    my $cache_file = $opts{cloudflare_file};
    my $cidrs      = TrapGuard::IP::cloudflare_cidrs($cache_file);
    my $det        = detect(%{$env});

    my @results;
    for my $srv (@{$det->{servers}}) {
        if ($srv->{configured} && !$srv->{managed} && !$opts{refresh_only}) {
            push @results, { server => $srv->{label}, status => 'already_configured', message => $srv->{note} };
            next;
        }
        if ($opts{refresh_only} && !$srv->{managed}) {
            next;
        }
        if (!$srv->{can_install} && !$srv->{managed}) {
            push @results, { server => $srv->{label}, status => 'manual_required', message => $srv->{note} };
            next;
        }

        if ($srv->{id} eq 'apache_cpanel') {
            push @results, _install_apache_cpanel($env, $srv, $cidrs);
        }
        elsif ($srv->{id} eq 'apache_deb') {
            push @results, _install_apache_deb($env, $srv, $cidrs);
        }
        elsif ($srv->{id} eq 'apache_rpm') {
            push @results, _install_apache_rpm($env, $srv, $cidrs);
        }
        elsif ($srv->{id} eq 'nginx') {
            push @results, _install_nginx($env, $srv, $cidrs);
        }
    }

    if (!@results) {
        return (0, 'No supported Apache or NGINX server detected to configure.', \@results);
    }

    my @failed    = grep { $_->{status} eq 'error' } @results;
    my @installed = grep { $_->{status} eq 'installed' } @results;
    my $summary   = join(' | ', map { "$_->{server}: $_->{message}" } @results);
    return (@failed ? 0 : 1, $summary, \@results);
}

sub remove {
    my (%opts) = @_;
    my $env = { %{_default_env()}, %opts };
    my $det = detect(%{$env});
    my @results;

    for my $srv (@{$det->{servers}}) {
        next unless $srv->{managed};
        my $target = $srv->{target_file};
        my $link   = $srv->{enable_link};

        unlink $link   if defined $link   && (-l $link || -f $link);
        unlink $target if defined $target && -f $target;

        my ($ok, $msg) = _test_and_reload($env, $srv->{id});
        push @results, {
            server  => $srv->{label},
            status  => $ok ? 'removed' : 'error',
            message => $ok ? "Removed $target and reloaded" : "Removed $target, reload warning: $msg",
        };
    }

    if (!@results) {
        return (1, 'No TrapGuard-managed Cloudflare Real-IP configs were present.', \@results);
    }

    my @failed = grep { $_->{status} eq 'error' } @results;
    my $summary = join(' | ', map { "$_->{server}: $_->{message}" } @results);
    return (@failed ? 0 : 1, $summary, \@results);
}

sub _install_apache_cpanel {
    my ($env, $srv, $cidrs) = @_;

    # Install ea-apache24-mod_remoteip if missing
    if (!$srv->{module_ok}) {
        my $pkg_bin = _find_cmd('dnf', 'yum', 'apt-get');
        if ($pkg_bin) {
            my @cmd = ($pkg_bin =~ /apt-get\z/)
                ? ($pkg_bin, 'install', '-y', 'ea-apache24-mod-remoteip')
                : ($pkg_bin, 'install', '-y', 'ea-apache24-mod_remoteip');
            my ($rc, $out) = _run_cmd($env, @cmd);
            if ($rc != 0) {
                return {
                    server  => $srv->{label},
                    status  => 'error',
                    message => "Failed installing ea-apache24-mod_remoteip ($out). Install it in WHM EasyApache 4 first.",
                };
            }
        }
        elsif (!$env->{runner}) {
            return {
                server  => $srv->{label},
                status  => 'error',
                message => 'mod_remoteip is not installed. Enable mod_remoteip in WHM -> EasyApache 4 first.',
            };
        }
    }

    my $target  = $srv->{target_file};
    my $had_old = -f $target;
    my $old_txt = $had_old ? TrapGuard::Config::read_text_file($target) : undef;

    TrapGuard::Config::write_file_atomic($target, generate_apache_conf($cidrs), 0644);

    my ($ok, $msg) = _test_and_reload($env, 'apache_cpanel');
    if (!$ok) {
        _rollback_file($target, $had_old, $old_txt);
        return { server => $srv->{label}, status => 'error', message => "Config test failed (rolled back safely): $msg" };
    }
    return { server => $srv->{label}, status => 'installed', message => "Installed $target and reloaded Apache" };
}

sub _install_apache_deb {
    my ($env, $srv, $cidrs) = @_;

    if (!$srv->{module_ok}) {
        my $a2enmod = _find_cmd('a2enmod');
        if ($a2enmod || $env->{runner}) {
            my ($rc, $out) = _run_cmd($env, $a2enmod || 'a2enmod', 'remoteip');
            if ($rc != 0) {
                return { server => $srv->{label}, status => 'error', message => "a2enmod remoteip failed: $out" };
            }
        }
    }

    my $target  = $srv->{target_file};
    my $link    = $srv->{enable_link};
    my $had_old = -f $target;
    my $old_txt = $had_old ? TrapGuard::Config::read_text_file($target) : undef;
    my $had_lnk = (-l $link || -f $link) ? 1 : 0;

    TrapGuard::Config::write_file_atomic($target, generate_apache_conf($cidrs), 0644);
    if (!$had_lnk) {
        make_path(dirname($link), { mode => 0755 }) unless -d dirname($link);
        symlink("../conf-available/$MANAGED_FILENAME", $link) or do {
            _rollback_file($target, $had_old, $old_txt);
            return { server => $srv->{label}, status => 'error', message => "Failed enabling $link: $!" };
        };
    }

    my ($ok, $msg) = _test_and_reload($env, 'apache_deb');
    if (!$ok) {
        unlink $link unless $had_lnk;
        _rollback_file($target, $had_old, $old_txt);
        return { server => $srv->{label}, status => 'error', message => "apache2ctl -t failed (rolled back safely): $msg" };
    }
    return { server => $srv->{label}, status => 'installed', message => "Installed $target and reloaded Apache" };
}

sub _install_apache_rpm {
    my ($env, $srv, $cidrs) = @_;
    my $target  = $srv->{target_file};
    my $had_old = -f $target;
    my $old_txt = $had_old ? TrapGuard::Config::read_text_file($target) : undef;

    TrapGuard::Config::write_file_atomic($target, generate_apache_conf($cidrs), 0644);

    my ($ok, $msg) = _test_and_reload($env, 'apache_rpm');
    if (!$ok) {
        _rollback_file($target, $had_old, $old_txt);
        return { server => $srv->{label}, status => 'error', message => "httpd -t failed (rolled back safely): $msg" };
    }
    return { server => $srv->{label}, status => 'installed', message => "Installed $target and reloaded httpd" };
}

sub _install_nginx {
    my ($env, $srv, $cidrs) = @_;
    my $target  = $srv->{target_file};
    my $had_old = -f $target;
    my $old_txt = $had_old ? TrapGuard::Config::read_text_file($target) : undef;

    TrapGuard::Config::write_file_atomic($target, generate_nginx_conf($cidrs), 0644);

    my ($ok, $msg) = _test_and_reload($env, 'nginx');
    if (!$ok) {
        _rollback_file($target, $had_old, $old_txt);
        return { server => $srv->{label}, status => 'error', message => "nginx -t failed (rolled back safely): $msg" };
    }
    return { server => $srv->{label}, status => 'installed', message => "Installed $target and reloaded NGINX" };
}

sub _rollback_file {
    my ($path, $had_old, $old_txt) = @_;
    if ($had_old && defined $old_txt) {
        eval { TrapGuard::Config::write_file_atomic($path, $old_txt, 0644); };
    }
    else {
        unlink $path if -f $path;
    }
}

sub _test_and_reload {
    my ($env, $id) = @_;

    if ($id eq 'nginx') {
        my $nginx = _find_cmd('nginx') || ($env->{runner} ? 'nginx' : undef);
        return (0, 'nginx binary not found') unless $nginx;
        my ($rc, $out) = _run_cmd($env, $nginx, '-t');
        return (0, _clean_out($out)) if $rc != 0;

        my $sc = _find_cmd('systemctl');
        if ($sc || $env->{runner}) {
            my ($rrc, $rout) = _run_cmd($env, $sc || 'systemctl', 'reload', 'nginx');
            return (1, 'ok') if $rrc == 0;
        }
        my ($rrc2, $rout2) = _run_cmd($env, $nginx, '-s', 'reload');
        return ($rrc2 == 0 ? 1 : 0, _clean_out($rout2));
    }

    if ($id eq 'apache_cpanel') {
        my $httpd = _find_cmd('httpd', 'apachectl') || ($env->{runner} ? 'httpd' : undef);
        return (0, 'httpd binary not found') unless $httpd;
        my ($rc, $out) = _run_cmd($env, $httpd, '-t');
        return (0, _clean_out($out)) if $rc != 0;

        if (-x '/usr/local/cpanel/scripts/restartsrv_httpd' || $env->{runner}) {
            my $cmd = -x '/usr/local/cpanel/scripts/restartsrv_httpd'
                ? '/usr/local/cpanel/scripts/restartsrv_httpd'
                : 'systemctl';
            my @args = ($cmd =~ /restartsrv_httpd/) ? ('--graceful') : ('reload', 'httpd');
            my ($rrc, $rout) = _run_cmd($env, $cmd, @args);
            return ($rrc == 0 ? 1 : 0, _clean_out($rout));
        }
        my ($rrc2, $rout2) = _run_cmd($env, $httpd, '-k', 'graceful');
        return ($rrc2 == 0 ? 1 : 0, _clean_out($rout2));
    }

    if ($id eq 'apache_deb') {
        my $a2 = _find_cmd('apache2ctl', 'apachectl') || ($env->{runner} ? 'apache2ctl' : undef);
        return (0, 'apache2ctl binary not found') unless $a2;
        my ($rc, $out) = _run_cmd($env, $a2, '-t');
        return (0, _clean_out($out)) if $rc != 0;

        my $sc = _find_cmd('systemctl');
        my ($rrc, $rout) = ($sc || $env->{runner})
            ? _run_cmd($env, $sc || 'systemctl', 'reload', 'apache2')
            : _run_cmd($env, $a2, 'graceful');
        return ($rrc == 0 ? 1 : 0, _clean_out($rout));
    }

    if ($id eq 'apache_rpm') {
        my $httpd = _find_cmd('httpd', 'apachectl') || ($env->{runner} ? 'httpd' : undef);
        return (0, 'httpd binary not found') unless $httpd;
        my ($rc, $out) = _run_cmd($env, $httpd, '-t');
        return (0, _clean_out($out)) if $rc != 0;

        my $sc = _find_cmd('systemctl');
        my ($rrc, $rout) = ($sc || $env->{runner})
            ? _run_cmd($env, $sc || 'systemctl', 'reload', 'httpd')
            : _run_cmd($env, $httpd, '-k', 'graceful');
        return ($rrc == 0 ? 1 : 0, _clean_out($rout));
    }

    return (0, "Unsupported server type: $id");
}

sub _clean_out {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/\s+/ /g;
    $s =~ s/\A\s+|\s+\z//g;
    return substr($s, 0, 260);
}

sub _find_cmd {
    my (@names) = @_;
    my @dirs = ('/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/local/bin');
    if ($ENV{PATH}) {
        push @dirs, grep { $_ ne '' } split /:+/, $ENV{PATH};
    }
    for my $name (@names) {
        for my $d (@dirs) {
            my $p = File::Spec->catfile($d, $name);
            return $p if -x $p;
        }
    }
    return undef;
}

sub _run_cmd {
    my ($env, @cmd) = @_;
    if (ref($env->{runner}) eq 'CODE') {
        return $env->{runner}->(@cmd);
    }
    my $bin = $cmd[0];
    return (127, "Command not executable: $bin") unless defined $bin && -x $bin;

    pipe(my $rfh, my $wfh) or return (1, "pipe failed: $!");
    my $pid = fork();
    if (!defined $pid) {
        close $rfh; close $wfh;
        return (1, "fork failed: $!");
    }
    if ($pid == 0) {
        close $rfh;
        open(STDIN,  '<', '/dev/null');
        open(STDOUT, '>&', $wfh) or POSIX::_exit(126);
        open(STDERR, '>&', $wfh) or POSIX::_exit(126);
        close $wfh;
        { no warnings 'exec'; exec { $bin } @cmd; }
        print STDERR "exec($bin) failed: $!\n";
        POSIX::_exit(127);
    }
    close $wfh;
    my $out = '';
    eval {
        local $SIG{ALRM} = sub { die "TIMEOUT\n" };
        alarm(60);
        while (my $line = <$rfh>) {
            $out .= $line if length($out) < 8192;
        }
        alarm(0);
    };
    my $err = $@;
    alarm(0);
    close $rfh;
    if ($err && $err eq "TIMEOUT\n") {
        kill('TERM', $pid);
        select(undef, undef, undef, 0.2);
        kill('KILL', $pid) if waitpid($pid, WNOHANG) == 0;
        waitpid($pid, 0);
        return (124, 'Command timed out');
    }
    waitpid($pid, 0);
    return ($? >> 8, $out);
}

# Detect Cloudflare Tunnel (cloudflared) local loopback proxy configuration (#534)
sub detect_cloudflared_tunnel {
    my (%opts) = @_;
    my @paths = ref($opts{config_paths}) eq 'ARRAY'
        ? @{$opts{config_paths}}
        : ('/etc/cloudflared/config.yml', '/etc/cloudflared/config.yaml', '/root/.cloudflared/config.yml');
    for my $p (@paths) {
        next unless -f $p;
        my $txt = TrapGuard::Config::read_text_file($p);
        if ($txt =~ /\b(?:tunnel|ingress)\s*:/i) {
            return { detected => 1, config_path => $p, note => "Cloudflare Tunnel (cloudflared) detected at $p — trust CF-Connecting-IP from 127.0.0.1/::1" };
        }
    }
    return { detected => 0, config_path => '', note => 'No local cloudflared tunnel configuration detected' };
}

# Multi-CDN Real-IP auto-configurator snippet generator for Fastly, Akamai, CloudFront, BunnyCDN, Sucuri & Cloudflare (#518, #1236)
my %CDN_REALIP_PROFILES = (
    cloudflare => {
        header => 'CF-Connecting-IP',
        cidrs  => ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'],
    },
    fastly => {
        header => 'Fastly-Client-IP',
        cidrs  => ['23.235.32.0/20', '43.249.72.0/22', '103.244.50.0/24', '104.156.80.0/20', '151.101.0.0/16', '157.52.64.0/18', '167.82.0.0/17', '199.232.0.0/16', '2a04:4e40::/32', '2a04:4e42::/32'],
    },
    cloudfront => {
        header => 'X-Forwarded-For',
        cidrs  => ['13.32.0.0/15', '13.224.0.0/14', '52.84.0.0/15', '54.182.0.0/16', '54.230.0.0/16', '99.84.0.0/16', '130.176.0.0/16', '143.204.0.0/16', '205.251.192.0/19', '2600:9000::/28'],
    },
    bunnycdn => {
        header => 'X-Forwarded-For',
        cidrs  => ['89.187.160.0/19', '185.93.0.0/22', '185.152.64.0/22', '194.169.175.0/24', '2a02:6ea0::/32'],
    },
    sucuri => {
        header => 'X-Sucuri-ClientIP',
        cidrs  => ['192.88.134.0/23', '185.93.228.0/22', '66.248.200.0/22', '208.109.0.0/22', '2a02:fe80::/29'],
    },
    akamai => {
        header => 'True-Client-IP',
        cidrs  => ['23.0.0.0/12', '23.32.0.0/11', '23.64.0.0/14', '104.64.0.0/10', '184.24.0.0/13'],
    },
);

sub render_cdn_realip_snippet {
    my ($provider, $server_type) = @_;
    my $p = $CDN_REALIP_PROFILES{lc($provider // '')} or return undef;
    $server_type = lc($server_type || 'nginx');
    if ($server_type eq 'apache') {
        my @lines = (
            "# TrapGuard Multi-CDN Real-IP ($provider — Apache mod_remoteip)",
            "RemoteIPHeader $p->{header}",
            (map { "RemoteIPTrustedProxy $_" } @{$p->{cidrs}}),
        );
        return join("\n", @lines) . "\n";
    }
    my @lines = (
        "# TrapGuard Multi-CDN Real-IP ($provider — NGINX ngx_http_realip_module)",
        (map { "set_real_ip_from $_;" } @{$p->{cidrs}}),
        "real_ip_header $p->{header};",
        "real_ip_recursive on;",
    );
    return join("\n", @lines) . "\n";
}

# Automatic detection of cpanel-nginx reverse proxy X-Real-IP headers (#594)
sub detect_cpanel_nginx_realip {
    my (%opts) = @_;
    my $paths = $opts{config_paths} || ['/etc/nginx/conf.d/ea-nginx.conf', '/etc/nginx/ea-nginx/settings.json', '/etc/nginx/nginx.conf'];
    for my $p (@{$paths}) {
        next unless -f $p;
        my $txt = TrapGuard::Config::read_text_file($p);
        if ($txt =~ /X-Real-IP|ea-nginx|cpanel/i) {
            my $has_realip = ($txt =~ /set_real_ip_from|real_ip_header|X-Real-IP/i) ? 1 : 0;
            return { detected => 1, config_path => $p, realip_configured => $has_realip };
        }
    }
    return { detected => 0, config_path => '', realip_configured => 0 };
}

# LiteSpeed WebADC / LSCache real-client-IP header verification (#584)
sub check_litespeed_realip {
    my (%opts) = @_;
    my $paths = $opts{config_paths} || ['/usr/local/lsws/conf/httpd_config.xml', '/usr/local/lsws/conf/httpd_config.conf'];
    for my $p (@{$paths}) {
        next unless -f $p;
        my $txt = TrapGuard::Config::read_text_file($p);
        my $use_ip = ($txt =~ /<useIpInProxyHeader>\s*[123]\s*<\/useIpInProxyHeader>|useIpInProxyHeader\s+[123]/i) ? 1 : 0;
        return { detected => 1, config_path => $p, use_ip_in_proxy_header => $use_ip };
    }
    return { detected => 0, config_path => '', use_ip_in_proxy_header => 0 };
}

1;
