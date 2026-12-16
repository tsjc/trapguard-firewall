package TrapGuard::LogDiscovery;

use strict;
use warnings;
use File::Spec ();

# Exhaustive automatic web-access log location & platform detector across:
#   - cPanel / WHM (Apache EA4, LiteSpeed Enterprise, legacy Apache, ea-nginx)
#   - Plesk Obsidian / Onyx (/var/www/vhosts/system/*/logs)
#   - DirectAdmin (/var/log/httpd/domains, /var/log/nginx/domains, /var/log/litespeed/domains)
#   - CyberPanel / OpenLiteSpeed (/usr/local/lsws/logs, /home/*/logs)
#   - Virtualmin / Webmin (/var/log/virtualmin)
#   - HestiaCP / VestaCP (/var/log/nginx/domains, /var/log/apache2/domains)
#   - aaPanel / BT Panel (/www/wwwlogs)
#   - RunCloud / CloudPanel (/home/*/logs/nginx, /home/*/logs/apache2)
#   - Standalone Linux (NGINX, Apache deb/ubuntu, httpd RHEL/Alma/Rocky, LiteSpeed/OLS)

sub detect_platform {
    my (%opts) = @_;
    my $root = $opts{root} // '';
    my $p = sub { $root eq '' ? $_[0] : File::Spec->catfile($root, $_[0]) };

    my $panel = 'Standalone Linux';
    if (-d $p->('/var/cpanel') && (-x $p->('/usr/local/cpanel/bin/register_appconfig') || -f $p->('/usr/local/cpanel/version'))) {
        $panel = 'cPanel/WHM';
    }
    elsif (-f $p->('/usr/local/psa/version') || -d $p->('/var/www/vhosts/system')) {
        $panel = 'Plesk';
    }
    elsif (-d $p->('/usr/local/directadmin')) {
        $panel = 'DirectAdmin';
    }
    elsif (-d $p->('/usr/local/CyberCP')) {
        $panel = 'CyberPanel';
    }
    elsif (-d $p->('/var/log/virtualmin')) {
        $panel = 'Virtualmin';
    }
    elsif (-d $p->('/usr/local/hestia')) {
        $panel = 'HestiaCP';
    }
    elsif (-d $p->('/www/wwwlogs')) {
        $panel = 'aaPanel';
    }
    elsif (-d $p->('/home/clp')) {
        $panel = 'CloudPanel';
    }

    my @servers;
    push @servers, 'Apache EA4 / LiteSpeed' if -d $p->('/etc/apache2/logs/domlogs');
    push @servers, 'cPanel ea-nginx'        if -d $p->('/var/log/nginx/domains') && $panel eq 'cPanel/WHM';
    push @servers, 'NGINX'                  if -d $p->('/var/log/nginx') && !($panel eq 'cPanel/WHM' && -d $p->('/var/log/nginx/domains'));
    push @servers, 'Apache (deb)'           if -d $p->('/var/log/apache2') && !-d $p->('/etc/apache2/logs/domlogs');
    push @servers, 'Apache (rpm)'           if -d $p->('/var/log/httpd');
    if (-d $p->('/usr/local/lsws/logs') || -d $p->('/var/log/lsws') || -d $p->('/var/log/openlitespeed')) {
        my $is_ols = (-x $p->('/usr/local/lsws/bin/openlitespeed') || -f $p->('/usr/local/lsws/conf/httpd_config.conf') || -d $p->('/var/log/openlitespeed')) ? 1 : 0;
        push @servers, ($is_ols ? 'OpenLiteSpeed' : 'LiteSpeed Enterprise');
    }

    my $label = @servers ? "$panel (" . join(' + ', @servers) . ")" : $panel;
    return {
        panel      => $panel,
        webservers => \@servers,
        label      => $label,
    };
}

sub discover_log_sources {
    my (%opts) = @_;
    my $root = $opts{root} // '';
    my $p = sub { $root eq '' ? $_[0] : File::Spec->catfile($root, $_[0]) };

    my (@dirs, @files, @sources, %seen_d, %seen_f);

    my $add_dir = sub {
        my ($path, $tag) = @_;
        my $real = $p->($path);
        return unless -d $real;
        # Deduplicate symlink aliases (e.g. /var/log/apache2/domlogs -> /etc/apache2/logs/domlogs)
        my @st = stat($real);
        my $ino_key = @st ? "$st[0]:$st[1]" : $real;
        return if $seen_d{$ino_key}++ || $seen_d{$real}++;
        push @dirs, $real;
        push @sources, { type => 'dir', path => $real, tag => $tag };
    };

    my $add_glob_dir = sub {
        my ($glob_pat, $tag) = @_;
        my $real_pat = $p->($glob_pat);
        my @matches = grep { -d $_ } glob($real_pat);
        return unless @matches;
        return if $seen_d{$real_pat}++;
        push @dirs, $real_pat;
        push @sources, { type => 'glob_dir', path => $real_pat, tag => $tag, matched => scalar(@matches) };
    };

    my $add_file = sub {
        my ($path, $tag) = @_;
        my $real = $p->($path);
        return unless -f $real;
        my @st = stat($real);
        my $ino_key = @st ? "$st[0]:$st[1]" : $real;
        return if $seen_f{$ino_key}++ || $seen_f{$real}++;
        push @files, $real;
        push @sources, { type => 'file', path => $real, tag => $tag };
    };

    # 1. cPanel / WHM (Apache EA4, LiteSpeed Enterprise, legacy Apache, ea-nginx)
    $add_dir->('/etc/apache2/logs/domlogs', 'cPanel EA4 / LiteSpeed domlogs');
    $add_dir->('/var/log/apache2/domlogs',  'cPanel domlogs');
    $add_dir->('/usr/local/apache/domlogs', 'cPanel legacy domlogs');
    $add_file->('/etc/apache2/logs/access_log', 'cPanel Apache main access_log');
    $add_dir->('/var/log/nginx/domains',    'cPanel ea-nginx / panel nginx domains');

    # 2. Plesk per-domain logs (glob automatically tracks newly added Plesk domains!)
    $add_glob_dir->('/var/www/vhosts/system/*/logs', 'Plesk per-domain logs');

    # 3. DirectAdmin / HestiaCP / VestaCP / Virtualmin / aaPanel
    $add_dir->('/var/log/httpd/domains',     'DirectAdmin Apache domains');
    $add_dir->('/var/log/apache2/domains',   'HestiaCP / VestaCP Apache domains');
    $add_dir->('/var/log/litespeed/domains', 'DirectAdmin LiteSpeed domains');
    $add_dir->('/var/log/virtualmin',        'Virtualmin per-domain logs');
    $add_dir->('/www/wwwlogs',               'aaPanel / BT Panel logs');

    # 4. CyberPanel / RunCloud / CloudPanel per-site home logs
    #    Only glob /home/* when one of those panels is actually installed (avoids
    #    triggering autofs/NFS hangs on /home on macOS or enterprise Linux hosts!)
    if (-d $p->('/home/clp') || -d $p->('/RunCloud') || -d $p->('/etc/runcloud')) {
        $add_glob_dir->('/home/*/logs/nginx',   'CloudPanel / RunCloud NGINX logs');
        $add_glob_dir->('/home/*/logs/apache2', 'RunCloud Apache logs');
    }
    if (-d $p->('/usr/local/CyberCP')) {
        $add_glob_dir->('/home/*/logs', 'CyberPanel per-site logs');
    }

    # 5. Standard standalone web servers (NGINX, Apache deb/rpm, LiteSpeed/OpenLiteSpeed)
    $add_dir->('/var/log/nginx',         'NGINX logs');
    $add_dir->('/var/log/apache2',       'Apache (Debian/Ubuntu) logs');
    $add_dir->('/var/log/httpd',         'Apache (RHEL/Alma/Rocky) logs');
    $add_dir->('/usr/local/lsws/logs',   'LiteSpeed / OpenLiteSpeed logs');
    $add_dir->('/var/log/lsws',          'LiteSpeed / OLS logs');
    $add_dir->('/var/log/openlitespeed', 'OpenLiteSpeed logs');
    $add_glob_dir->('/usr/local/lsws/*/logs', 'OpenLiteSpeed per-vhost logs');
    $add_dir->('/var/log/caddy',         'Caddy logs');
    $add_dir->('/var/log/websites',      'Custom websites logs');
    $add_dir->('/var/wwwlogs',           'Custom wwwlogs');

    # Single-file main access logs (deduplicated against watched dirs when already inside)
    $add_file->('/var/log/nginx/access.log',              'NGINX main access.log');
    $add_file->('/var/log/apache2/access.log',            'Apache deb access.log');
    $add_file->('/var/log/apache2/other_vhosts_access.log','Apache deb vhosts access.log');
    $add_file->('/var/log/httpd/access_log',              'Apache rpm access_log');
    $add_file->('/var/log/httpd/ssl_access_log',          'Apache rpm ssl_access_log');
    $add_file->('/usr/local/lsws/logs/access.log',        'LiteSpeed access.log');
    $add_file->('/var/log/varnish/varnishncsa.log',       'Varnish NCSA access log');
    $add_file->('/var/log/haproxy.log',                   'HAProxy HTTP log');

    my $plat = detect_platform(root => $root);
    return {
        platform    => $plat,
        watch_dirs  => \@dirs,
        watch_files => \@files,
        sources     => \@sources,
    };
}

# Graceful handling of NFS/FUSE/autofs network mounts during log discovery (#1087)
sub is_network_or_virtual_fs {
    my ($path, $mounts_file) = @_;
    return 0 unless defined $path && $path ne '';
    $mounts_file //= '/proc/mounts';
    return 0 unless -r $mounts_file;
    my ($best_mp, $best_fs) = ('', '');
    if (open my $fh, '<', $mounts_file) {
        while (my $ln = <$fh>) {
            my (undef, $mp, $fstype) = split /\s+/, $ln, 4;
            next unless defined $mp && defined $fstype;
            if ($path eq $mp || index($path, ($mp eq '/' ? '/' : "$mp/")) == 0) {
                if (length($mp) > length($best_mp)) {
                    ($best_mp, $best_fs) = ($mp, lc($fstype));
                }
            }
        }
        close $fh;
    }
    return ($best_fs =~ /\A(?:nfs|nfs4|cifs|smb3|smbfs|fuse(?:\..*)?|autofs|sshfs|glusterfs|ceph)\z/) ? 1 : 0;
}

# cPanel API2 / UAPI domain inventory fallback when userdata files are customized (#592)
sub discover_cpanel_uapi_domains {
    my (%opts) = @_;
    my $raw = $opts{json_output};
    if (!defined $raw && -x '/usr/sbin/whmapi1') {
        if (open my $fh, '-|', '/usr/sbin/whmapi1', '--output=json', 'get_domain_info') {
            local $/;
            $raw = <$fh>;
            close $fh;
        }
    }
    return [] unless defined $raw && $raw ne '';
    my ($data) = TrapGuard::Config::decode_json_safe($raw, max_bytes => 4_194_304);
    return [] unless ref($data) eq 'HASH' && ref($data->{data}) eq 'HASH' && ref($data->{data}{domains}) eq 'ARRAY';
    my @out;
    for my $d (@{$data->{data}{domains}}) {
        next unless ref($d) eq 'HASH' && ($d->{domain} // '') ne '';
        push @out, {
            domain  => lc($d->{domain}),
            user    => ($d->{user} // ''),
            docroot => ($d->{docroot} // ''),
        };
    }
    return \@out;
}

# CloudLinux LVE resource-isolation awareness (#586)
sub detect_cloudlinux_lve {
    my (%opts) = @_;
    my $lve_proc = defined $opts{lve_proc} ? $opts{lve_proc} : '/proc/lve/list';
    my $cagefs   = defined $opts{cagefs_bin} ? $opts{cagefs_bin} : '/usr/sbin/cagefsctl';
    my $has_lve  = (-r $lve_proc) ? 1 : 0;
    my $has_cage = (-x $cagefs) ? 1 : 0;
    return {
        cloudlinux_lve => $has_lve,
        cagefs_enabled => $has_cage,
        advice         => ($has_lve ? 'Run trapguardd outside LVE limits (root/systemd slice) so tenant CPU caps never throttle log tailing' : 'Standard Linux kernel'),
    };
}

1;
