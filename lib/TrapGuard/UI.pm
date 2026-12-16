package TrapGuard::UI;

use strict;
use warnings;
use Digest::SHA qw(hmac_sha256_hex sha256_hex);
use JSON::PP ();
use POSIX qw(strftime uname);

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::RuleEngine ();
use TrapGuard::LogParser ();
use TrapGuard::CSF ();
use TrapGuard::Firewall ();
use TrapGuard::CloudflareRealIP ();
use TrapGuard::MasterClient ();
use TrapGuard::Honeypot ();

sub html_escape {
    my ($str) = @_;
    return '' unless defined $str;
    $str =~ s/&/&amp;/g;
    $str =~ s/</&lt;/g;
    $str =~ s/>/&gt;/g;
    $str =~ s/"/&quot;/g;
    $str =~ s/'/&#39;/g;
    return $str;
}

sub url_decode {
    my ($str) = @_;
    return '' unless defined $str;
    $str =~ tr/+/ /;
    $str =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    return $str;
}

sub parse_query_string {
    my ($raw) = @_;
    my %params;
    return \%params unless defined $raw && $raw ne '';

    for my $pair (split /&/, $raw) {
        next if $pair eq '';
        my ($k, $v) = split /=/, $pair, 2;
        $k = url_decode($k);
        $v = url_decode(defined $v ? $v : '');
        $params{$k} = $v;
    }
    return \%params;
}

sub read_cgi_params {
    my (%opts) = @_;
    my $method = uc($opts{method} // $ENV{REQUEST_METHOD} // 'GET');
    my $qs     = $opts{query_string} // $ENV{QUERY_STRING} // '';
    my $params = parse_query_string($qs);

    if ($method eq 'POST') {
        my $body = $opts{body};
        if (!defined $body) {
            my $len = int($ENV{CONTENT_LENGTH} || 0);
            $len = 1048576 if $len > 1048576;    # 1 MB safety cap
            $body = '';
            if ($len > 0) {
                read(STDIN, $body, $len);
            }
        }
        my $post = parse_query_string($body);
        for my $k (keys %{$post}) {
            $params->{$k} = $post->{$k};
        }
    }

    return ($method, $params);
}

sub _load_or_create_secret {
    my ($paths) = @_;
    my $file = $paths->{secret_file};
    if (defined $file && -f $file) {
        my $s = TrapGuard::Config::read_text_file($file);
        $s =~ s/\s+//g;
        return $s if length($s) >= 32;
    }

    my $entropy = '';
    if (open my $ur, '<', '/dev/urandom') {
        binmode($ur);
        read($ur, $entropy, 32);
        close $ur;
    }
    $entropy .= join(':', $$, time(), rand(), $0);
    my $secret = sha256_hex($entropy);

    if (defined $file && $file ne '') {
        eval { TrapGuard::Config::write_file_atomic($file, "$secret\n", 0600); };
    }
    return $secret;
}

sub csrf_token {
    my ($paths, $session_key) = @_;
    $session_key //= $ENV{cp_security_token} || $ENV{REMOTE_USER} || 'whm-root';
    my $secret = _load_or_create_secret($paths);
    return hmac_sha256_hex($session_key, $secret);
}

sub verify_csrf {
    my ($paths, $provided, $session_key) = @_;
    return 0 unless defined $provided && $provided ne '';
    my $expected = csrf_token($paths, $session_key);
    return 0 if length($provided) != length($expected);

    my $diff = 0;
    for my $i (0 .. length($expected) - 1) {
        $diff |= ord(substr($provided, $i, 1)) ^ ord(substr($expected, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

sub daemon_status {
    my ($paths) = @_;
    my $pid;
    my $running = 0;

    if (defined $paths->{pid_file} && -f $paths->{pid_file}) {
        my $raw = TrapGuard::Config::read_text_file($paths->{pid_file});
        if ($raw =~ /\A\s*(\d+)\s*\z/) {
            $pid = int($1);
            $running = ($pid > 0 && kill(0, $pid)) ? 1 : 0;
        }
    }

    my $telemetry = {};
    if (defined $paths->{status_file} && -f $paths->{status_file}) {
        my $raw = TrapGuard::Config::read_text_file($paths->{status_file});
        my $parsed = eval { JSON::PP->new->utf8->decode($raw) };
        $telemetry = $parsed if ref($parsed) eq 'HASH';
    }

    return {
        running   => $running,
        pid       => $pid,
        telemetry => $telemetry,
    };
}

sub reload_daemon {
    my ($paths) = @_;
    my $st = daemon_status($paths);
    if (!$st->{running} || !$st->{pid}) {
        return (0, 'TrapGuard daemon is not currently running (saved changes will apply when started)');
    }
    if (kill('HUP', $st->{pid})) {
        return (1, "Sent reload signal (SIGHUP) to TrapGuard daemon (PID $st->{pid})");
    }
    return (0, "Failed sending SIGHUP to PID $st->{pid}: $!");
}

sub _format_web_roots_text {
    my ($web_roots) = @_;
    return '' unless ref($web_roots) eq 'ARRAY';
    my @lines;
    for my $wr (@{$web_roots}) {
        if (ref($wr) eq 'HASH') {
            my $dr  = $wr->{docroot} // '';
            my $dom = $wr->{domain}  // '';
            next if $dr eq '';
            push @lines, ($dom ne '' ? "$dom=$dr" : $dr);
        }
        elsif (defined $wr && !ref($wr) && $wr ne '') {
            push @lines, $wr;
        }
    }
    return join("\n", @lines);
}

sub _parse_web_roots_text {
    my ($text) = @_;
    my @out;
    for my $raw (split /\r?\n/, (defined $text ? $text : '')) {
        my $line = $raw;
        $line =~ s/#.*\z//;
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '';

        if ($line =~ m{\A([^=\s]+)\s*=\s*(/\S+)\z}) {
            push @out, { domain => $1, docroot => $2 };
        }
        else {
            push @out, $line;
        }
    }
    return \@out;
}

sub _detect_webservers {
    my @found;
    push @found, 'cPanel Apache (EA4) / LiteSpeed' if -d '/etc/apache2/logs/domlogs';
    push @found, 'cPanel ea-nginx'                 if -d '/var/log/nginx/domains';
    push @found, 'NGINX'                           if -d '/var/log/nginx' && !-d '/var/log/nginx/domains';
    push @found, 'Apache (Debian/Ubuntu)'          if -d '/var/log/apache2';
    push @found, 'Apache (RHEL/Alma/Rocky)'        if -d '/var/log/httpd';
    push @found, 'LiteSpeed / OpenLiteSpeed'       if -d '/usr/local/lsws/logs' || -d '/var/log/lsws';
    return \@found;
}

sub _read_log_tail {
    my ($file, $max_lines) = @_;
    $max_lines ||= 80;
    return [] unless defined $file && -f $file;
    open my $fh, '<', $file or return [];
    my @lines = <$fh>;
    close $fh;
    if (@lines > $max_lines) {
        @lines = @lines[ (@lines - $max_lines) .. $#lines ];
    }
    s/\r?\n\z// for @lines;
    return \@lines;
}

sub handle_request {
    my (%opts) = @_;
    my $paths       = $opts{paths} || TrapGuard::Config::default_paths();
    my ($method, $params) = read_cgi_params(
        method       => $opts{method},
        query_string => $opts{query_string},
        body         => $opts{body},
    );
    my $mode        = $opts{mode} || 'whm';
    my $base_url    = $opts{base_url};
    my $auth_token  = $opts{auth_token};
    my $session_key = $opts{session_key} // $ENV{cp_security_token} // $ENV{REMOTE_USER} // 'whm-root';
    my $tab         = $params->{tab} || 'activity';
    $tab = 'activity' unless $tab =~ /\A(?:activity|rules|allowlist|honeypot|settings|system)\z/;

    my $cfg = TrapGuard::Config::load_config($paths->{config_file});
    my @alerts;
    my $test_result;

    if ($method eq 'POST') {
        my $action = $params->{action} || '';
        if (!verify_csrf($paths, $params->{csrf_token}, $session_key)) {
            push @alerts, { type => 'danger', text => 'Security token verification failed. Please reload the page and try again.' };
        }
        else {
            if ($action eq 'toggle_dry_run') {
                $cfg->{dry_run} = TrapGuard::Config::to_bool($cfg->{dry_run}) ? JSON::PP::false : JSON::PP::true;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                my $label = TrapGuard::Config::to_bool($cfg->{dry_run}) ? 'Dry-Run (Log Only)' : 'Active Firewall Blocking';
                push @alerts, { type => 'success', text => "Switched mode to $label. $rmsg" };
            }
            elsif ($action eq 'toggle_enabled') {
                $cfg->{enabled} = TrapGuard::Config::to_bool($cfg->{enabled}) ? JSON::PP::false : JSON::PP::true;
                $cfg->{paused_until} = 0;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                my $label = TrapGuard::Config::to_bool($cfg->{enabled}) ? 'Enabled' : 'Paused';
                push @alerts, { type => 'success', text => "TrapGuard detection is now $label. $rmsg" };
            }
            elsif ($action eq 'pause_15m') {
                $cfg->{paused_until} = time() + 900;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                push @alerts, { type => 'warning', text => "Paused blocking for 15 minutes (auto-resumes automatically). $rmsg" };
            }
            elsif ($action eq 'resume_now') {
                $cfg->{paused_until} = 0;
                $cfg->{enabled} = JSON::PP::true;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                push @alerts, { type => 'success', text => "Protection resumed immediately. $rmsg" };
            }
            elsif ($action eq 'undo_last_ban') {
                my $rec = TrapGuard::CSF::read_recent_blocks($paths->{history_file}, 1);
                if (@{$rec} && $rec->[0]{ip}) {
                    my $ip = $rec->[0]{ip};
                    my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $paths->{data_dir}, history_file => $paths->{history_file});
                    $fw->unban_ip($ip);
                    my $cur = TrapGuard::Config::read_text_file($paths->{allowlist_file});
                    if ($cur !~ /^\Q$ip\E(?:\s|#|$)/m) {
                        $cur .= "\n" if $cur ne '' && substr($cur, -1) ne "\n";
                        $cur .= "$ip  # Undo-last-ban + permanent allowlist\n";
                        TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $cur, 0640);
                    }
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Undid last ban and whitelisted $ip. $rmsg" };
                }
                else {
                    push @alerts, { type => 'warning', text => 'No recent ban found to undo.' };
                }
            }
            elsif ($action eq 'whitelist_my_ip') {
                my $my_ip = TrapGuard::IP::normalize_ip($ENV{REMOTE_ADDR} // '');
                if (!defined $my_ip) {
                    push @alerts, { type => 'warning', text => 'Could not determine your current IP address.' };
                }
                else {
                    my $current = TrapGuard::Config::read_text_file($paths->{allowlist_file});
                    if ($current !~ /^\Q$my_ip\E(?:\s|#|$)/m) {
                        $current .= "\n" if $current ne '' && substr($current, -1) ne "\n";
                        $current .= "$my_ip  # Whitelisted admin browser IP\n";
                        TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $current, 0640);
                    }
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Your IP ($my_ip) is permanently whitelisted. $rmsg" };
                }
            }
            elsif ($action eq 'apply_preset') {
                $tab = 'rules';
                my $preset = lc(_trim($params->{preset} // ''));
                TrapGuard::Config::write_file_atomic("$paths->{config_file}.bak", TrapGuard::Config::read_text_file($paths->{config_file}), 0600)
                    if -f $paths->{config_file};
                if ($preset eq 'safe') {
                    $cfg->{dry_run} = JSON::PP::true; $cfg->{disabled_categories} = []; $cfg->{enabled_categories} = [];
                }
                elsif ($preset eq 'standard') {
                    $cfg->{dry_run} = JSON::PP::false; $cfg->{ban_mode} = 'permanent'; $cfg->{burst_scan_threshold} = 30; $cfg->{login_brute_threshold} = 12; $cfg->{disabled_categories} = []; $cfg->{enabled_categories} = [];
                }
                elsif ($preset eq 'strict') {
                    $cfg->{dry_run} = JSON::PP::false; $cfg->{ban_mode} = 'permanent'; $cfg->{burst_scan_threshold} = 18; $cfg->{login_brute_threshold} = 8; $cfg->{xmlrpc_brute_threshold} = 5; $cfg->{cross_domain_scan_threshold} = 3; $cfg->{disabled_categories} = [];
                }
                elsif ($preset eq 'anti-ai') {
                    $cfg->{dry_run} = JSON::PP::false;
                    my %e = map { lc($_) => 1 } @{$cfg->{enabled_categories} || []};
                    $e{ai_scrapers} = 1;
                    $cfg->{enabled_categories} = [ sort keys %e ];
                }
                else {
                    push @alerts, { type => 'warning', text => "Unknown preset '$preset'." };
                    $preset = '';
                }
                if ($preset ne '') {
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Applied protection preset '" . uc($preset) . "'. $rmsg" };
                }
            }
            elsif ($action eq 'unban_and_allow') {
                $tab = 'activity';
                my $ip = TrapGuard::IP::normalize_ip($params->{ip} // '');
                if (!defined $ip) {
                    push @alerts, { type => 'danger', text => 'Invalid IP address.' };
                }
                else {
                    my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $paths->{data_dir}, history_file => $paths->{history_file});
                    $fw->unban_ip($ip);
                    my $current = TrapGuard::Config::read_text_file($paths->{allowlist_file});
                    if ($current !~ /^\Q$ip\E(?:\s|#|$)/m) {
                        $current .= "\n" if $current ne '' && substr($current, -1) ne "\n";
                        $current .= "$ip  # Unbanned & whitelisted via Admin Panel\n";
                        TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $current, 0640);
                    }
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Unbanned $ip and permanently added it to allowlist.conf. $rmsg" };
                }
            }
            elsif ($action eq 'exclude_event_path') {
                $tab = 'activity';
                my $dom = lc(_trim($params->{domain} // ''));
                my $pth = _trim($params->{path} // '');
                $dom =~ s/[^a-z0-9.\-]//g;
                $pth =~ s/[\r\n\s]//g;
                if ($pth !~ m{\A/}) {
                    push @alerts, { type => 'warning', text => 'Cannot exclude invalid path.' };
                }
                else {
                    my $line = ($dom ne '' && $dom ne 'unknown' && $dom ne 'manual') ? "domain:$dom:$pth" : $pth;
                    my $cur  = TrapGuard::Config::read_text_file($paths->{exclusions_file});
                    if ($cur !~ /^\Q$line\E\s*$/m) {
                        $cur .= "\n" if $cur ne '' && substr($cur, -1) ne "\n";
                        $cur .= "$line\n";
                        TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, $cur, 0640);
                    }
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Excluded '$line' from future blocking. $rmsg" };
                }
            }
            elsif ($action eq 'panic_unban_all') {
                $tab = 'system';
                my $fw  = TrapGuard::Firewall->new(config => $cfg, data_dir => $paths->{data_dir}, history_file => $paths->{history_file});
                my $res = $fw->unban_all_trapguard();
                push @alerts, { type => 'warning', text => "Emergency Unban Complete: $res->{unbanned} IP(s) unbanned ($res->{failed} failed)." };
            }
            elsif ($action eq 'reload_daemon') {
                my ($rok, $rmsg) = reload_daemon($paths);
                push @alerts, { type => ($rok ? 'success' : 'warning'), text => $rmsg };
            }
            elsif ($action eq 'manual_ban') {
                $tab = 'activity';
                my $raw_ip = $params->{ip} // '';
                my $reason = $params->{ban_reason} // 'manual-panel-ban';
                $reason =~ s/\A\s+|\s+\z//g;
                $reason = 'manual-panel-ban' if $reason eq '';
                my $ip = TrapGuard::IP::normalize_ip($raw_ip);
                if (!defined $ip) {
                    push @alerts, { type => 'danger', text => 'Please enter a valid IPv4 or IPv6 address to block.' };
                }
                else {
                    my $ip_guard = TrapGuard::IP->new(
                        ignore_private_ips     => TrapGuard::Config::to_bool($cfg->{ignore_private_ips}),
                        respect_csf_lists      => TrapGuard::Config::to_bool($cfg->{respect_csf_lists}),
                        protect_cloudflare_ips => TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
                        cloudflare_file        => $paths->{cloudflare_file},
                        csf_list_files         => $cfg->{csf_list_files},
                        allowlist_file         => $paths->{allowlist_file},
                    );
                    my ($prot, $prot_reason) = $ip_guard->is_protected($ip);
                    if ($prot) {
                        push @alerts, { type => 'warning', text => "Refused to block protected IP $ip ($prot_reason)." };
                    }
                    else {
                        my $fw = TrapGuard::Firewall->new(
                            config       => { %{$cfg}, cooldown_sec => 0 },
                            data_dir     => $paths->{data_dir},
                            history_file => $paths->{history_file},
                        );
                        my $res = $fw->ban_ip(
                            ip     => $ip,
                            domain => 'manual',
                            path   => '/manual-ban',
                            rule   => $reason,
                            method => 'ADMIN',
                            status => 0,
                        );
                        if ($res->{ok} && ref($res->{record}) eq 'HASH') {
                            my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file});
                            if ($mc->is_enabled()) { $mc->enqueue($res->{record}); $mc->flush_async(); }
                        }
                        push @alerts, {
                            type => ($res->{ok} ? 'success' : 'danger'),
                            text => $res->{ok}
                                ? "Blocked $ip via " . $fw->driver . " ($res->{status}): $res->{message}"
                                : "Failed blocking $ip: $res->{message}",
                        };
                    }
                }
            }
            elsif ($action eq 'unban_ip') {
                my $ip = $params->{ip} // '';
                my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $paths->{data_dir}, history_file => $paths->{history_file});
                my $res = $fw->unban_ip($ip);
                if ($res->{ok} && defined $res->{ip}) {
                    my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file});
                    if ($mc->is_enabled()) {
                        $mc->enqueue({ ip => $res->{ip}, action => 'unban', driver => $fw->driver, domain => '-', path => '/unban', rule => 'manual-unban', message => $res->{message} });
                        $mc->flush_async();
                    }
                }
                push @alerts, {
                    type => ($res->{ok} ? 'success' : 'danger'),
                    text => $res->{ok}
                        ? "Unbanned $res->{ip} from " . $fw->driver . ": $res->{message}"
                        : "Failed unbanning IP: $res->{message}",
                };
            }
            elsif ($action eq 'allow_and_unban') {
                my $raw_ip = $params->{ip} // '';
                my $ip = TrapGuard::IP::normalize_ip($raw_ip);
                if (!defined $ip) {
                    push @alerts, { type => 'danger', text => 'Invalid IP address.' };
                }
                else {
                    my $current = TrapGuard::Config::read_text_file($paths->{allowlist_file});
                    if ($current !~ /(?:^|\n)\Q$ip\E(?:\s|#|\z)/m) {
                        $current .= "\n" if $current ne '' && substr($current, -1) ne "\n";
                        $current .= "$ip  # Added via Admin UI on " . strftime('%Y-%m-%d', gmtime()) . "\n";
                        TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $current, 0640);
                    }
                    my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $paths->{data_dir}, history_file => $paths->{history_file});
                    my $res = $fw->unban_ip($ip);
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, {
                        type => 'success',
                        text => "Added $ip to TrapGuard allowlist and requested " . $fw->driver . " unban ($res->{message}). $rmsg",
                    };
                }
            }
            elsif ($action eq 'quick_allow_ip') {
                $tab = 'allowlist';
                my $entry   = $params->{new_allow_ip} // '';
                my $comment = $params->{new_allow_comment} // '';
                $entry   =~ s/\A\s+|\s+\z//g;
                $comment =~ s/[\r\n]+/ /g;
                $comment =~ s/\A\s+|\s+\z//g;
                if (!TrapGuard::IP::parse_cidr($entry)) {
                    push @alerts, { type => 'danger', text => "Invalid IP or CIDR '$entry'." };
                }
                else {
                    my $current = TrapGuard::Config::read_text_file($paths->{allowlist_file});
                    $current .= "\n" if $current ne '' && substr($current, -1) ne "\n";
                    $current .= $comment ne '' ? "$entry  # $comment\n" : "$entry\n";
                    TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $current, 0640);
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Added $entry to allowlist. $rmsg" };
                }
            }
            elsif ($action eq 'save_categories') {
                $tab = 'rules';
                my $eng_cur = TrapGuard::RuleEngine->new(
                    case_insensitive    => TrapGuard::Config::to_bool($cfg->{case_insensitive}),
                    rules_file          => $paths->{rules_file},
                    master_rules_file   => TrapGuard::Config::to_bool($cfg->{master_rules_sync}) ? $paths->{master_rules_file} : undef,
                    exclusions_file     => $paths->{exclusions_file},
                    disabled_categories => $cfg->{disabled_categories},
                    enabled_categories  => $cfg->{enabled_categories},
                );
                my (@dis, @ena);
                for my $c (@{$eng_cur->list_categories()}) {
                    my $slug = $c->{slug};
                    my $checked = ($params->{"cat_$slug"} // '') eq '1' ? 1 : 0;
                    if ($c->{default_enabled}) {
                        push @dis, $slug unless $checked;
                    }
                    else {
                        push @ena, $slug if $checked;
                    }
                }
                $cfg->{disabled_categories} = \@dis;
                $cfg->{enabled_categories}  = \@ena;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                push @alerts, {
                    type => 'success',
                    text => sprintf(
                        'Saved rule category toggles (%d disabled, %d opt-in enabled). %s',
                        scalar(@dis), scalar(@ena), $rmsg,
                    ),
                };
            }
            elsif ($action eq 'add_custom_section') {
                $tab = 'rules';
                my $slug  = lc(_trim($params->{section_slug} // ''));
                $slug =~ s/[^a-z0-9_\-]+/_/g;
                $slug =~ s/\A_+|_+\z//g;
                my $title = _trim($params->{section_title} // '');
                my $desc  = _trim($params->{section_desc}  // '');
                my $first = _trim($params->{section_rule}  // '');
                if ($slug eq '' || length($slug) > 48) {
                    push @alerts, { type => 'warning', text => 'Enter a valid section slug (e.g. my_app_traps).' };
                }
                elsif ($first eq '' || substr($first, 0, 1) eq '#') {
                    push @alerts, { type => 'warning', text => 'Provide at least one starter trap rule for the new section.' };
                }
                else {
                    my ($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text($first, TrapGuard::Config::to_bool($cfg->{case_insensitive}));
                    if (!$ok) {
                        push @alerts, { type => 'danger', text => 'Invalid starter rule: ' . join('; ', @{$errs}) };
                    }
                    else {
                        $title = ucfirst($slug) if $title eq '';
                        $desc  = 'Custom rule section' if $desc eq '';
                        $title =~ s/[|\r\n]//g;
                        $desc  =~ s/[|\r\n]//g;
                        my $existing = TrapGuard::Config::read_text_file($paths->{rules_file});
                        $existing .= "\n" if $existing ne '' && substr($existing, -1) ne "\n";
                        $existing .= "\n# \@section $slug | $title | on | $desc\n$first\n";
                        TrapGuard::Config::write_file_atomic($paths->{rules_file}, $existing, 0640);
                        my ($rok, $rmsg) = reload_daemon($paths);
                        push @alerts, { type => 'success', text => "Created custom section '$title' ($slug) with starter rule '$first'. $rmsg" };
                    }
                }
            }
            elsif ($action eq 'add_rule') {
                $tab = 'rules';
                my $new_rule = $params->{new_rule} // '';
                $new_rule =~ s/\A\s+//;
                $new_rule =~ s/\s+\z//;
                my $sec = lc(_trim($params->{new_rule_section} // ''));
                $sec =~ s/[^a-z0-9_\-]//g;
                if ($new_rule eq '' || substr($new_rule, 0, 1) eq '#') {
                    push @alerts, { type => 'warning', text => 'Please enter a non-empty trap rule pattern.' };
                }
                else {
                    my ($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text($new_rule, TrapGuard::Config::to_bool($cfg->{case_insensitive}));
                    if (!$ok) {
                        push @alerts, { type => 'danger', text => 'Invalid rule: ' . join('; ', @{$errs}) };
                    }
                    else {
                        my $existing = TrapGuard::Config::read_text_file($paths->{rules_file});
                        $existing .= "\n" if $existing ne '' && substr($existing, -1) ne "\n";
                        if ($sec ne '' && $sec ne 'custom') {
                            $existing .= "\n# \@section $sec\n$new_rule\n";
                        }
                        else {
                            $existing .= "$new_rule\n";
                        }
                        TrapGuard::Config::write_file_atomic($paths->{rules_file}, $existing, 0640);
                        my ($rok, $rmsg) = reload_daemon($paths);
                        push @alerts, { type => 'success', text => "Added trap rule '$new_rule'. $rmsg" };
                    }
                }
            }
            elsif ($action eq 'save_rules') {
                $tab = 'rules';
                my $text = $params->{rules_text} // '';
                $text =~ s/\r\n/\n/g;
                my ($ok, $errs, $cnt) = TrapGuard::RuleEngine::validate_rules_text($text, TrapGuard::Config::to_bool($cfg->{case_insensitive}));
                if (!$ok) {
                    push @alerts, { type => 'danger', text => 'Could not save rules: ' . join(' | ', @{$errs}) };
                }
                else {
                    $text .= "\n" if $text ne '' && substr($text, -1) ne "\n";
                    TrapGuard::Config::write_file_atomic($paths->{rules_file}, $text, 0640);
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Saved $cnt active trap rules. $rmsg" };
                }
            }
            elsif ($action eq 'save_allowlist') {
                $tab = 'allowlist';
                my $text = $params->{allowlist_text} // '';
                $text =~ s/\r\n/\n/g;
                my ($ok, $errs, $cnt) = TrapGuard::IP::validate_allowlist_text($text);
                if (!$ok) {
                    push @alerts, { type => 'danger', text => 'Could not save allowlist: ' . join(' | ', @{$errs}) };
                }
                else {
                    $text .= "\n" if $text ne '' && substr($text, -1) ne "\n";
                    TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, $text, 0640);
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Saved allowlist ($cnt entries). $rmsg" };
                }
            }
            elsif ($action eq 'disable_domain' || $action eq 'enable_domain') {
                $tab = 'allowlist';
                my $raw = _trim($params->{domain} // '');
                my $dom = TrapGuard::Config::normalize_domain_pattern($raw);
                if (!defined $dom) {
                    push @alerts, { type => 'danger', text => "Invalid domain or wildcard pattern: '$raw' (e.g. example.com or *.staging.example.com)." };
                }
                else {
                    my %set = map { lc($_) => 1 } @{$cfg->{disabled_domains} || []};
                    if ($action eq 'disable_domain') { $set{$dom} = 1; } else { delete $set{$dom}; }
                    $cfg->{disabled_domains} = [ sort keys %set ];
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                    my $hp_rm = ($action eq 'disable_domain')
                        ? eval { TrapGuard::Honeypot::remove_for_disabled(config => $cfg, paths => TrapGuard::Honeypot::default_paths()) } || 0
                        : 0;
                    my ($rok, $rmsg) = reload_daemon($paths);
                    my $extra = $hp_rm ? " Removed $hp_rm decoy file(s)." : '';
                    push @alerts, {
                        type => 'success',
                        text => ($action eq 'disable_domain'
                            ? "TrapGuard disabled for domain '$dom'.$extra $rmsg"
                            : "TrapGuard re-enabled for domain '$dom'. $rmsg"),
                    };
                }
            }
            elsif ($action eq 'disable_user' || $action eq 'enable_user') {
                $tab = 'allowlist';
                my $raw = _trim($params->{username} // '');
                my $usr = TrapGuard::Config::normalize_username($raw);
                if (!defined $usr) {
                    push @alerts, { type => 'danger', text => "Invalid cPanel / account username: '$raw'." };
                }
                else {
                    my %set = map { lc($_) => 1 } @{$cfg->{disabled_users} || []};
                    if ($action eq 'disable_user') { $set{$usr} = 1; } else { delete $set{$usr}; }
                    $cfg->{disabled_users} = [ sort keys %set ];
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                    my $hp_rm = ($action eq 'disable_user')
                        ? eval { TrapGuard::Honeypot::remove_for_disabled(config => $cfg, paths => TrapGuard::Honeypot::default_paths()) } || 0
                        : 0;
                    my ($rok, $rmsg) = reload_daemon($paths);
                    my $extra = $hp_rm ? " Removed $hp_rm decoy file(s)." : '';
                    push @alerts, {
                        type => 'success',
                        text => ($action eq 'disable_user'
                            ? "TrapGuard disabled for account '$usr' (all domains owned by this user).$extra $rmsg"
                            : "TrapGuard re-enabled for account '$usr'. $rmsg"),
                    };
                }
            }
            elsif ($action eq 'disable_reseller' || $action eq 'enable_reseller') {
                $tab = 'allowlist';
                my $raw = _trim($params->{reseller} // '');
                my $res = TrapGuard::Config::normalize_username($raw);
                if (!defined $res) {
                    push @alerts, { type => 'danger', text => "Invalid WHM reseller username: '$raw'." };
                }
                else {
                    my %set = map { lc($_) => 1 } @{$cfg->{disabled_resellers} || []};
                    if ($action eq 'disable_reseller') { $set{$res} = 1; } else { delete $set{$res}; }
                    $cfg->{disabled_resellers} = [ sort keys %set ];
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                    my $hp_rm = ($action eq 'disable_reseller')
                        ? eval { TrapGuard::Honeypot::remove_for_disabled(config => $cfg, paths => TrapGuard::Honeypot::default_paths()) } || 0
                        : 0;
                    my $pa_now = TrapGuard::Config::discover_panel_user_domains();
                    my $accts  = scalar(@{$pa_now->{by_reseller}{$res} || []});
                    my ($rok, $rmsg) = reload_daemon($paths);
                    my $extra = $hp_rm ? " Removed $hp_rm decoy file(s)." : '';
                    push @alerts, {
                        type => 'success',
                        text => ($action eq 'disable_reseller'
                            ? "TrapGuard disabled for WHM reseller '$res' ($accts account(s)).$extra $rmsg"
                            : "TrapGuard re-enabled for WHM reseller '$res'. $rmsg"),
                    };
                }
            }
            elsif ($action eq 'test_webhook') {
                $tab = 'settings';
                my $wurl = _trim($cfg->{webhook_url} // '');
                if ($wurl !~ m{\Ahttps?://\S+\z}i) {
                    push @alerts, { type => 'warning', text => 'Configure and save a valid Webhook URL first.' };
                }
                else {
                    require HTTP::Tiny;
                    my $payload = TrapGuard::Config::json_codec(0)->encode({
                        event   => 'test',
                        text    => 'TrapGuard Firewall — Webhook test notification OK',
                        content => 'TrapGuard Firewall — Webhook test notification OK',
                        ts      => time(),
                    });
                    my $res = HTTP::Tiny->new(timeout => 5, verify_SSL => 1)->post($wurl, {
                        headers => { 'Content-Type' => 'application/json', 'User-Agent' => "TrapGuard/$TrapGuard::Config::VERSION" },
                        content => $payload,
                    });
                    push @alerts, {
                        type => ($res->{success} ? 'success' : 'danger'),
                        text => ($res->{success} ? "Webhook test succeeded (HTTP $res->{status})." : "Webhook test failed (HTTP $res->{status}: " . ($res->{reason} // 'error') . ")."),
                    };
                }
            }
            elsif ($action eq 'suppress_rule') {
                $tab = 'activity';
                my $rule = _trim($params->{rule} // '');
                if ($rule eq '' || $rule =~ /[\r\n]/) {
                    push @alerts, { type => 'warning', text => 'Invalid rule to suppress.' };
                }
                else {
                    my $cur = TrapGuard::Config::read_text_file($paths->{exclusions_file});
                    if ($cur !~ /^\Q$rule\E\s*$/m) {
                        $cur .= "\n" if $cur ne '' && substr($cur, -1) ne "\n";
                        $cur .= "$rule  # Suppressed from Activity row\n";
                        TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, $cur, 0640);
                    }
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Suppressed rule '$rule' via exclusions.conf. $rmsg" };
                }
            }
            elsif ($action eq 'toggle_user_optout_file') {
                $tab = 'allowlist';
                my $cur = TrapGuard::Config::to_bool($cfg->{allow_user_optout_file});
                $cfg->{allow_user_optout_file} = $cur ? JSON::PP::false : JSON::PP::true;
                TrapGuard::Config::save_config($cfg, $paths->{config_file});
                my ($rok, $rmsg) = reload_daemon($paths);
                push @alerts, {
                    type => 'success',
                    text => 'cPanel/user self-service .trapguard-disable marker file ' . ($cur ? 'DISABLED' : 'ENABLED') . ". $rmsg",
                };
            }
            elsif ($action eq 'save_exclusions') {
                $tab = 'allowlist';
                my $text = $params->{exclusions_text} // '';
                $text =~ s/\r\n/\n/g;
                my ($ok, $errs, $cnt) = TrapGuard::RuleEngine::validate_exclusions_text($text, TrapGuard::Config::to_bool($cfg->{case_insensitive}));
                if (!$ok) {
                    push @alerts, { type => 'danger', text => 'Could not save exclusions: ' . join(' | ', @{$errs}) };
                }
                else {
                    $text .= "\n" if $text ne '' && substr($text, -1) ne "\n";
                    TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, $text, 0640);
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "Saved $cnt path/domain exclusions. $rmsg" };
                }
            }
            elsif ($action eq 'save_settings') {
                $tab = 'settings';
                my %updated = %{$cfg};

                # Booleans
                $updated{enabled}                = $params->{enabled}                ? JSON::PP::true : JSON::PP::false;
                $updated{dry_run}                = $params->{dry_run}                ? JSON::PP::true : JSON::PP::false;
                $updated{case_insensitive}       = $params->{case_insensitive}       ? JSON::PP::true : JSON::PP::false;
                $updated{ignore_private_ips}     = $params->{ignore_private_ips}     ? JSON::PP::true : JSON::PP::false;
                $updated{respect_csf_lists}      = $params->{respect_csf_lists}      ? JSON::PP::true : JSON::PP::false;
                $updated{protect_cloudflare_ips} = $params->{protect_cloudflare_ips} ? JSON::PP::true : JSON::PP::false;
                $updated{burst_scan_enabled}     = $params->{burst_scan_enabled}     ? JSON::PP::true : JSON::PP::false;
                $updated{honeypot_enabled}       = $params->{honeypot_enabled}       ? JSON::PP::true : JSON::PP::false;
                $updated{master_enabled}         = $params->{master_enabled}         ? JSON::PP::true : JSON::PP::false;
                $updated{master_rules_sync}      = $params->{master_rules_sync}      ? JSON::PP::true : JSON::PP::false;

                # Core & Backend strings/numbers
                $updated{driver}                = _trim($params->{driver}                // $cfg->{driver}                // 'auto');
                $updated{ban_mode}              = _trim($params->{ban_mode}              // $cfg->{ban_mode}              // 'permanent');
                $updated{temp_ban_ttl}          = _trim($params->{temp_ban_ttl}          // $cfg->{temp_ban_ttl}          // 86400);
                $updated{f2b_jail}              = _trim($params->{f2b_jail}              // $cfg->{f2b_jail}              // 'trapguard');
                $updated{csf_bin}               = _trim($params->{csf_bin}               // $cfg->{csf_bin}               // '/usr/sbin/csf');
                $updated{csf_timeout_sec}       = _trim($params->{csf_timeout_sec}       // $cfg->{csf_timeout_sec}       // 15);
                $updated{hit_threshold}         = _trim($params->{hit_threshold}         // $cfg->{hit_threshold}         // 1);
                $updated{hit_window_sec}        = _trim($params->{hit_window_sec}        // $cfg->{hit_window_sec}        // 60);
                $updated{cooldown_sec}          = _trim($params->{cooldown_sec}          // $cfg->{cooldown_sec}          // 3600);
                $updated{max_bans_per_minute}   = _trim($params->{max_bans_per_minute}   // $cfg->{max_bans_per_minute}   // 60);
                $updated{poll_interval_ms}      = _trim($params->{poll_interval_ms}      // $cfg->{poll_interval_ms}      // 200);
                $updated{rescan_interval_sec}   = _trim($params->{rescan_interval_sec}   // $cfg->{rescan_interval_sec}   // 5);
                $updated{max_open_files}        = _trim($params->{max_open_files}        // $cfg->{max_open_files}        // 4096);
                $updated{max_history_entries}   = _trim($params->{max_history_entries}   // $cfg->{max_history_entries}   // 5000);
                $updated{burst_scan_threshold}  = _trim($params->{burst_scan_threshold}  // $cfg->{burst_scan_threshold}  // 30);
                $updated{burst_scan_window_sec} = _trim($params->{burst_scan_window_sec} // $cfg->{burst_scan_window_sec} // 30);
                $updated{honeypot_marker}       = _trim($params->{honeypot_marker}       // $cfg->{honeypot_marker}       // '');
                $updated{log_level}             = _trim($params->{log_level}             // $cfg->{log_level}             // 'info');
                $updated{ui_host}               = _trim($params->{ui_host}               // $cfg->{ui_host}               // '127.0.0.1');
                $updated{ui_port}               = _trim($params->{ui_port}               // $cfg->{ui_port}               // 8282);
                $updated{master_url}              = _trim($params->{master_url}              // $cfg->{master_url}              // '');
                $updated{master_api_key}          = _trim($params->{master_api_key}          // $cfg->{master_api_key}          // '');
                $updated{master_signing_secret}   = _trim($params->{master_signing_secret}   // $cfg->{master_signing_secret}   // '');
                $updated{master_node_name}        = _trim($params->{master_node_name}        // $cfg->{master_node_name}        // '');
                $updated{master_timeout_sec}      = _trim($params->{master_timeout_sec}      // $cfg->{master_timeout_sec}      // 6);
                $updated{master_rules_url}        = _trim($params->{master_rules_url}        // $cfg->{master_rules_url}        // '');
                $updated{master_checkin_hour_utc} = _trim($params->{master_checkin_hour_utc} // $cfg->{master_checkin_hour_utc} // 0);
                $updated{webhook_url}             = _trim($params->{webhook_url}             // $cfg->{webhook_url}             // '');
                $updated{escalation_threshold}    = _trim($params->{escalation_threshold}    // $cfg->{escalation_threshold}    // 3);
                $updated{escalation_window_days}  = _trim($params->{escalation_window_days}  // $cfg->{escalation_window_days}  // 30);

                # Multi-line arrays (only overwrite if field was submitted)
                if (exists $params->{watch_dirs}) {
                    $updated{watch_dirs} = _split_lines($params->{watch_dirs});
                }
                if (exists $params->{watch_files}) {
                    $updated{watch_files} = _split_lines($params->{watch_files});
                }
                if (exists $params->{csf_list_files}) {
                    $updated{csf_list_files} = _split_lines($params->{csf_list_files});
                }
                if (exists $params->{web_roots}) {
                    $updated{web_roots} = _parse_web_roots_text($params->{web_roots});
                }
                if (exists $params->{ignore_status_codes}) {
                    $updated{ignore_status_codes} = _split_codes($params->{ignore_status_codes});
                }
                if (exists $params->{burst_scan_status_codes}) {
                    $updated{burst_scan_status_codes} = _split_codes($params->{burst_scan_status_codes});
                }

                my ($ok, $errs) = TrapGuard::Config::validate_config(\%updated);
                if (!$ok) {
                    push @alerts, { type => 'danger', text => 'Invalid settings: ' . join('; ', @{$errs}) };
                }
                else {
                    TrapGuard::Config::save_config(\%updated, $paths->{config_file});
                    $cfg = TrapGuard::Config::load_config($paths->{config_file});
                    my ($rok, $rmsg) = reload_daemon($paths);
                    push @alerts, { type => 'success', text => "All settings saved cleanly. $rmsg" };
                }
            }
            elsif ($action eq 'honeypot_install') {
                $tab = 'honeypot';
                my $marker = $cfg->{honeypot_marker};
                if (!defined $marker || $marker eq '' || $params->{new_marker}) {
                    $marker = TrapGuard::Honeypot::generate_marker();
                    $cfg->{honeypot_marker} = $marker;
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                }
                my $hp_paths = TrapGuard::Honeypot::default_paths();
                my ($deployed, $skipped, $err) = TrapGuard::Honeypot::deploy(
                    paths => $hp_paths, config => $cfg, marker => $marker, force => $params->{force} ? 1 : 0,
                );
                if ($err) {
                    push @alerts, { type => 'danger', text => "Honeypot deploy failed: $err" };
                }
                else {
                    my ($rok, $rmsg) = reload_daemon($paths);
                    my $msg = "Deployed $deployed decoy login page(s) with marker '$marker'. ";
                    $msg .= scalar(@{$skipped}) . ' domain(s) skipped (real admin application detected or path exists). ' if @{$skipped};
                    push @alerts, { type => 'success', text => $msg . $rmsg };
                }
            }
            elsif ($action eq 'honeypot_remove') {
                $tab = 'honeypot';
                my $hp_paths = TrapGuard::Honeypot::default_paths();
                my ($removed, $skipped, $err) = TrapGuard::Honeypot::remove(paths => $hp_paths);
                push @alerts, $err
                    ? { type => 'danger', text => "Honeypot removal failed: $err" }
                    : { type => 'success', text => "Removed $removed decoy page(s)." };
            }
            elsif ($action eq 'sync_cloudflare') {
                $tab = 'allowlist';
                my ($ok, $msg) = TrapGuard::IP::sync_cloudflare_ips(cache_file => $paths->{cloudflare_file});
                if ($ok) {
                    my ($rok, $rmsg) = reload_daemon($paths);
                    my $extra = '';
                    my $cf_det = TrapGuard::CloudflareRealIP::detect();
                    if ($cf_det->{any_managed}) {
                        my ($iok, $imsg) = TrapGuard::CloudflareRealIP::install(
                            cloudflare_file => $paths->{cloudflare_file},
                            refresh_only    => 1,
                        );
                        $extra = " Web server Real-IP refreshed ($imsg)." if $iok;
                    }
                    push @alerts, { type => 'success', text => "$msg. $rmsg$extra" };
                }
                else {
                    push @alerts, { type => 'danger', text => $msg };
                }
            }
            elsif ($action eq 'install_cf_realip') {
                $tab = $params->{tab} || 'allowlist';
                my ($ok, $msg) = TrapGuard::CloudflareRealIP::install(
                    cloudflare_file => $paths->{cloudflare_file},
                );
                push @alerts, {
                    type => ($ok ? 'success' : 'danger'),
                    text => $ok ? "Cloudflare Real-IP installed: $msg" : "Cloudflare Real-IP install failed: $msg",
                };
            }
            elsif ($action eq 'remove_cf_realip') {
                $tab = $params->{tab} || 'allowlist';
                my ($ok, $msg) = TrapGuard::CloudflareRealIP::remove();
                push @alerts, {
                    type => ($ok ? 'success' : 'danger'),
                    text => $msg,
                };
            }
            elsif ($action eq 'register_master') {
                $tab = 'settings';
                my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file}, master_rules_file => $paths->{master_rules_file}, meta_file => $paths->{master_meta_file});
                my ($ok, $msg, $resp) = $mc->register_server(
                    enrollment_key => _trim($params->{enrollment_key} // ''),
                    driver         => TrapGuard::Firewall::resolve_driver($cfg->{driver} // 'auto', $cfg->{csf_bin}),
                );
                if ($ok && ref($resp) eq 'HASH' && ($resp->{token} // '') ne '') {
                    $cfg->{master_enabled}        = JSON::PP::true;
                    $cfg->{master_api_key}        = $resp->{token};
                    $cfg->{master_signing_secret} = $resp->{signing_secret} // '';
                    $cfg->{master_token_id}       = $resp->{token_id}       // '';
                    $cfg->{master_trust_tier}     = $resp->{trust_tier}     // 'probation';
                    $cfg->{master_node_name}      = $resp->{node}           if ($resp->{node} // '') ne '';
                    TrapGuard::Config::save_config($cfg, $paths->{config_file});
                    chmod 0600, $paths->{config_file};
                    my ($rok, $rmsg) = reload_daemon($paths);
                    $msg .= ". Saved unique server token & reloaded daemon ($rmsg)";
                }
                push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
            }
            elsif ($action eq 'test_master') {
                $tab = 'settings';
                my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file}, master_rules_file => $paths->{master_rules_file}, meta_file => $paths->{master_meta_file});
                my ($ok, $msg) = $mc->test_connection();
                push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
            }
            elsif ($action eq 'sync_master_rules') {
                $tab = 'settings';
                my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file}, master_rules_file => $paths->{master_rules_file}, meta_file => $paths->{master_meta_file});
                my ($ok, $changed, $msg) = $mc->sync_rules();
                if ($ok && $changed) {
                    my ($rok, $rmsg) = reload_daemon($paths);
                    $msg .= ". $rmsg";
                }
                push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
            }
            elsif ($action eq 'checkin_master') {
                $tab = 'settings';
                my $mc = TrapGuard::MasterClient->new(config => $cfg, queue_file => $paths->{master_queue_file}, master_rules_file => $paths->{master_rules_file}, meta_file => $paths->{master_meta_file});
                my $st_now = TrapGuard::CSF::compute_stats($paths->{history_file});
                my ($ok, $msg) = $mc->checkin(
                    driver        => TrapGuard::Firewall::resolve_driver($cfg->{driver} // 'auto', $cfg->{csf_bin}),
                    blocked_24h   => $st_now->{blocked_24h}   || 0,
                    total_blocked => $st_now->{total_blocked} || 0,
                    dry_run       => TrapGuard::Config::to_bool($cfg->{dry_run}),
                    enabled       => TrapGuard::Config::to_bool($cfg->{enabled}),
                );
                push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
            }
            elsif ($action eq 'test_probe') {
                $tab = 'rules';
                $test_result = _run_probe_test(
                    $cfg, $paths,
                    $params->{probe_input}  // '',
                    $params->{probe_domain} // '',
                    $params->{probe_ua}     // '',
                );
            }
        }
    }

    my $status  = daemon_status($paths);
    my $stats   = TrapGuard::CSF::compute_stats($paths->{history_file});
    my $search  = $params->{search} // '';
    my $filter  = $params->{filter_action} // 'all';
    my $events  = TrapGuard::CSF::read_history($paths->{history_file}, limit => 150, search => $search, action => $filter);

    my $engine = TrapGuard::RuleEngine->new(
        case_insensitive    => TrapGuard::Config::to_bool($cfg->{case_insensitive}),
        rules_file          => $paths->{rules_file},
        master_rules_file   => TrapGuard::Config::to_bool($cfg->{master_rules_sync}) ? $paths->{master_rules_file} : undef,
        exclusions_file     => $paths->{exclusions_file},
        disabled_categories => $cfg->{disabled_categories},
        enabled_categories  => $cfg->{enabled_categories},
    );

    my $ip_guard = TrapGuard::IP->new(
        ignore_private_ips     => TrapGuard::Config::to_bool($cfg->{ignore_private_ips}),
        respect_csf_lists      => TrapGuard::Config::to_bool($cfg->{respect_csf_lists}),
        protect_cloudflare_ips => TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
        cloudflare_file        => $paths->{cloudflare_file},
        csf_list_files         => $cfg->{csf_list_files},
        allowlist_file         => $paths->{allowlist_file},
    );

    my $fw_detect  = TrapGuard::Firewall::detect(jail => ($cfg->{f2b_jail} // 'trapguard'));
    my $eff_driver = TrapGuard::Firewall::resolve_driver($cfg->{driver} // 'auto', $cfg->{csf_bin});
    my $is_cpanel  = (-d '/var/cpanel' && -x '/usr/local/cpanel/bin/register_appconfig') ? 1 : 0;
    my (undef, $hostname) = uname();

    return {
        mode            => $mode,
        base_url        => $base_url,
        auth_token      => $auth_token,
        hostname        => $hostname || 'localhost',
        is_cpanel       => $is_cpanel,
        webservers      => _detect_webservers(),
        fw_detect       => $fw_detect,
        eff_driver      => $eff_driver,
        tab             => $tab,
        alerts          => \@alerts,
        config          => $cfg,
        paths           => $paths,
        status          => $status,
        stats           => $stats,
        events          => $events,
        search          => $search,
        filter_action   => $filter,
        rule_count      => $engine->rule_count(),
        rule_categories => $engine->list_categories(),
        exclusion_count => $engine->exclusion_count(),
        rule_errors     => $engine->errors(),
        ip_summary      => $ip_guard->summary(),
        cf_cidrs        => TrapGuard::IP::cloudflare_cidrs($paths->{cloudflare_file}),
        cf_realip       => TrapGuard::CloudflareRealIP::detect(),
        csf_available   => (-x ($cfg->{csf_bin} || '')) ? 1 : 0,
        rules_text      => TrapGuard::Config::read_text_file($paths->{rules_file}),
        allowlist_text  => TrapGuard::Config::read_text_file($paths->{allowlist_file}),
        exclusions_text => TrapGuard::Config::read_text_file($paths->{exclusions_file}),
        panel_accounts  => TrapGuard::Config::discover_panel_user_domains(),
        log_lines       => ($tab eq 'system' ? _read_log_tail($paths->{log_file}, 80) : []),
        csrf_token      => csrf_token($paths, $session_key),
        test_result     => $test_result,
        probe_input     => $params->{probe_input}  // '',
        probe_domain    => $params->{probe_domain} // '',
        probe_ua        => $params->{probe_ua}     // '',
        honeypot        => TrapGuard::Honeypot::status(config => $cfg, paths => TrapGuard::Honeypot::default_paths()),
    };
}

sub _trim {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/\A\s+|\s+\z//g;
    return $s;
}

sub _split_lines {
    my ($text) = @_;
    return [ grep { $_ ne '' } map { _trim($_) } split /\r?\n/, (defined $text ? $text : '') ];
}

sub _split_codes {
    my ($text) = @_;
    return [ grep { $_ ne '' } map { _trim($_) } split /[,\s]+/, (defined $text ? $text : '') ];
}

sub _run_probe_test {
    my ($cfg, $paths, $input, $domain, $user_agent) = @_;
    $input      = _trim($input);
    $domain     = _trim($domain);
    $user_agent = _trim($user_agent);

    return { error => 'Enter a URL path (e.g. /passwords.txt) or a raw Apache/Nginx access log line.' }
        if $input eq '';

    my $engine = TrapGuard::RuleEngine->new(
        case_insensitive    => TrapGuard::Config::to_bool($cfg->{case_insensitive}),
        rules_file          => $paths->{rules_file},
        master_rules_file   => TrapGuard::Config::to_bool($cfg->{master_rules_sync}) ? $paths->{master_rules_file} : undef,
        exclusions_file     => $paths->{exclusions_file},
        disabled_categories => $cfg->{disabled_categories},
        enabled_categories  => $cfg->{enabled_categories},
    );

    my $ip_guard = TrapGuard::IP->new(
        ignore_private_ips     => TrapGuard::Config::to_bool($cfg->{ignore_private_ips}),
        respect_csf_lists      => TrapGuard::Config::to_bool($cfg->{respect_csf_lists}),
        protect_cloudflare_ips => TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
        cloudflare_file        => $paths->{cloudflare_file},
        csf_list_files         => $cfg->{csf_list_files},
        allowlist_file         => $paths->{allowlist_file},
    );

    # Detect whether input is a raw access log line or a URL path
    my $parsed = TrapGuard::LogParser::parse_line($input, '');
    my ($target, $eff_domain, $eff_ua, $ip, $ip_protected, $ip_reason);

    if ($parsed) {
        $target     = $parsed->{target};
        $eff_domain = $domain ne ''     ? $domain     : $parsed->{domain};
        $eff_ua     = $user_agent ne '' ? $user_agent : $parsed->{user_agent};
        $ip         = $parsed->{ip};
        ($ip_protected, $ip_reason) = $ip_guard->is_protected($ip);
    }
    else {
        $target     = $input;
        $eff_domain = $domain ne '' ? $domain : 'example.com';
        $eff_ua     = $user_agent;
    }

    my ($norm_path, $basename) = TrapGuard::RuleEngine::normalize_url_path($target);

    # Check honeypot decoy marker first (same priority as live daemon)
    if (TrapGuard::Config::to_bool($cfg->{honeypot_enabled})
        && $cfg->{honeypot_marker}
        && TrapGuard::Honeypot::is_marker_hit($cfg->{honeypot_marker}, $norm_path))
    {
        my $verdict = $ip_protected ? 'SKIPPED_PROTECTED_IP'
                    : (TrapGuard::Config::to_bool($cfg->{dry_run}) ? 'DRY_RUN_MATCH' : 'WOULD_BLOCK');
        return {
            mode            => $parsed ? 'log_line' : 'url',
            verdict         => $verdict,
            ip              => $ip,
            ip_protected    => $ip_protected ? 1 : 0,
            ip_reason       => $ip_reason,
            domain          => $eff_domain,
            user_agent      => $eff_ua,
            normalized_path => $norm_path,
            basename        => $basename,
            matched_rule    => 'honeypot-decoy-login',
            rule_type       => 'honeypot',
            excluded_by     => undef,
        };
    }

    my $explain = $engine->explain($target, $eff_domain, $eff_ua);
    my $verdict;
    if ($explain->{excluded}) {
        $verdict = 'EXEMPT';
    }
    elsif (!$explain->{matched}) {
        $verdict = 'ALLOW';
    }
    elsif ($ip_protected) {
        $verdict = 'SKIPPED_PROTECTED_IP';
    }
    elsif (TrapGuard::Config::to_bool($cfg->{dry_run})) {
        $verdict = 'DRY_RUN_MATCH';
    }
    else {
        $verdict = 'WOULD_BLOCK';
    }

    return {
        mode            => $parsed ? 'log_line' : 'url',
        verdict         => $verdict,
        ip              => $ip,
        ip_protected    => $ip_protected ? 1 : 0,
        ip_reason       => $ip_reason,
        domain          => $eff_domain,
        user_agent      => $eff_ua,
        normalized_path => $explain->{normalized_path},
        basename        => $explain->{basename},
        matched_rule    => $explain->{matched_rule},
        rule_type       => $explain->{rule_type},
        excluded_by     => $explain->{excluded_by},
    };
}

sub script_url {
    my ($st) = @_;
    if (ref($st) eq 'HASH' && defined $st->{base_url} && $st->{base_url} ne '') {
        return $st->{base_url};
    }
    my $token = $ENV{cp_security_token} // '';
    if ($token =~ m{\A/cpsess[0-9A-Za-z_]+\z}) {
        return "$token/cgi/trapguard/index.cgi";
    }
    return 'index.cgi';
}

sub _tab_href {
    my ($action_u, $tab, $st) = @_;
    my $href = $action_u . '?tab=' . $tab;
    if (ref($st) eq 'HASH' && defined $st->{auth_token} && $st->{auth_token} ne '') {
        $href .= '&amp;token=' . html_escape($st->{auth_token});
    }
    return $href;
}

sub _hidden_auth {
    my ($st) = @_;
    return '' unless ref($st) eq 'HASH' && defined $st->{auth_token} && $st->{auth_token} ne '';
    return '<input type="hidden" name="token" value="' . html_escape($st->{auth_token}) . '">';
}

sub _shield_svg {
    my ($size) = @_;
    $size ||= 32;
    return qq{<svg width="$size" height="$size" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">}
         . qq{<path d="M18 3L5.5 7.5V17.2C5.5 25.1 10.9 31.4 18 33.5C25.1 31.4 30.5 25.1 30.5 17.2V7.5L18 3Z" fill="#dc2626" stroke="#991b1b" stroke-width="1.5"/>}
         . qq{<circle cx="18" cy="17.5" r="6.2" stroke="#ffffff" stroke-width="2.4"/>}
         . qq{<line x1="13.7" y1="21.8" x2="22.3" y2="13.2" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round"/>}
         . qq{</svg>};
}

# Exportable HTML compliance report for hosting clients (#387)
sub render_compliance_html {
    my ($st) = @_;
    my $cfg   = $st->{config} || {};
    my $stats = $st->{stats}  || {};
    my $score = safety_shield_score($cfg, $st->{cf_realip});
    my $brand = html_escape($cfg->{brand_name} || 'TrapGuard Firewall');
    my $now   = POSIX::strftime('%Y-%m-%d %H:%M:%S UTC', gmtime());
    return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>$brand Security Compliance Report</title></head>"
         . "<body style=\"font-family:system-ui,sans-serif;max-width:860px;margin:24px auto;padding:20px;color:#0f172a\">"
         . "<h1>$brand — Security Compliance Report</h1>"
         . "<p>Generated: $now | Version: v" . html_escape($TrapGuard::Config::VERSION) . " | Safety Shield Score: <strong>${score}%</strong></p>"
         . "<ul><li>Total Blocked Attacks: <strong>" . int($stats->{total_blocks} || 0) . "</strong></li>"
         . "<li>Unique Attacker IPs: <strong>" . int($stats->{unique_ips} || 0) . "</strong></li>"
         . "<li>Blocks Last 24h: <strong>" . int($stats->{last_24h} || 0) . "</strong></li>"
         . "<li>Firewall Driver: <strong>" . html_escape($st->{eff_driver} || $cfg->{driver} || 'auto') . "</strong></li></ul>"
         . "</body></html>";
}

# Unified line diff preview before applying updated Master/local rules (#377)
sub render_rules_diff_html {
    my ($old_text, $new_text) = @_;
    my %old = map { $_ => 1 } grep { /\S/ } split /\r?\n/, ($old_text // '');
    my %new = map { $_ => 1 } grep { /\S/ } split /\r?\n/, ($new_text // '');
    my @added   = sort grep { !$old{$_} } keys %new;
    my @removed = sort grep { !$new{$_} } keys %old;
    my $h = '<div class="tg-diff" role="region" aria-label="Rule Diff Preview">';
    $h .= '<div style="margin-bottom:6px"><strong>+' . scalar(@added) . ' added</strong> / <strong>-' . scalar(@removed) . ' removed</strong></div>';
    $h .= '<pre style="font-size:12px;overflow:auto;max-height:240px">';
    $h .= '<span style="color:#16a34a">+ ' . html_escape($_) . "</span>\n" for @added;
    $h .= '<span style="color:#dc2626">- ' . html_escape($_) . "</span>\n" for @removed;
    $h .= '</pre></div>';
    return $h;
}

# Visual rule builder helper: turns structured UI fields into a safe rules.conf line (#376)
sub build_visual_rule {
    my (%f) = @_;
    my $kind = lc($f{kind} || 'path');
    my $val  = $f{pattern} // '';
    $val =~ s/[\r\n]+//g;
    return '' if $val eq '';
    my $rule = $kind eq 'ua' ? "ua:$val" : ($kind eq 'query' ? "query:$val" : ($val =~ m{\A/} ? $val : "/$val"));
    my @meta;
    push @meta, "ttl=" . int($f{ttl}) if defined $f{ttl} && int($f{ttl}) > 0;
    push @meta, "method=" . uc($f{method}) if defined $f{method} && $f{method} =~ /\A(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\z/i;
    push @meta, "rate=" . lc($f{rate}) if defined $f{rate} && $f{rate} =~ /\A(?:single|burst|critical|low)\z/i;
    $rule .= '  # ' . join(' ', @meta) if @meta;
    return $rule;
}

# Interactive per-domain & decoy telemetry breakdown HTML widget (#589, #186)
sub render_domain_breakdown_html {
    my ($rows) = @_;
    my %by_dom;
    my %decoy_dom;
    for my $r (@{$rows || []}) {
        my $d = $r->{domain} || 'unknown';
        $by_dom{$d}++;
        $decoy_dom{$d}++ if (($r->{rule} // '') =~ /\Ahoneypot/i || ($r->{source} // '') eq 'honeypot');
    }
    my @top = (sort { $by_dom{$b} <=> $by_dom{$a} || $a cmp $b } keys %by_dom);
    @top = @top[0..9] if @top > 10;
    my $max = @top ? ($by_dom{$top[0]} || 1) : 1;
    my $h = '<div class="tg-domain-chart" role="region" aria-label="Per-Domain Attack Breakdown">';
    for my $d (@top) {
        my $pct = int(($by_dom{$d} * 100) / $max);
        my $dh  = $decoy_dom{$d} ? " ($decoy_dom{$d} decoy)" : '';
        $h .= '<div style="margin:4px 0"><span style="display:inline-block;width:190px;font-family:monospace">' . html_escape($d) . '</span>'
            . '<span style="display:inline-block;background:#ef4444;height:10px;width:' . $pct . 'px;border-radius:3px;margin:0 8px"></span>'
            . '<strong>' . int($by_dom{$d}) . '</strong>' . html_escape($dh) . '</div>';
    }
    $h .= '</div>';
    return $h;
}

# Visual Safety Shield Score (0-100%) confirming Cloudflare, crawlers, private IPs, and backup protections (#1249)
sub safety_shield_score {
    my ($cfg, $cf_realip) = @_;
    return 0 unless ref($cfg) eq 'HASH';
    my $score = 0;
    $score += 20 if TrapGuard::Config::to_bool($cfg->{ignore_private_ips});
    $score += 20 if TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips});
    $score += 20 if !defined $cfg->{protect_search_crawlers} || TrapGuard::Config::to_bool($cfg->{protect_search_crawlers});
    $score += 15 if !defined $cfg->{protect_cdn_webhooks} || TrapGuard::Config::to_bool($cfg->{protect_cdn_webhooks});
    $score += 15 if TrapGuard::Config::to_bool($cfg->{proxy_collapse_guard});
    $score += 10 if !ref($cf_realip) || !$cf_realip->{any_missing};
    return $score > 100 ? 100 : $score;
}

# Interactive live-tailing log viewer snippet for Admin Panel (#375)
sub render_live_log_viewer_html {
    my ($endpoint_url) = @_;
    $endpoint_url ||= '/api/blocks?limit=25';
    my $eu = html_escape($endpoint_url);
    return '<div class="tg-card" role="region" aria-label="Live Attack Stream">'
         . '<h3>Live Attack Tail <span id="tg-live-dot" style="color:#10b981">&bull; live</span></h3>'
         . '<pre id="tg-live-tail" class="tg-terminal" aria-live="polite">Connecting to ' . $eu . '...</pre>'
         . '<script>(function(){var el=document.getElementById("tg-live-tail");if(!el||!window.fetch)return;'
         . 'function poll(){fetch("' . $eu . '").then(function(r){return r.text();}).then(function(t){el.textContent=t.slice(0,4000);}).catch(function(){});}'
         . 'poll();setInterval(poll,5000);})();</script></div>';
}

# Alerting rules UI card (trigger webhook when bans > threshold/hour or rule fires, #397)
sub render_alert_rules_card_html {
    my ($cfg) = @_;
    my $thresh = int(($cfg && $cfg->{burst_ban_alert_threshold}) || 50);
    return '<div class="tg-card" role="region" aria-label="Alerting Rules">'
         . '<h3>Automated Alerting Rules</h3>'
         . '<p>Trigger Slack, Discord, Teams, PagerDuty, or Opsgenie webhooks when hourly bans exceed <strong>' . $thresh . '/hr</strong> or a critical honeypot/CVE rule fires.</p>'
         . '<label>Hourly Ban Spike Threshold: <input type="number" name="burst_ban_alert_threshold" value="' . $thresh . '" min="5" max="10000" class="tg-input" style="width:100px"></label>'
         . '</div>';
}

# Multi-server fleet overview table widget (#380)
sub render_fleet_overview_html {
    my ($servers) = @_;
    my $h = '<div class="tg-card" role="region" aria-label="Multi-Server Fleet Overview"><h3>Fleet Overview</h3>'
          . '<div class="tg-table-wrap"><table class="tg-table"><thead><tr><th>Server</th><th>Version</th><th>Status</th><th>Last Seen</th></tr></thead><tbody>';
    for my $s (@{$servers || []}) {
        next unless ref($s) eq 'HASH';
        $h .= '<tr><td><strong>' . html_escape($s->{server_name} || $s->{name} || '-') . '</strong></td>'
            . '<td>' . html_escape($s->{version} || '-') . '</td>'
            . '<td>' . html_escape($s->{status} || 'active') . '</td>'
            . '<td>' . html_escape($s->{last_seen} || '-') . '</td></tr>';
    }
    $h .= '</tbody></table></div></div>';
    return $h;
}

# Exportable per-account WHM CSV compliance report (#597)
sub export_account_compliance_csv {
    my ($account, $domains, $rows) = @_;
    my %dom = map { lc($_) => 1 } @{$domains || []};
    my @out = ("account,timestamp,ip,domain,rule,action,path");
    for my $r (@{$rows || []}) {
        next unless ref($r) eq 'HASH';
        my $d = lc($r->{domain} // '');
        next if %dom && !$dom{$d};
        my @cols = map { my $v = $_ // ''; $v =~ s/"/""/g; qq{"$v"} } (
            $account // 'all', $r->{iso_time} // '', $r->{ip} // '', $d,
            $r->{rule} // '', $r->{action} // 'blocked', $r->{path} // '',
        );
        push @out, join(',', @cols);
    }
    return join("\n", @out) . "\n";
}

# DirectAdmin interactive per-user attack breakdown table (#590)
sub render_da_user_attack_table_html {
    my ($rows, $domain_to_user) = @_;
    $domain_to_user ||= {};
    my %by_user;
    for my $r (@{$rows || []}) {
        next unless ref($r) eq 'HASH';
        my $d = lc($r->{domain} // '');
        my $u = $r->{user} || $domain_to_user->{$d} || 'unassigned';
        $by_user{$u}{blocks}++;
        $by_user{$u}{domains}{$d} = 1 if $d ne '';
    }
    my $h = '<div class="tg-card"><h3>Per-User Attack Breakdown (DirectAdmin)</h3><div class="tg-table-wrap"><table class="tg-table"><thead><tr><th>User</th><th>Blocked Hits</th><th>Domains Targeted</th></tr></thead><tbody>';
    for my $u (sort { $by_user{$b}{blocks} <=> $by_user{$a}{blocks} || $a cmp $b } keys %by_user) {
        $h .= '<tr><td><strong>' . html_escape($u) . '</strong></td><td>' . int($by_user{$u}{blocks}) . '</td><td>' . scalar(keys %{$by_user{$u}{domains}}) . '</td></tr>';
    }
    $h .= '</tbody></table></div></div>';
    return $h;
}

# Zero-downtime WHM plugin self-updater card (#595)
sub render_whm_self_update_card_html {
    my ($current_ver, $latest_ver, $channel) = @_;
    $channel ||= 'stable';
    my $up = (defined $latest_ver && $latest_ver ne '' && $latest_ver ne ($current_ver // '')) ? 1 : 0;
    return '<div class="tg-card"><h3>Zero-Downtime Self-Updater</h3>'
        . '<p>Installed: <strong>v' . html_escape($current_ver || $TrapGuard::Config::VERSION) . '</strong>'
        . ($up ? ' &rarr; Available: <strong>v' . html_escape($latest_ver) . '</strong>' : ' (Up to date)') . ' | Channel: <code>' . html_escape($channel) . '</code></p>'
        . '<p>Run <code>trapguard-ctl upgrade --channel ' . html_escape($channel) . '</code> for SHA-256 verified zero-downtime upgrade.</p></div>';
}

# Historical 30-day / 90-day / 1-year trend toggle bar (#295)
sub render_30_90_365_trend_toggle_html {
    my ($active_days) = @_;
    $active_days = int($active_days || 30);
    my $h = '<div class="tg-trend-toggle" role="group" aria-label="Historical trend range">';
    for my $d (30, 90, 365) {
        my $cls = $d == $active_days ? 'tg-chip tg-chip-active' : 'tg-chip';
        my $lbl = $d == 365 ? '1 Year' : "${d} Days";
        $h .= '<a class="' . $cls . '" href="?range=' . $d . '">' . $lbl . '</a> ';
    }
    return $h . '</div>';
}

# Built-in client-side rule-syntax highlighter & live linter snippet for panel editors (#1478)
sub render_rule_linter_script {
    return <<'HTML';
<script>
(function(){
  var ta=document.querySelector('textarea[name="rules_text"]');if(!ta)return;
  var bar=document.createElement('div');bar.setAttribute('role','status');bar.setAttribute('aria-live','polite');
  bar.style.cssText='font-size:12px;margin:6px 0;padding:6px 10px;border-radius:6px;background:#0f172a;color:#94a3b8;';
  ta.parentNode.insertBefore(bar,ta.nextSibling);
  function lint(){
    var lines=ta.value.split(/\r?\n/),errs=[],active=0;
    for(var i=0;i<lines.length;i++){
      var s=lines[i].trim();if(!s||s[0]==='#')continue;active++;
      if(s.indexOf('regex:')===0){try{new RegExp(s.slice(6).split(/\s+#/)[0]);}catch(e){errs.push('Line '+(i+1)+': invalid regex');}}
      else if(s==='/'||s==='/*'){errs.push('Line '+(i+1)+': overly broad catch-all rule');}
    }
    bar.textContent=errs.length?('Rule Linter ('+errs.length+' issue): '+errs.slice(0,3).join(' | ')):('Rule Linter: OK ('+active+' active rules)');
    bar.style.color=errs.length?'#f87171':'#34d399';
  }
  ta.addEventListener('input',lint);lint();
})();
</script>
HTML
}

# Visual firewall backend comparison & migration wizard widget (#391)
sub render_firewall_comparison_html {
    my ($active_driver) = @_;
    $active_driver = lc($active_driver || 'auto');
    my @rows = (
        ['csf',       'cPanel/DA Native',  'High (ipset)',   'Auto-integrated with WHM/DA'],
        ['nftables',  'Kernel Modern',     'Ultra (O(1))',   'Recommended for AlmaLinux 9 / Ubuntu 24.04'],
        ['ipset',     'Kernel Hash Set',   'Very High',      'Ideal for 100k+ bans on legacy iptables'],
        ['firewalld', 'RHEL/Rocky Native', 'High',           'Zero conflict with firewalld zones'],
        ['ufw',       'Ubuntu/Debian',     'Medium',         'Simple VPS setups'],
        ['iptables',  'Universal Linux',   'Medium',         'Universal fallback'],
        ['pf',        'BSD / macOS',       'Ultra (tables)', 'FreeBSD / OpenBSD / pfSense'],
    );
    my $h = '<div class="tg-card"><h3>Firewall Backend Comparison &amp; Migration</h3><table class="tg-table"><thead><tr><th>Driver</th><th>Tier</th><th>Scale</th><th>Notes</th></tr></thead><tbody>';
    for my $r (@rows) {
        my $cur = ($r->[0] eq $active_driver) ? ' <strong>(Active)</strong>' : '';
        $h .= '<tr><td><code>' . html_escape($r->[0]) . '</code>' . $cur . '</td><td>' . html_escape($r->[1]) . '</td><td>' . html_escape($r->[2]) . '</td><td>' . html_escape($r->[3]) . '</td></tr>';
    }
    $h .= '</tbody></table><p class="tg-muted">Switch safely with <code>trapguard-ctl set driver &lt;name&gt; &amp;&amp; trapguard-ctl reload</code>.</p></div>';
    return $h;
}

# Custom favicon badge dot JS when critical incidents occur in Admin tab (#646)
sub render_favicon_badge_js {
    my ($critical_count) = @_;
    my $cnt = int($critical_count || 0);
    return '' if $cnt <= 0;
    return "<script>(function(){var c=document.createElement('canvas');c.width=32;c.height=32;var x=c.getContext('2d');if(!x)return;x.fillStyle='#0f172a';x.fillRect(0,0,32,32);x.fillStyle='#ef4444';x.beginPath();x.arc(24,8,7,0,Math.PI*2);x.fill();var l=document.querySelector('link[rel*=\"icon\"]')||document.createElement('link');l.rel='icon';l.href=c.toDataURL();document.head.appendChild(l);})();</script>";
}

sub render_body {
    my ($st) = @_;
    my $cfg      = $st->{config};
    my $mode     = $st->{mode} || 'whm';
    my $dry_run  = TrapGuard::Config::to_bool($cfg->{dry_run});
    my $enabled  = TrapGuard::Config::to_bool($cfg->{enabled});
    my $running  = $st->{status}{running};
    my $pid      = $st->{status}{pid} || '-';
    my $watched  = $st->{status}{telemetry}{watched_files} // 0;
    my $csrf     = html_escape($st->{csrf_token});
    my $tab      = $st->{tab};
    my $action_u = html_escape(script_url($st));
    my $hid_auth = _hidden_auth($st);

    my $eff_drv  = $st->{status}{telemetry}{driver} || $st->{eff_driver} || 'noop';
    my $drv_up   = uc($eff_drv);

    my $daemon_pill = $running
        ? '<span class="tg-pill tg-pill-ok"><span class="tg-dot tg-dot-ok"></span>Daemon Running · PID ' . html_escape($pid) . '</span>'
        : '<span class="tg-pill tg-pill-danger"><span class="tg-dot tg-dot-danger"></span>Daemon Stopped</span>';

    my $mode_pill = !$enabled
        ? '<span class="tg-pill tg-pill-muted">Detection Paused</span>'
        : ($dry_run
            ? '<span class="tg-pill tg-pill-warn">Dry-Run · Log Only</span>'
            : '<span class="tg-pill tg-pill-active">Active · ' . html_escape(ucfirst($cfg->{ban_mode})) . ' Ban</span>');

    my $fw_pill = $eff_drv eq 'noop'
        ? '<span class="tg-pill tg-pill-danger">Backend: None (Dry-Run)</span>'
        : '<span class="tg-pill tg-pill-info">Firewall: ' . html_escape($drv_up) . '</span>';

    my $logs_pill = '<span class="tg-pill tg-pill-slate">' . int($watched) . ' Watched Log' . ($watched == 1 ? '' : 's') . '</span>';
    my $shield_pct = safety_shield_score($cfg, $st->{cf_realip});
    my $shield_cls = $shield_pct >= 85 ? 'tg-pill-ok' : ($shield_pct >= 60 ? 'tg-pill-warn' : 'tg-pill-danger');
    my $shield_pill = '<span class="tg-pill ' . $shield_cls . '">Safety Shield: ' . int($shield_pct) . '%</span>';

    my $custom_brand = (ref($cfg) eq 'HASH' && defined $cfg->{brand_name} && $cfg->{brand_name} ne '' && $cfg->{brand_name} ne 'TrapGuard Firewall')
        ? $cfg->{brand_name} : '';
    my $custom_logo  = (ref($cfg) eq 'HASH' && defined $cfg->{brand_logo_url} && $cfg->{brand_logo_url} =~ m{\Ahttps?://\S+\z}i)
        ? $cfg->{brand_logo_url} : '';
    my $title_text = $custom_brand ne ''        ? $custom_brand
                   : ($mode eq 'standalone')    ? 'TrapGuard Security Panel'
                   : ($mode eq 'directadmin')   ? 'TrapGuard Firewall Blocker'
                   : 'TrapGuard CSF Blocker';
    my $sub_text   = ($mode eq 'standalone')
        ? 'Real-time multi-server probe watcher, decoy login honeypot &amp; instant firewall blocker.'
        : ($mode eq 'directadmin')
            ? 'Real-time DirectAdmin domain-log watcher, decoy login honeypot &amp; instant firewall blocker.'
            : 'Real-time cPanel/WHM domlogs watcher, decoy login honeypot &amp; instant CSF firewall blocker.';
    my $edition_lbl = ($mode eq 'standalone')  ? ('Standalone · ' . html_escape($st->{hostname}))
                    : ($mode eq 'directadmin') ? 'DirectAdmin Plugin'
                    : 'WHM Plugin';

    my $html = _styles();
    $html .= '<div class="tg-wrap">';

    # Command Header Card (dark-slate security console banner)
    $html .= '<div class="tg-hero">';
    $html .= '<div class="tg-hero-main">';
    $html .= '<div class="tg-brand">';
    my $logo_html = $custom_logo ne ''
        ? '<img src="' . html_escape($custom_logo) . '" alt="' . html_escape($title_text) . '" style="width:36px;height:36px;object-fit:contain;border-radius:6px">'
        : _shield_svg(36);
    $html .= '<div class="tg-logo">' . $logo_html . '</div>';
    $html .= '<div>';
    $html .= '<div class="tg-title-row"><h1 class="tg-title">' . $title_text . '</h1>'
           . '<span class="tg-edition">' . $edition_lbl . '</span></div>';
    $html .= '<p class="tg-subtitle">' . $sub_text . '</p>';
    $html .= '</div></div>';
    $html .= '<div class="tg-status-strip">' . $daemon_pill . $mode_pill . $fw_pill . $logs_pill . $shield_pill . '</div>';
    $html .= '</div>';

    $html .= '<div class="tg-hero-actions">';
    my $refresh_href = _tab_href($action_u, $tab, $st);
    my $refresh_svg = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" style="margin-right:6px" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
    $html .= '<a href="' . $refresh_href . '" class="tg-btn tg-btn-primary" onclick="event.preventDefault();window.location.href=this.href+(this.href.indexOf(\'?\')>=0?\'&\':\'?\')+\'_r=\'+Date.now();" title="Reload latest blocks now">' . $refresh_svg . 'Refresh Blocks</a>';
    $html .= '<button type="button" id="tg-auto-refresh-btn" class="tg-btn tg-btn-ghost" onclick="tgToggleAutoRefresh()" title="Toggle automatic 15-second live refresh">Auto-Refresh: OFF</button>';
    $html .= '<button type="button" id="tg-theme-btn" class="tg-btn tg-btn-ghost" onclick="tgToggleDark()" title="Toggle Dark / Light mode">Dark Mode</button>';
    $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
           . $hid_auth
           . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
           . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
           . '<input type="hidden" name="action" value="toggle_enabled">'
           . '<button type="submit" class="tg-btn tg-btn-ghost">'
           . ($enabled ? 'Pause' : 'Resume') . '</button></form>';

    my $paused_rem = (int($cfg->{paused_until} || 0) > time()) ? (int($cfg->{paused_until}) - time()) : 0;
    if ($paused_rem > 0) {
        my $mins = int(($paused_rem + 59) / 60);
        $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
               . $hid_auth
               . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
               . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
               . '<input type="hidden" name="action" value="resume_now">'
               . '<button type="submit" class="tg-btn tg-btn-ok">Paused (' . $mins . 'm left) — Resume Now</button></form>';
    }
    else {
        $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
               . $hid_auth
               . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
               . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
               . '<input type="hidden" name="action" value="pause_15m">'
               . '<button type="submit" class="tg-btn tg-btn-ghost">Pause 15m</button></form>';
    }

    my $viewer_ip = TrapGuard::IP::normalize_ip($ENV{REMOTE_ADDR} // '');
    if (defined $viewer_ip && $viewer_ip ne '') {
        my $v_guard = TrapGuard::IP->new(
            ignore_private_ips     => TrapGuard::Config::to_bool($cfg->{ignore_private_ips}),
            respect_csf_lists      => TrapGuard::Config::to_bool($cfg->{respect_csf_lists}),
            protect_cloudflare_ips => TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
            cloudflare_file        => $st->{paths}{cloudflare_file},
            csf_list_files         => $cfg->{csf_list_files},
            allowlist_file         => $st->{paths}{allowlist_file},
        );
        my ($v_prot) = $v_guard->is_protected($viewer_ip);
        if ($v_prot) {
            $html .= '<span class="tg-pill tg-pill-ok" title="Your current IP cannot be banned">Your IP (' . html_escape($viewer_ip) . '): Protected</span>';
        }
        else {
            $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
                   . $hid_auth
                   . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                   . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
                   . '<input type="hidden" name="action" value="whitelist_my_ip">'
                   . '<button type="submit" class="tg-btn tg-btn-ok">Whitelist My IP (' . html_escape($viewer_ip) . ')</button></form>';
        }
    }

    $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
           . $hid_auth
           . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
           . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
           . '<input type="hidden" name="action" value="toggle_dry_run">'
           . '<button type="submit" class="tg-btn ' . ($dry_run ? 'tg-btn-danger' : 'tg-btn-amber') . '">'
           . ($dry_run ? 'Enable Active Blocking' : 'Switch to Dry-Run') . '</button></form>';

    $html .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
           . $hid_auth
           . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
           . '<input type="hidden" name="tab" value="' . html_escape($tab) . '">'
           . '<input type="hidden" name="action" value="reload_daemon">'
           . '<button type="submit" class="tg-btn tg-btn-ghost">Reload (SIGHUP)</button></form>';

    if ($mode eq 'standalone') {
        $html .= '<a href="/logout" class="tg-btn tg-btn-ghost">Sign Out</a>';
    }
    $html .= '</div>';
    $html .= '</div>';

    # Alerts (WCAG ARIA live regions #388)
    for my $al (@{$st->{alerts}}) {
        my $cls = 'tg-alert-' . html_escape($al->{type} || 'info');
        $html .= '<div class="tg-alert ' . $cls . '" role="status" aria-live="polite">' . html_escape($al->{text}) . '</div>';
    }

    if (@{$st->{rule_errors} || []}) {
        $html .= '<div class="tg-alert tg-alert-warning"><strong>Rule Warnings:</strong> '
               . html_escape(join(' | ', @{$st->{rule_errors}})) . '</div>';
    }

    if (TrapGuard::Config::to_bool($st->{status}{telemetry}{circuit_breaker_active})) {
        $html .= '<div class="tg-alert tg-alert-warning"><strong>Ban Rate Circuit Breaker Active:</strong> '
               . 'TrapGuard reached <code>max_bans_per_minute</code> (' . int($cfg->{max_bans_per_minute} // 60)
               . '/min) and is throttling additional firewall calls to protect system stability. Check Activity for a botnet wave or an overly broad rule.</div>';
    }

    # KPI Metrics Strip
    my $stats = $st->{stats};
    my $hp_cnt = int(($st->{honeypot} && $st->{honeypot}{deployed_sites}) || 0);
    $html .= '<div class="tg-metrics">';
    $html .= _metric_card('Blocked (24h)',   int($stats->{blocked_24h} || 0),     'danger',  'Last 24 hours');
    $html .= _metric_card('Total Blocked',   int($stats->{total_blocked} || 0),   'primary', 'Recorded in history');
    $html .= _metric_card('Unique IPs',      int($stats->{unique_ips} || 0),      'info',    'Distinct offenders');
    $html .= _metric_card('Active Rules',    int($st->{rule_count} || 0),         'ok',      int($st->{exclusion_count} || 0) . ' exclusions');
    $html .= _metric_card('Decoy Pages',     $hp_cnt,                             'slate',   TrapGuard::Config::to_bool($cfg->{honeypot_enabled}) ? 'Honeypot armed' : 'Honeypot off');
    $html .= '</div>';

    # Navigation Tabs (concise labels so all 6 fit on a single row even inside WHM)
    my @tabs = (
        ['activity',  'Activity',       scalar(@{$st->{events} || []})],
        ['rules',     'Rules &amp; Tester', int($st->{rule_count} || 0)],
        ['allowlist', 'Allowlist',      int($st->{exclusion_count} || 0)],
        ['honeypot',  'Honeypot',       $hp_cnt],
        ['settings',  'Settings',       undef],
        ['system',    'System &amp; Logs',  undef],
    );
    $html .= '<nav class="tg-tabs" aria-label="TrapGuard sections">';
    for my $t (@tabs) {
        my $active = ($tab eq $t->[0]) ? ' tg-tab-active' : '';
        my $count_chip = defined $t->[2]
            ? '<span class="tg-tab-count">' . int($t->[2]) . '</span>'
            : '';
        $html .= '<a class="tg-tab' . $active . '" href="' . _tab_href($action_u, $t->[0], $st) . '">'
               . $t->[1] . $count_chip . '</a>';
    }
    $html .= '</nav>';

    # Active Tab Panel
    $html .= '<div class="tg-panel">';
    if ($tab eq 'activity') {
        $html .= _render_activity_tab($st, $csrf, $action_u, $hid_auth);
    }
    elsif ($tab eq 'rules') {
        $html .= _render_rules_tab($st, $csrf, $action_u, $hid_auth);
    }
    elsif ($tab eq 'allowlist') {
        $html .= _render_allowlist_tab($st, $csrf, $action_u, $hid_auth);
    }
    elsif ($tab eq 'honeypot') {
        $html .= _render_honeypot_tab($st, $csrf, $action_u, $hid_auth);
    }
    elsif ($tab eq 'settings') {
        $html .= _render_settings_tab($st, $csrf, $action_u, $hid_auth);
    }
    elsif ($tab eq 'system') {
        $html .= _render_system_tab($st, $csrf, $action_u, $hid_auth);
    }
    $html .= '</div>';

    $html .= '</div>';
    $html .= '<script>(function(){var k="tg_panel_autorefresh",t=null,b=document.getElementById("tg-auto-refresh-btn");function sync(){if(!b)return;var on=sessionStorage.getItem(k)==="1";b.textContent=on?"Auto-Refresh: ON (15s)":"Auto-Refresh: OFF";b.style.borderColor=on?"#10b981":"";b.style.color=on?"#6ee7b7":"";if(t){clearInterval(t);t=null;}if(on){t=setInterval(function(){if(document.activeElement&&(document.activeElement.tagName==="INPUT"||document.activeElement.tagName==="TEXTAREA"))return;window.location.reload();},15000);}}window.tgToggleAutoRefresh=function(){sessionStorage.setItem(k,sessionStorage.getItem(k)==="1"?"0":"1");sync();};sync();var dk="tg_ui_dark",db=document.getElementById("tg-theme-btn"),wr=document.querySelector(".tg-wrap");function syncDark(){var on=localStorage.getItem(dk)==="1";if(wr)wr.classList.toggle("tg-dark",on);if(document.body)document.body.classList.toggle("tg-dark",on);if(db)db.textContent=on?"Light Mode":"Dark Mode";}window.tgToggleDark=function(){localStorage.setItem(dk,localStorage.getItem(dk)==="1"?"0":"1");syncDark();};syncDark();})();</script>';
    return $html;
}

sub _metric_card {
    my ($label, $value, $tone, $sub) = @_;
    return '<div class="tg-metric tg-metric-' . html_escape($tone) . '">'
         . '<div class="tg-metric-label">' . html_escape($label) . '</div>'
         . '<div class="tg-metric-val">' . html_escape($value) . '</div>'
         . '<div class="tg-metric-sub">' . html_escape($sub || '') . '</div>'
         . '</div>';
}

sub _country_flag_emoji {
    my ($cc) = @_;
    return '' unless defined $cc && $cc =~ /\A([A-Z]{2})\z/i;
    my $u = uc($1);
    return join('', map { sprintf('&#x%X;', 0x1F1E6 + ord($_) - ord('A')) } split //, $u);
}

sub _country_badge {
    my ($cc, $country) = @_;
    return '' unless defined $cc && $cc =~ /\A[A-Z]{2}\z/i;
    $cc = uc($cc);
    my $flag  = _country_flag_emoji($cc);
    my $title = (defined $country && $country ne '') ? "$country ($cc)" : $cc;
    my $label = (defined $country && $country ne '') ? "$cc · $country" : $cc;
    return '<span class="tg-country-chip" title="' . html_escape($title) . '">'
         . $flag . ' ' . html_escape($label) . '</span>';
}

sub resolve_ip_countries {
    my ($data_dir, $ips, %opts) = @_;
    my %out;
    return \%out unless ref($ips) eq 'ARRAY' && @{$ips};

    my $cache_file = (defined $data_dir && $data_dir ne '')
        ? File::Spec->catfile($data_dir, 'geo_cache.json')
        : undef;
    my $cache = {};
    if (defined $cache_file && -f $cache_file) {
        my $parsed = eval { JSON::PP->new->utf8->decode(TrapGuard::Config::read_text_file($cache_file)) };
        $cache = $parsed if ref($parsed) eq 'HASH';
    }

    my $now       = time();
    my $ttl       = 30 * 86400;
    my $max_live  = defined $opts{max_live} ? int($opts{max_live}) : 6;
    my $allow_net = ($ENV{TRAPGUARD_NO_GEO_NET} || $ENV{HARNESS_ACTIVE}) ? 0 : 1;
    my $dirty     = 0;
    my $live_done = 0;

    my %uniq;
    for my $raw (@{$ips}) {
        my $ip = TrapGuard::IP::normalize_ip($raw);
        next unless defined $ip && !$uniq{$ip}++;

        if (ref($cache->{$ip}) eq 'HASH' && ($now - ($cache->{$ip}{ts} || 0)) < $ttl) {
            $out{$ip} = $cache->{$ip} if ($cache->{$ip}{cc} // '') ne '';
            next;
        }

        # Skip non-public / RFC5737 TEST-NET / loopback / RFC1918 ranges
        next if $ip =~ /\A(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|198\.1[89]\.|::1\z|fe80:|fc|fd|2001:db8:)/i;

        next unless $allow_net && $live_done < $max_live;
        $live_done++;

        eval {
            require HTTP::Tiny;
            my $http = HTTP::Tiny->new(timeout => 1.2, verify_SSL => 0);
            my $res  = $http->get("http://ip-api.com/json/$ip?fields=status,countryCode,country");
            if ($res->{success}) {
                my $j = JSON::PP->new->utf8->decode($res->{content});
                if (ref($j) eq 'HASH' && ($j->{status} // '') eq 'success' && ($j->{countryCode} // '') =~ /\A[A-Z]{2}\z/i) {
                    $cache->{$ip} = {
                        cc      => uc($j->{countryCode}),
                        country => ($j->{country} // ''),
                        ts      => $now,
                    };
                    $out{$ip} = $cache->{$ip};
                    $dirty = 1;
                }
            }
        };
    }

    if ($dirty && defined $cache_file) {
        if (scalar(keys %{$cache}) > 25000) {
            my @old = sort { ($cache->{$a}{ts} || 0) <=> ($cache->{$b}{ts} || 0) } keys %{$cache};
            delete $cache->{$_} for @old[0 .. (@old - 20001)];
        }
        eval { TrapGuard::Config::write_file_atomic($cache_file, JSON::PP->new->utf8->canonical->encode($cache) . "\n", 0640); };
    }
    return \%out;
}

sub _render_activity_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $search = html_escape($st->{search});
    my $fa     = $st->{filter_action} || 'all';
    my $drv    = uc($st->{eff_driver} || 'firewall');

    my $out = '<div class="tg-grid-2 tg-mb">';

    # Filter toolbar card
    $out .= '<div class="tg-card tg-card-compact">';
    $out .= '<div class="tg-card-kicker">Filter Event Stream</div>';
    $out .= '<form method="get" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="tab" value="activity">';
    $out .= '<input type="text" name="search" value="' . $search . '" placeholder="Search IP, domain, path, rule..." class="tg-input tg-grow">';
    $out .= '<select name="filter_action" class="tg-select">';
    for my $opt (
        ['all',       'All Events'],
        ['permanent', 'Permanent Bans'],
        ['temporary', 'Temporary Bans'],
        ['dry_run',   'Dry-Run Matches'],
        ['unban',     'Unbans'],
        ['error',     'Errors'],
    ) {
        my $sel = ($fa eq $opt->[0]) ? ' selected' : '';
        $out .= '<option value="' . $opt->[0] . '"' . $sel . '>' . $opt->[1] . '</option>';
    }
    $out .= '</select>';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Filter</button>';
    $out .= '<a href="' . _tab_href($action_u, 'activity', $st) . '" class="tg-btn tg-btn-secondary">Reset</a>';
    $out .= '</form></div>';

    # Quick manual ban card
    $out .= '<div class="tg-card tg-card-compact">';
    $out .= '<div class="tg-card-kicker">Quick Manual Block (' . html_escape($drv) . ')</div>';
    $out .= '<form method="post" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="activity">';
    $out .= '<input type="hidden" name="action" value="manual_ban">';
    $out .= '<input type="text" name="ip" placeholder="IPv4 or IPv6 (e.g. 203.0.113.50)" class="tg-input tg-grow">';
    $out .= '<input type="text" name="ban_reason" placeholder="Reason (optional)" class="tg-input" style="max-width:170px;">';
    $out .= '<button type="submit" class="tg-btn tg-btn-danger">Block IP</button>';
    $out .= '</form></div>';

    $out .= '</div>';

    my $events = $st->{events};
    if (!@{$events}) {
        $out .= '<div class="tg-empty">';
        $out .= '<div class="tg-empty-title">No TrapGuard events recorded yet</div>';
        $out .= '<div class="tg-empty-sub">When a scanner probes a trap rule, hits the decoy login, or triggers a burst scan, the block event appears here in real time.</div>';
        $out .= '</div>';
        return $out;
    }

    my $geo_map = resolve_ip_countries($st->{paths}{data_dir}, [ map { $_->{ip} } @{$events} ]);

    $out .= '<div class="tg-table-wrap"><table class="tg-table">';
    $out .= '<thead><tr>'
          . '<th>Time (UTC)</th><th>Offender IP &amp; Region</th><th>Target &amp; Path</th>'
          . '<th>Verdict &amp; Rule</th><th style="text-align:right">Controls</th>'
          . '</tr></thead><tbody>';

    for my $ev (@{$events}) {
        my $act = $ev->{action} // '';
        my $badge_cls = $act eq 'permanent' ? 'tg-badge-danger'
                      : $act eq 'temporary' ? 'tg-badge-warn'
                      : $act eq 'dry_run'   ? 'tg-badge-info'
                      : $act eq 'unban'     ? 'tg-badge-ok'
                      : 'tg-badge-muted';

        my $ip_raw   = $ev->{ip} // '';
        my $ip_esc   = html_escape($ip_raw);
        my $ev_drv   = html_escape(uc($ev->{driver} || $st->{eff_driver} || 'csf'));
        my $cc       = $ev->{country_code} || ($geo_map->{$ip_raw} ? $geo_map->{$ip_raw}{cc}      : '');
        my $cname    = $ev->{country}      || ($geo_map->{$ip_raw} ? $geo_map->{$ip_raw}{country} : '');
        my $geo_chip = _country_badge($cc, $cname);
        my $iso      = $ev->{iso_time} // '';
        my $short_ts = $iso;
        $short_ts =~ s/\A\d{4}-//;
        $short_ts =~ s/T/ /;
        $short_ts =~ s/Z\z//;

        my $http_st  = int($ev->{status} || 0);
        my $http_cls = ($http_st >= 400) ? 'tg-code-warn' : ($http_st >= 200 ? 'tg-code-ok' : 'tg-code-muted');
        my $ua_esc   = html_escape($ev->{user_agent} // '');

        $out .= '<tr>';
        $out .= '<td class="tg-mono tg-nowrap tg-dim" title="' . html_escape($iso) . '">' . html_escape($short_ts) . '</td>';
        $out .= '<td class="tg-nowrap"><div class="tg-mono"><strong>' . $ip_esc . '</strong></div>'
              . '<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;align-items:center"><span class="tg-chip">' . $ev_drv . '</span>'
              . ($geo_chip ne '' ? $geo_chip : '') . '</div></td>';
        $out .= '<td class="tg-break" title="' . $ua_esc . '">'
              . '<div class="tg-mono"><strong>' . html_escape($ev->{path} // '') . '</strong></div>'
              . '<div class="tg-subline"><span class="tg-mono">' . html_escape($ev->{domain} // '') . '</span>'
              . ($http_st ? ' &middot; <span class="' . $http_cls . '">HTTP ' . $http_st . '</span>' : '')
              . '</div></td>';
        $out .= '<td><div style="margin-bottom:4px"><span class="tg-badge ' . $badge_cls . '">' . html_escape(uc($act)) . '</span></div>'
              . '<span class="tg-rule-chip">' . html_escape($ev->{rule} // '') . '</span></td>';
        $out .= '<td class="tg-nowrap" style="text-align:right">';
        if ($act eq 'permanent' || $act eq 'temporary') {
            $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
                  . $hid_auth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="activity">'
                  . '<input type="hidden" name="action" value="unban_ip">'
                  . '<input type="hidden" name="ip" value="' . $ip_esc . '">'
                  . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-secondary">Unban</button></form> ';
            $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
                  . $hid_auth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="activity">'
                  . '<input type="hidden" name="action" value="allow_and_unban">'
                  . '<input type="hidden" name="ip" value="' . $ip_esc . '">'
                  . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-ok">Allow &amp; Unban</button></form>';
            if (($ev->{path} // '') =~ m{\A/}) {
                $out .= ' <form method="post" action="' . $action_u . '" class="tg-inline-form">'
                      . $hid_auth
                      . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                      . '<input type="hidden" name="tab" value="activity">'
                      . '<input type="hidden" name="action" value="exclude_event_path">'
                      . '<input type="hidden" name="domain" value="' . html_escape($ev->{domain} // '') . '">'
                      . '<input type="hidden" name="path" value="' . html_escape($ev->{path} // '') . '">'
                      . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-ghost" title="Exclude this path on this domain">Exclude Path</button></form>';
            }
            if (($ev->{rule} // '') ne '' && ($ev->{rule} // '') !~ /\A(?:honeypot|manual|burst-scan|login-brute|auth-spray)/i) {
                $out .= ' <form method="post" action="' . $action_u . '" class="tg-inline-form">'
                      . $hid_auth
                      . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                      . '<input type="hidden" name="tab" value="activity">'
                      . '<input type="hidden" name="action" value="suppress_rule">'
                      . '<input type="hidden" name="rule" value="' . html_escape($ev->{rule}) . '">'
                      . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-ghost" title="Suppress this rule globally via exclusions.conf">Suppress Rule</button></form>';
            }
        }
        else {
            $out .= '<span class="tg-muted">&mdash;</span>';
        }
        $out .= '</td></tr>';
    }

    $out .= '</tbody></table></div>';
    return $out;
}

sub _render_rules_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $out = '';

    # Live Probe & Log Line Simulator
    $out .= '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div><h3>Live Probe &amp; Log Line Simulator</h3>'
          . '<p class="tg-help">Test any URL path, User-Agent (e.g. <code>artex-enrich/1.0</code>), or full raw Apache/Nginx/OLS log line across all detection layers (honeypot, static rules, query exploits, User-Agents, exclusions, and IP allowlists).</p></div></div>';
    $out .= '<form method="post" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="rules">';
    $out .= '<input type="hidden" name="action" value="test_probe">';
    $out .= '<input type="text" name="probe_input" value="' . html_escape($st->{probe_input}) . '" placeholder="/old/%70asswords.txt?v=1  or paste a full access log line..." class="tg-input tg-grow">';
    $out .= '<input type="text" name="probe_ua" value="' . html_escape($st->{probe_ua}) . '" placeholder="Optional User-Agent (e.g. artex-enrich/1.0)" class="tg-input" style="min-width:210px;">';
    $out .= '<input type="text" name="probe_domain" value="' . html_escape($st->{probe_domain}) . '" placeholder="Domain (optional)" class="tg-input" style="max-width:170px;">';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Run Test</button>';
    $out .= '</form>';

    if (my $tr = $st->{test_result}) {
        if ($tr->{error}) {
            $out .= '<div class="tg-alert tg-alert-warning" style="margin-top:12px;margin-bottom:0">' . html_escape($tr->{error}) . '</div>';
        }
        else {
            my $cls = $tr->{verdict} eq 'WOULD_BLOCK'   ? 'tg-alert-danger'
                    : $tr->{verdict} eq 'DRY_RUN_MATCH' ? 'tg-alert-warning'
                    : 'tg-alert-success';
            $out .= '<div class="tg-alert ' . $cls . '" style="margin-top:12px;margin-bottom:0">';
            $out .= '<strong>Verdict: ' . html_escape($tr->{verdict}) . '</strong><br>';
            $out .= 'Normalized path: <code>' . html_escape($tr->{normalized_path}) . '</code> '
                  . '&middot; Basename: <code>' . html_escape($tr->{basename} || '-') . '</code> '
                  . '&middot; Domain: <code>' . html_escape($tr->{domain}) . '</code>';
            if (defined $tr->{user_agent} && $tr->{user_agent} ne '') {
                $out .= ' &middot; UA: <code>' . html_escape($tr->{user_agent}) . '</code>';
            }
            if (defined $tr->{matched_rule}) {
                $out .= '<br>Matched rule: <code>' . html_escape($tr->{matched_rule}) . '</code> (' . html_escape($tr->{rule_type}) . ')';
            }
            if (defined $tr->{excluded_by}) {
                $out .= '<br>Excluded by: <code>' . html_escape($tr->{excluded_by}) . '</code>';
            }
            if (defined $tr->{ip}) {
                $out .= '<br>Client IP: <code>' . html_escape($tr->{ip}) . '</code> '
                      . ($tr->{ip_protected} ? '(Protected: ' . html_escape($tr->{ip_reason}) . ')' : '(Eligible for firewall block)');
            }
            $out .= '</div>';
        }
    }
    $out .= '</div>';

    # One-Click Plug-and-Play Protection Presets
    $out .= '<div class="tg-card"><div class="tg-card-head"><div><h3>One-Click Protection Presets</h3>'
          . '<p class="tg-help">Apply a battle-tested profile in one click (automatically backs up your current config first so you can undo anytime).</p></div></div>'
          . '<div style="display:flex;flex-wrap:wrap;gap:8px">';
    for my $pr (
        ['safe',     'Safe (Dry-Run)',        'tg-btn-outline'],
        ['standard', 'Standard (Recommended)','tg-btn-primary'],
        ['strict',   'Strict Fortress',       'tg-btn-amber'],
        ['anti-ai',  'Block AI Scrapers',     'tg-btn-ok'],
    ) {
        $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
              . $hid_auth
              . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
              . '<input type="hidden" name="tab" value="rules">'
              . '<input type="hidden" name="action" value="apply_preset">'
              . '<input type="hidden" name="preset" value="' . $pr->[0] . '">'
              . '<button type="submit" class="tg-btn ' . $pr->[2] . '">' . $pr->[1] . '</button></form>';
    }
    $out .= '</div></div>';

    # Rule Categories & Sections Toggle Panel
    my $cats = $st->{rule_categories} || [];
    if (@{$cats}) {
        my $enabled_cnt = scalar(grep { $_->{enabled} } @{$cats});
        $out .= '<div class="tg-card">';
        $out .= '<div class="tg-card-head"><div><h3>Rule Categories &amp; Sections (' . $enabled_cnt . '/' . scalar(@{$cats}) . ' Active)</h3>'
              . '<p class="tg-help">Turn any built-in Master category or custom section ON or OFF with one click. Toggles persist across daily Master rule updates and hot-reload instantly.</p></div></div>';
        $out .= '<form method="post" action="' . $action_u . '">';
        $out .= $hid_auth;
        $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
        $out .= '<input type="hidden" name="tab" value="rules">';
        $out .= '<input type="hidden" name="action" value="save_categories">';
        $out .= '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:10px;margin-bottom:14px">';
        for my $c (@{$cats}) {
            my $chk   = $c->{enabled} ? ' checked' : '';
            my $bd_c  = $c->{enabled} ? '#bbf7d0' : '#e2e8f0';
            my $bg_c  = $c->{enabled} ? '#f0fdf4' : '#f8fafc';
            my $tag   = !$c->{default_enabled} ? '<span class="tg-pill tg-pill-warn">Opt-In</span>'
                      : $c->{source} eq 'local' ? '<span class="tg-pill tg-pill-info">Custom</span>'
                      : '<span class="tg-pill tg-pill-ok">Master</span>';
            $out .= '<label style="display:flex;gap:10px;align-items:flex-start;padding:11px 12px;border:1px solid ' . $bd_c . ';background:' . $bg_c . ';border-radius:8px;cursor:pointer">';
            $out .= '<input type="checkbox" name="cat_' . html_escape($c->{slug}) . '" value="1"' . $chk . ' style="margin-top:3px;width:16px;height:16px">';
            $out .= '<div style="min-width:0;flex:1"><div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap">'
                  . '<strong style="font-size:13px">' . html_escape($c->{title}) . '</strong> ' . $tag . '</div>';
            if ($c->{description}) {
                $out .= '<div style="font-size:12px;color:#475569;margin-top:3px">' . html_escape($c->{description}) . '</div>';
            }
            $out .= '<div style="font-size:11px;color:#64748b;margin-top:4px"><code>' . html_escape($c->{slug}) . '</code> &middot; '
                  . int($c->{total_rules}) . ' rule(s)' . ($c->{enabled} ? ' &middot; <strong>ON</strong>' : ' &middot; OFF') . '</div>';
            $out .= '</div></label>';
        }
        $out .= '</div>';
        $out .= '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Category Toggles &amp; Hot-Reload</button></div>';
        $out .= '</form></div>';
    }

    # Quick Add Rule + Create Custom Section
    $out .= '<div class="tg-grid-2">';
    $out .= '<div class="tg-card">';
    $out .= '<h3>Quick Add Custom Trap Rule</h3>';
    $out .= '<p class="tg-help">Supported: <code>passwords.txt</code> &middot; <code>/exact/path</code> &middot; <code>/.git/</code> &middot; <code>*.sql.gz</code> &middot; <code>regex:...</code> &middot; <code>ua:mybot</code> &middot; <code>query:regex:...</code></p>';
    $out .= '<form method="post" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="rules">';
    $out .= '<input type="hidden" name="action" value="add_rule">';
    $out .= '<input type="text" name="new_rule" placeholder="e.g. secret.zip, ua:myscraper, /private-backup/" class="tg-input tg-grow">';
    $out .= '<select name="new_rule_section" class="tg-input" style="max-width:170px"><option value="custom">Section: Custom</option>';
    for my $c (@{$cats}) {
        $out .= '<option value="' . html_escape($c->{slug}) . '">' . html_escape($c->{title}) . '</option>';
    }
    $out .= '</select>';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Add Rule</button>';
    $out .= '</form></div>';

    $out .= '<div class="tg-card">';
    $out .= '<h3>Create Custom Rule Section</h3>';
    $out .= '<p class="tg-help">Group your own app-specific traps into a named section you can toggle ON/OFF anytime (saved locally, never overwritten).</p>';
    $out .= '<form method="post" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="rules">';
    $out .= '<input type="hidden" name="action" value="add_custom_section">';
    $out .= '<input type="text" name="section_slug" placeholder="Slug (e.g. my_shop_traps)" class="tg-input" style="max-width:175px">';
    $out .= '<input type="text" name="section_title" placeholder="Title (e.g. My Shop Traps)" class="tg-input" style="max-width:190px">';
    $out .= '<input type="text" name="section_rule" placeholder="Starter rule (e.g. /secret-export.csv)" class="tg-input tg-grow">';
    $out .= '<button type="submit" class="tg-btn tg-btn-ok">Create Section</button>';
    $out .= '</form></div></div>';

    # Full rules.conf editor
    $out .= '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div><h3>Trap Rules Editor</h3>'
          . '<p class="tg-help">File: <code>' . html_escape($st->{paths}{rules_file}) . '</code> &middot; <strong>' . int($st->{rule_count}) . '</strong> compiled active rules. Validated before save and hot-reloaded via SIGHUP.</p></div></div>';
    $out .= '<form method="post" action="' . $action_u . '">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="rules">';
    $out .= '<input type="hidden" name="action" value="save_rules">';
    $out .= '<textarea name="rules_text" rows="20" class="tg-code-editor">' . html_escape($st->{rules_text}) . '</textarea>';
    $out .= '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Rules &amp; Hot-Reload</button></div>';
    $out .= '</form></div>';

    return $out;
}

sub _render_allowlist_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $sum = $st->{ip_summary} || {};

    # Visual protection shield summary strip
    my $out = '<div class="tg-card">';
    $out .= '<h3>Automatic Safety Protections</h3>';
    $out .= '<p class="tg-help">Every candidate ban passes through this veto list before touching your firewall, preventing lockouts and CDN outages.</p>';
    $out .= '<div class="tg-shield-grid">';
    $out .= _shield_tile('Loopback &amp; Reserved', int($sum->{reserved} || 0),   'Always protected');
    $out .= _shield_tile('Private RFC1918 / LAN',   int($sum->{private} || 0),    TrapGuard::Config::to_bool($st->{config}{ignore_private_ips}) ? 'Protected' : 'Disabled in Settings');
    $out .= _shield_tile('Server Own IPs',          int($sum->{server_ips} || 0), 'mainip &amp; /etc/ips');
    $out .= _shield_tile('Custom Allowlist',        int($sum->{allowlist} || 0),  'allowlist.conf');
    $out .= _shield_tile('CSF Allow / Ignore',      int($sum->{csf_lists} || 0),         TrapGuard::Config::to_bool($st->{config}{respect_csf_lists}) ? 'Synced automatically' : 'Disabled in Settings');
    if ($sum->{imunify_whitelist}) {
        $out .= _shield_tile('Imunify360 Whitelist', int($sum->{imunify_whitelist}), 'Synced automatically');
    }
    $out .= _shield_tile('Cloudflare Edges',        int($sum->{cloudflare} || 0),        TrapGuard::Config::to_bool($st->{config}{protect_cloudflare_ips}) ? 'Protected' : 'Disabled in Settings');
    $out .= '</div></div>';

    # Disabled Domains, cPanel Users & WHM Resellers (Opt-Out) Card
    my $dis_doms  = $st->{config}{disabled_domains}   || [];
    my $dis_users = $st->{config}{disabled_users}     || [];
    my $dis_res   = $st->{config}{disabled_resellers} || [];
    my $pa        = $st->{panel_accounts} || { users => [], domains => [], resellers => [], by_user => {}, by_reseller => {} };
    my $opt_file  = TrapGuard::Config::to_bool($st->{config}{allow_user_optout_file});

    $out .= '<div class="tg-card tg-mb">';
    $out .= '<div class="tg-card-head"><div>'
          . '<h3>Disable TrapGuard for Specific Domains, cPanel Users or Resellers '
          . '<span class="tg-badge tg-badge-info" style="margin-left:6px">' . scalar(@{$dis_res}) . ' reseller(s) &middot; ' . scalar(@{$dis_users}) . ' user(s) &middot; ' . scalar(@{$dis_doms}) . ' domain(s)</span>'
          . '</h3>'
          . '<p class="tg-help">Completely bypasses all TrapGuard rules, behavioral detectors, and decoy honeypots for opted-out customers or staging sites without affecting any other hosted account.</p>'
          . '</div>'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
          . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="allowlist">'
          . '<input type="hidden" name="action" value="toggle_user_optout_file">'
          . '<button type="submit" class="tg-btn ' . ($opt_file ? 'tg-btn-ok' : 'tg-btn-secondary') . '">'
          . ($opt_file ? 'User .trapguard-disable File: ON' : 'User .trapguard-disable File: OFF')
          . '</button></form>'
          . '</div>';

    $out .= '<div class="tg-grid-2" style="margin-bottom:12px;">';

    # Disable a Domain form
    $out .= '<div><div class="tg-card-kicker">Disable by Domain (exact or *.wildcard)</div>'
          . '<form method="post" action="' . $action_u . '" class="tg-row-form">'
          . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="allowlist">'
          . '<input type="hidden" name="action" value="disable_domain">'
          . '<input type="text" name="domain" list="tg-hosted-domains" placeholder="e.g. client-site.com or *.staging.com" class="tg-input tg-grow">'
          . '<button type="submit" class="tg-btn tg-btn-amber">Disable Domain</button></form>';
    if (@{$pa->{domains} || []}) {
        $out .= '<datalist id="tg-hosted-domains">'
              . join('', map { '<option value="' . html_escape($_) . '">' } @{$pa->{domains}})
              . '</datalist>';
    }
    if (@{$dis_doms}) {
        $out .= '<div class="tg-cf-chips" style="margin-top:8px;">';
        for my $d (@{$dis_doms}) {
            $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form" style="margin:2px;">'
                  . $hid_auth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="allowlist">'
                  . '<input type="hidden" name="action" value="enable_domain">'
                  . '<input type="hidden" name="domain" value="' . html_escape($d) . '">'
                  . '<button type="submit" class="tg-chip" title="Click to re-enable TrapGuard for ' . html_escape($d) . '">'
                  . html_escape($d) . ' &times;</button></form>';
        }
        $out .= '</div>';
    }
    $out .= '</div>';

    # Disable a cPanel / DirectAdmin User form
    $out .= '<div><div class="tg-card-kicker">Disable by cPanel / DirectAdmin User (all owned domains)</div>'
          . '<form method="post" action="' . $action_u . '" class="tg-row-form">'
          . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="allowlist">'
          . '<input type="hidden" name="action" value="disable_user">'
          . '<input type="text" name="username" list="tg-hosted-users" placeholder="cPanel / account username (e.g. johndoe)" class="tg-input tg-grow">'
          . '<button type="submit" class="tg-btn tg-btn-amber">Disable User</button></form>';
    if (@{$pa->{users} || []}) {
        $out .= '<datalist id="tg-hosted-users">'
              . join('', map {
                  my $cnt = scalar(@{$pa->{by_user}{$_} || []});
                  '<option value="' . html_escape($_) . '">' . html_escape("$_ ($cnt domain" . ($cnt == 1 ? '' : 's') . ')') . '</option>'
              } @{$pa->{users}})
              . '</datalist>';
    }
    if (@{$dis_users}) {
        $out .= '<div class="tg-cf-chips" style="margin-top:8px;">';
        for my $u (@{$dis_users}) {
            my $cnt = scalar(@{$pa->{by_user}{lc($u)} || []});
            my $lbl = $cnt ? "$u ($cnt domains)" : $u;
            $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form" style="margin:2px;">'
                  . $hid_auth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="allowlist">'
                  . '<input type="hidden" name="action" value="enable_user">'
                  . '<input type="hidden" name="username" value="' . html_escape($u) . '">'
                  . '<button type="submit" class="tg-chip" title="Click to re-enable TrapGuard for user ' . html_escape($u) . '">'
                  . html_escape($lbl) . ' &times;</button></form>';
        }
        $out .= '</div>';
    }
    $out .= '</div>';

    # Disable an entire WHM Reseller (all accounts & domains owned by that reseller)
    $out .= '<div style="margin-top:12px;"><div class="tg-card-kicker">Disable by WHM Reseller (all reseller-owned accounts &amp; domains)</div>'
          . '<form method="post" action="' . $action_u . '" class="tg-row-form">'
          . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="allowlist">'
          . '<input type="hidden" name="action" value="disable_reseller">'
          . '<input type="text" name="reseller" list="tg-hosted-resellers" placeholder="WHM reseller username (e.g. opticflux)" class="tg-input tg-grow">'
          . '<button type="submit" class="tg-btn tg-btn-amber">Disable Reseller</button></form>';
    if (@{$pa->{resellers} || []}) {
        $out .= '<datalist id="tg-hosted-resellers">'
              . join('', map {
                  my $cnt = scalar(@{$pa->{by_reseller}{$_} || []});
                  '<option value="' . html_escape($_) . '">' . html_escape("$_ ($cnt account" . ($cnt == 1 ? '' : 's') . ')') . '</option>'
              } @{$pa->{resellers}})
              . '</datalist>';
    }
    if (@{$dis_res}) {
        $out .= '<div class="tg-cf-chips" style="margin-top:8px;">';
        for my $r (@{$dis_res}) {
            my $cnt = scalar(@{$pa->{by_reseller}{lc($r)} || []});
            my $lbl = $cnt ? "$r ($cnt accounts)" : $r;
            $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form" style="margin:2px;">'
                  . $hid_auth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="allowlist">'
                  . '<input type="hidden" name="action" value="enable_reseller">'
                  . '<input type="hidden" name="reseller" value="' . html_escape($r) . '">'
                  . '<button type="submit" class="tg-chip" title="Click to re-enable TrapGuard for reseller ' . html_escape($r) . '">'
                  . html_escape($lbl) . ' &times;</button></form>';
        }
        $out .= '</div>';
    }
    $out .= '</div>';

    $out .= '</div>';

    # Quick Add Allowlist IP
    $out .= '<div class="tg-card tg-card-compact tg-mb">';
    $out .= '<div class="tg-card-kicker">Quick Add Trusted IP / CIDR</div>';
    $out .= '<form method="post" action="' . $action_u . '" class="tg-row-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="allowlist">';
    $out .= '<input type="hidden" name="action" value="quick_allow_ip">';
    $out .= '<input type="text" name="new_allow_ip" placeholder="IP or CIDR (e.g. 203.0.113.10 or 198.51.100.0/24)" class="tg-input tg-grow">';
    $out .= '<input type="text" name="new_allow_comment" placeholder="Label (e.g. Office static IP)" class="tg-input" style="min-width:210px;">';
    $out .= '<button type="submit" class="tg-btn tg-btn-ok">Add to Allowlist</button>';
    $out .= '</form></div>';

    $out .= '<div class="tg-grid-2">';

    # Allowlist editor
    $out .= '<div class="tg-card">';
    $out .= '<h3>IP / CIDR Allowlist</h3>';
    $out .= '<p class="tg-help">File: <code>' . html_escape($st->{paths}{allowlist_file}) . '</code>. One IPv4, IPv6, or CIDR per line.</p>';
    $out .= '<form method="post" action="' . $action_u . '">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="allowlist">';
    $out .= '<input type="hidden" name="action" value="save_allowlist">';
    $out .= '<textarea name="allowlist_text" rows="15" class="tg-code-editor">' . html_escape($st->{allowlist_text}) . '</textarea>';
    $out .= '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Allowlist &amp; Reload</button></div>';
    $out .= '</form></div>';

    # Exclusions editor
    $out .= '<div class="tg-card">';
    $out .= '<h3>Path &amp; Domain Exclusions</h3>';
    $out .= '<p class="tg-help">File: <code>' . html_escape($st->{paths}{exclusions_file}) . '</code>. Use <code>domain:example.com:/path/*</code> for per-domain exemptions.</p>';
    $out .= '<form method="post" action="' . $action_u . '">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="allowlist">';
    $out .= '<input type="hidden" name="action" value="save_exclusions">';
    $out .= '<textarea name="exclusions_text" rows="15" class="tg-code-editor">' . html_escape($st->{exclusions_text}) . '</textarea>';
    $out .= '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Exclusions &amp; Reload</button></div>';
    $out .= '</form></div>';

    $out .= '</div>';

    # Cloudflare Edge Protection & Real-IP Restoration Card
    my $cf_on     = TrapGuard::Config::to_bool($st->{config}{protect_cloudflare_ips});
    my $cf_cidrs  = $st->{cf_cidrs} || [];
    my $cf_realip = $st->{cf_realip} || { servers => [] };
    my @cf_v4     = grep { index($_, ':') < 0 } @{$cf_cidrs};
    my @cf_v6     = grep { index($_, ':') >= 0 } @{$cf_cidrs};
    $out .= '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div>'
          . '<h3>Cloudflare Edge Protection &amp; Forwarded Real-IP '
          . ($cf_on ? '<span class="tg-badge tg-badge-ok" style="margin-left:6px">Ranges Protected</span>' : '<span class="tg-badge tg-badge-warn" style="margin-left:6px">Disabled in Settings</span>')
          . '</h3>'
          . '<p class="tg-help">All ' . scalar(@cf_v4) . ' official IPv4 and ' . scalar(@cf_v6) . ' IPv6 Cloudflare proxy ranges are built in and enforced at both the detection layer and the firewall backend, so Cloudflare edge nodes are never banned.</p>'
          . '</div>'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
          . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="allowlist">'
          . '<input type="hidden" name="action" value="sync_cloudflare">'
          . '<button type="submit" class="tg-btn tg-btn-secondary">Sync Latest Cloudflare Ranges</button></form>'
          . '</div>';

    # Offer to install Cloudflare Real-IP restoration if any detected web server isn't reading CF-Connecting-IP
    $out .= _render_cf_realip_block($st, $csrf, $action_u, $hid_auth, 'allowlist');

    $out .= '<h4 class="tg-subhead">Protected Cloudflare Edge CIDR Ranges (' . scalar(@{$cf_cidrs}) . ')</h4>';
    $out .= '<div class="tg-cf-chips">'
          . join('', map { '<span class="tg-chip">' . html_escape($_) . '</span>' } @{$cf_cidrs})
          . '</div>';
    $out .= '</div>';

    return $out;
}

sub _render_cf_realip_block {
    my ($st, $csrf, $action_u, $hid_auth, $cur_tab) = @_;
    my $cf = $st->{cf_realip} || { servers => [] };
    my @srvs = @{$cf->{servers} || []};
    return '' unless @srvs;

    my $out = '';

    if ($cf->{any_installable}) {
        $out .= '<div class="tg-alert tg-alert-warning" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">';
        $out .= '<div><strong>Cloudflare Forwarded IP (<code>CF-Connecting-IP</code>) Is Not Installed</strong><br>'
              . 'Without Real-IP restoration, traffic proxied through Cloudflare logs Cloudflare edge IPs instead of the real visitor IP. '
              . 'TrapGuard can safely install a drop-in config (tested with <code>httpd -t</code> / <code>nginx -t</code> before reload, with automatic rollback on error).</div>';
        $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
              . $hid_auth
              . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
              . '<input type="hidden" name="tab" value="' . html_escape($cur_tab) . '">'
              . '<input type="hidden" name="action" value="install_cf_realip">'
              . '<button type="submit" class="tg-btn tg-btn-primary">Install Cloudflare Real-IP Now</button></form>';
        $out .= '</div>';
    }

    $out .= '<div class="tg-table-wrap" style="margin-bottom:12px"><table class="tg-table tg-table-tight">';
    $out .= '<thead><tr><th>Web Server</th><th>CF-Connecting-IP Status</th><th>Details</th></tr></thead><tbody>';
    my $needs_ols_hint = 0;
    for my $s (@srvs) {
        my $badge = $s->{configured}
            ? '<span class="tg-badge tg-badge-ok">' . ($s->{managed} ? 'Installed (TrapGuard)' : 'Configured') . '</span>'
            : '<span class="tg-badge tg-badge-warn">Not Configured</span>';
        $needs_ols_hint = 1 if !$s->{configured} && ($s->{id} eq 'openlitespeed' || $s->{id} eq 'litespeed');
        $out .= '<tr><td class="tg-mono"><strong>' . html_escape($s->{label}) . '</strong></td>'
              . '<td>' . $badge . '</td>'
              . '<td class="tg-dim tg-break">' . html_escape($s->{note} // '') . '</td></tr>';
    }
    $out .= '</tbody></table></div>';

    if ($needs_ols_hint) {
        my $tlist = TrapGuard::CloudflareRealIP::generate_litespeed_trusted_list($st->{cf_cidrs});
        $out .= '<div class="tg-alert tg-alert-info" style="margin-bottom:12px">'
              . '<strong>LiteSpeed / OpenLiteSpeed Setup:</strong> In WebAdmin &rarr; <em>Server Configuration &rarr; General</em>, set <code>Use Client IP in Header</code> to <strong>Trusted IP Only</strong>, '
              . 'then paste this into <em>Security &rarr; Access Control &rarr; Allowed List</em>:<br>'
              . '<code style="display:block;margin-top:6px;padding:8px">' . html_escape($tlist) . '</code></div>';
    }

    if ($cf->{any_managed}) {
        $out .= '<div class="tg-btn-row" style="margin-bottom:12px">';
        $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">'
              . $hid_auth
              . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
              . '<input type="hidden" name="tab" value="' . html_escape($cur_tab) . '">'
              . '<input type="hidden" name="action" value="remove_cf_realip">'
              . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-secondary">Remove TrapGuard Real-IP Drop-In</button></form>';
        $out .= '</div>';
    }

    return $out;
}

sub _shield_tile {
    my ($name, $count, $note) = @_;
    return '<div class="tg-shield-tile">'
         . '<div class="tg-shield-num">' . html_escape($count) . '</div>'
         . '<div class="tg-shield-name">' . $name . '</div>'
         . '<div class="tg-shield-note">' . $note . '</div>'
         . '</div>';
}

sub _render_honeypot_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $hp     = $st->{honeypot} || {};
    my $marker = html_escape($hp->{marker} || '');

    my $out = '<div class="tg-grid-2 tg-mb">';

    # Left: Controls & Behavior
    $out .= '<div class="tg-card">';
    $out .= '<h3>Decoy Login Honeypot</h3>';
    $out .= '<div class="tg-badges" style="margin-bottom:12px;">'
          . ($hp->{enabled} ? '<span class="tg-badge tg-badge-ok">Armed &amp; Watching</span>' : '<span class="tg-badge tg-badge-muted">Disabled in Settings</span>')
          . ' <span class="tg-badge tg-badge-info">' . int($hp->{deployed_sites} || 0) . ' Domain(s) Deployed</span>'
          . '</div>';
    $out .= '<p class="tg-help">Plants a single realistic, domain-neutral <strong>fictional</strong> login page at <code>/login.php</code> on eligible domains (never placed if WordPress, <code>wp-login.php</code>, <code>/admin</code>, <code>/wp-admin</code>, an existing <code>login.php</code>, or any real login surface already exists). '
          . 'Marked <code>noindex, nofollow</code> so search engines ignore it. The login form submits to your secret random marker endpoint &mdash; '
          . 'any submission proves automated probing and triggers an immediate firewall ban.</p>';
    $out .= '<div class="tg-kv-box"><span>Secret Marker Endpoint</span><code>' . ($marker || '(not generated yet)') . '</code></div>';
    $out .= '<p class="tg-help" style="margin-top:10px"><strong>Real-Login Safety:</strong> Domains containing any of '
          . '<code>wp-login.php</code>, <code>login.asp</code>, <code>signin.php</code>, <code>admin/</code>, <code>wp-admin/</code>, <code>administrator/</code>, <code>cpanel/</code>, <code>webadmin/</code>, <code>panel/</code>, <code>manager/</code>, <code>dashboard/</code>, or <code>phpmyadmin/</code> '
          . 'are skipped automatically so genuine login pages are never shadowed or overwritten.</p>';

    $out .= '<form method="post" action="' . $action_u . '" style="margin-top:14px">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="honeypot">';
    $out .= '<input type="hidden" name="action" value="honeypot_install">';
    $out .= '<div class="tg-check-stack">';
    $out .= '<label class="tg-switch"><input type="checkbox" name="new_marker" value="1"><span class="tg-slider"></span><span>Rotate to a fresh random secret marker</span></label>';
    $out .= '<label class="tg-switch"><input type="checkbox" name="force" value="1"><span class="tg-slider"></span><span>Overwrite existing paths (<code>--force</code>)</span></label>';
    $out .= '</div>';
    $out .= '<div class="tg-form-actions tg-btn-row">';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Deploy / Refresh Decoy Page</button>';
    $out .= '</form>';

    $out .= '<form method="post" action="' . $action_u . '" class="tg-inline-form">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="honeypot">';
    $out .= '<input type="hidden" name="action" value="honeypot_remove">';
    $out .= '<button type="submit" class="tg-btn tg-btn-danger">Remove All Decoys</button>';
    $out .= '</form></div></div>';

    # Right: Visual Miniature Preview of Decoy Page
    $out .= '<div class="tg-card">';
    $out .= '<h3>Decoy Page Appearance Preview</h3>';
    $out .= '<p class="tg-help">What an automated scanner or curious intruder sees at <code>/login.php</code> (zero server or domain branding):</p>';
    $out .= '<div class="tg-decoy-preview">';
    $out .= '<div class="tg-decoy-card">';
    $out .= '<div class="tg-decoy-title">Staff Login</div>';
    $out .= '<div class="tg-decoy-sub">Authorized personnel only &mdash; sign in to continue</div>';
    $out .= '<div class="tg-decoy-input">Username</div>';
    $out .= '<div class="tg-decoy-input">Password</div>';
    $out .= '<div class="tg-decoy-btn">Sign In</div>';
    $out .= '<div class="tg-decoy-foot">All activity on this network is monitored &amp; recorded</div>';
    $out .= '</div></div>';
    $out .= '</div>';

    $out .= '</div>';

    my $sites = $hp->{sites} || {};
    if (%{$sites}) {
        $out .= '<div class="tg-card"><h3>Deployed Decoy Pages</h3>';
        $out .= '<div class="tg-table-wrap"><table class="tg-table">';
        $out .= '<thead><tr><th>Domain</th><th>Owner / Source</th><th>Decoy File</th><th>Deployed (UTC)</th></tr></thead><tbody>';
        for my $docroot (sort keys %{$sites}) {
            my $s = $sites->{$docroot};
            $out .= '<tr><td class="tg-mono"><strong>' . html_escape($s->{domain}) . '</strong></td>'
                  . '<td class="tg-mono">' . html_escape($s->{user}) . '</td>'
                  . '<td class="tg-mono tg-break">' . html_escape($s->{file}) . '</td>'
                  . '<td class="tg-mono tg-nowrap tg-dim">' . html_escape($s->{added} // '') . '</td></tr>';
        }
        $out .= '</tbody></table></div></div>';
    }

    return $out;
}

sub _toggle_row {
    my ($name, $checked, $title, $desc) = @_;
    return '<label class="tg-switch tg-switch-block">'
         . '<input type="checkbox" name="' . html_escape($name) . '" value="1"' . ($checked ? ' checked' : '') . '>'
         . '<span class="tg-slider"></span>'
         . '<span class="tg-switch-text"><strong>' . $title . '</strong><small>' . $desc . '</small></span>'
         . '</label>';
}

sub _render_settings_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $cfg = $st->{config};

    my $b = sub { TrapGuard::Config::to_bool($cfg->{$_[0]}) };
    my $dirs_str      = join("\n", @{$cfg->{watch_dirs}     || []});
    my $files_str     = join("\n", @{$cfg->{watch_files}    || []});
    my $csf_lists_str = join("\n", @{$cfg->{csf_list_files} || []});
    my $web_roots_str = _format_web_roots_text($cfg->{web_roots});
    my $codes_str     = join(', ', @{$cfg->{ignore_status_codes}     || []});
    my $burst_str     = join(', ', @{$cfg->{burst_scan_status_codes} || [400, 403, 404, 405]});
    my $cur_drv       = $cfg->{driver} || 'auto';
    my $auto_choice   = $st->{fw_detect}{chosen} || 'noop';

    my $out = '<form method="post" action="' . $action_u . '">';
    $out .= $hid_auth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="settings">';
    $out .= '<input type="hidden" name="action" value="save_settings">';

    # Card 1: Core Protection & Blocking Policy
    $out .= '<div class="tg-card">';
    $out .= '<h3>1. Core Protection &amp; Blocking Policy</h3>';
    $out .= '<p class="tg-help">Control overall enforcement, ban duration, hit thresholds, and per-IP cooldown deduplication.</p>';
    $out .= '<div class="tg-switch-grid">';
    $out .= _toggle_row('enabled',          $b->('enabled'),          'Enable TrapGuard Detection',  'Master switch for live log analysis and banning.');
    $out .= _toggle_row('dry_run',          $b->('dry_run'),          'Dry-Run Mode (Log Only)',     'Record matches in history without invoking the firewall.');
    $out .= _toggle_row('case_insensitive', $b->('case_insensitive'), 'Case-Insensitive Matching',   'Match /PASSWORDS.TXT and /passwords.txt identically.');
    $out .= '</div>';

    $out .= '<div class="tg-form-grid" style="margin-top:14px">';
    $out .= '<div class="tg-field"><label>Firewall Backend Driver</label><select name="driver" class="tg-select">';
    for my $opt (
        ['auto',       "Auto-detect (currently resolves to: " . uc($auto_choice) . ")"],
        ['csf',        'CSF — ConfigServer Security &amp; Firewall'],
        ['imunify360', 'Imunify360 — Firewall Drop List (imunify360-agent)'],
        ['fail2ban',   'fail2ban — programmatic jail (fail2ban-client)'],
        ['nftables',   'nftables — O(1) kernel hash set (inet trapguard)'],
        ['ufw',        'UFW — Uncomplicated Firewall (Ubuntu/Debian)'],
        ['firewalld',  'firewalld — Rich Rule Drops (RHEL/Alma/Rocky)'],
        ['iptables',   'iptables / ip6tables — direct INPUT DROP'],
        ['noop',       'None (noop — detection &amp; logging only)'],
    ) {
        my $sel = ($cur_drv eq $opt->[0]) ? ' selected' : '';
        $out .= '<option value="' . $opt->[0] . '"' . $sel . '>' . $opt->[1] . '</option>';
    }
    $out .= '</select></div>';

    $out .= '<div class="tg-field"><label>Ban Mode</label><select name="ban_mode" class="tg-select">';
    $out .= '<option value="permanent"' . ($cfg->{ban_mode} eq 'permanent' ? ' selected' : '') . '>Permanent Ban (csf -d / persistent DROP)</option>';
    $out .= '<option value="temporary"' . ($cfg->{ban_mode} eq 'temporary' ? ' selected' : '') . '>Temporary Ban (csf -td / timed expiry)</option>';
    $out .= '</select></div>';

    $out .= '<div class="tg-field"><label>Temporary Ban TTL (seconds)</label>'
          . '<input type="number" name="temp_ban_ttl" min="60" max="31536000" value="' . int($cfg->{temp_ban_ttl}) . '" class="tg-input"></div>';

    $out .= '<div class="tg-field"><label>Hit Threshold (1 = block immediately)</label>'
          . '<input type="number" name="hit_threshold" min="1" max="100" value="' . int($cfg->{hit_threshold}) . '" class="tg-input"></div>';

    $out .= '<div class="tg-field"><label>Hit Window (seconds, when threshold &gt; 1)</label>'
          . '<input type="number" name="hit_window_sec" min="5" max="86400" value="' . int($cfg->{hit_window_sec}) . '" class="tg-input"></div>';

    $out .= '<div class="tg-field"><label>Per-IP Cooldown (seconds, 0 = disabled)</label>'
          . '<input type="number" name="cooldown_sec" min="0" max="604800" value="' . int($cfg->{cooldown_sec}) . '" class="tg-input"></div>';

    $out .= '<div class="tg-field"><label>Circuit Breaker: Max Bans / Min (0 = unlimited)</label>'
          . '<input type="number" name="max_bans_per_minute" min="0" max="10000" value="' . int($cfg->{max_bans_per_minute} // 60) . '" class="tg-input"></div>';
    $out .= '</div></div>';

    # Card 2 & Card 3 side-by-side
    $out .= '<div class="tg-grid-2">';

    # Card 2: Firewall Backend Configuration
    $out .= '<div class="tg-card">';
    $out .= '<h3>2. Firewall Backend Options</h3>';
    $out .= '<p class="tg-help">Paths and timeouts for CSF, fail2ban, and allow/ignore list synchronization.</p>';
    $out .= '<div class="tg-form-stack">';
    $out .= '<div class="tg-field"><label>CSF Binary Path</label>'
          . '<input type="text" name="csf_bin" value="' . html_escape($cfg->{csf_bin}) . '" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Firewall Command Timeout (seconds)</label>'
          . '<input type="number" name="csf_timeout_sec" min="3" max="120" value="' . int($cfg->{csf_timeout_sec} // 15) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>fail2ban Jail Name (for fail2ban driver)</label>'
          . '<input type="text" name="f2b_jail" value="' . html_escape($cfg->{f2b_jail} // 'trapguard') . '" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>CSF Allow / Ignore Files to Respect (one per line)</label>'
          . '<textarea name="csf_list_files" rows="7" class="tg-code-editor">' . html_escape($csf_lists_str) . '</textarea></div>';
    $out .= '</div></div>';

    # Card 3: Burst-Scan Detection & Safety Guardrails
    $out .= '<div class="tg-card">';
    $out .= '<h3>3. Burst-Scan &amp; Safety Guardrails</h3>';
    $out .= '<p class="tg-help">Catch ARTEX / ffuf / gobuster 404/403 directory fuzzing storms while protecting trusted networks.</p>';
    $out .= '<div class="tg-check-stack">';
    $out .= _toggle_row('burst_scan_enabled',     $b->('burst_scan_enabled'),     'Burst-Scan Auto-Ban',        'Ban IPs hitting too many distinct error paths rapidly.');
    $out .= _toggle_row('ignore_private_ips',     $b->('ignore_private_ips'),     'Protect Private LAN IPs',    'Never ban RFC1918, CGNAT, or ULA ranges.');
    $out .= _toggle_row('respect_csf_lists',      $b->('respect_csf_lists'),      'Respect CSF Allow/Ignore',   'Honor csf.allow, csf.ignore, and cPanel AutoSSL lists.');
    $out .= _toggle_row('protect_cloudflare_ips', $b->('protect_cloudflare_ips'), 'Protect Cloudflare Edges',   'Prevent banning Cloudflare proxy ranges if mod_remoteip is absent.');
    $out .= _toggle_row('protect_search_crawlers', $b->('protect_search_crawlers'), 'Protect Googlebot/Bingbot &amp; Public DNS', 'Never ban verified crawler ranges or 1.1.1.1/8.8.8.8/9.9.9.9 resolvers.');
    $out .= _toggle_row('progressive_escalation', $b->('progressive_escalation'), 'Progressive Escalation',     'In temporary mode, upgrade repeat offenders to permanent bans.');
    $out .= _toggle_row('webhook_on_critical', $b->('webhook_on_critical'), 'Webhook on Critical Exploits', 'Send a JSON alert when honeypot/SQLi/RCE rules fire.');
    $out .= _toggle_row('webhook_on_circuit_breaker', $b->('webhook_on_circuit_breaker'), 'Webhook on Circuit Breaker', 'Send a JSON alert when ban-rate throttling engages.');
    $out .= '</div>';

    $out .= '<div class="tg-form-grid-2" style="margin-top:12px">';
    $out .= '<div class="tg-field"><label>Burst Threshold (distinct paths)</label>'
          . '<input type="number" name="burst_scan_threshold" min="5" max="5000" value="' . int($cfg->{burst_scan_threshold} // 30) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Burst Window (seconds)</label>'
          . '<input type="number" name="burst_scan_window_sec" min="5" max="3600" value="' . int($cfg->{burst_scan_window_sec} // 30) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Burst Trigger HTTP Codes</label>'
          . '<input type="text" name="burst_scan_status_codes" value="' . html_escape($burst_str) . '" placeholder="400, 403, 404, 405" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Ignored HTTP Status Codes</label>'
          . '<input type="text" name="ignore_status_codes" value="' . html_escape($codes_str) . '" placeholder="Blank = block all" class="tg-input tg-mono"></div>';
    $out .= '</div></div>';

    $out .= '</div>';

    # Card 4: Log Sources & Honeypot Docroots
    $out .= '<div class="tg-card">';
    $out .= '<h3>4. Watched Log Sources &amp; Honeypot Configuration</h3>';
    $out .= '<p class="tg-help">Directories and files tailed by the daemon, plus honeypot marker and optional manual web roots (for OpenLiteSpeed or custom setups).</p>';
    $out .= '<div class="tg-grid-2" style="margin-bottom:12px;align-items:center">';
    $out .= _toggle_row('honeypot_enabled', $b->('honeypot_enabled'), 'Enable Decoy Login Honeypot', 'Instantly ban any IP submitting the decoy login marker endpoint.');
    $out .= '<div class="tg-field"><label>Honeypot Secret Marker (4–64 lowercase a–z, 0–9, _)</label>'
          . '<input type="text" name="honeypot_marker" value="' . html_escape($cfg->{honeypot_marker} // '') . '" placeholder="Auto-generated on Honeypot tab" class="tg-input tg-mono"></div>';
    $out .= '</div>';

    $out .= '<div class="tg-grid-3">';
    $out .= '<div class="tg-field"><label>Watched Log Directories</label>'
          . '<textarea name="watch_dirs" rows="5" class="tg-code-editor">' . html_escape($dirs_str) . '</textarea>'
          . '<small class="tg-field-hint">One directory per line (scanned recursively).</small></div>';
    $out .= '<div class="tg-field"><label>Watched Single Log Files</label>'
          . '<textarea name="watch_files" rows="5" class="tg-code-editor">' . html_escape($files_str) . '</textarea>'
          . '<small class="tg-field-hint">One access-log file path per line.</small></div>';
    $out .= '<div class="tg-field"><label>Manual Honeypot Web Roots</label>'
          . '<textarea name="web_roots" rows="5" class="tg-code-editor" placeholder="/var/www/html&#10;shop.example.com=/srv/shop/public">' . html_escape($web_roots_str) . '</textarea>'
          . '<small class="tg-field-hint">Optional: <code>/path</code> or <code>domain=/path</code>.</small></div>';
    $out .= '</div></div>';

    # Card 5: Daemon Performance & Standalone Dashboard
    $out .= '<div class="tg-card">';
    $out .= '<h3>5. Daemon Performance &amp; Standalone Web Panel</h3>';
    $out .= '<p class="tg-help">Polling cadence, open file cap, history retention, and standalone web server bind address (host/port changes apply on <code>trapguard-web</code> restart).</p>';
    $out .= '<div class="tg-form-grid">';
    $out .= '<div class="tg-field"><label>Log Poll Interval (ms)</label>'
          . '<input type="number" name="poll_interval_ms" min="50" max="10000" value="' . int($cfg->{poll_interval_ms}) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Directory Rescan Interval (seconds)</label>'
          . '<input type="number" name="rescan_interval_sec" min="1" max="300" value="' . int($cfg->{rescan_interval_sec}) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Max Open Log Files</label>'
          . '<input type="number" name="max_open_files" min="32" max="65535" value="' . int($cfg->{max_open_files} // 4096) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Max History Entries (blocks.jsonl)</label>'
          . '<input type="number" name="max_history_entries" min="100" max="100000" value="' . int($cfg->{max_history_entries} // 5000) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Daemon Log Level</label><select name="log_level" class="tg-select">';
    for my $lvl (qw(debug info warn error)) {
        my $sel = (($cfg->{log_level} || 'info') eq $lvl) ? ' selected' : '';
        $out .= '<option value="' . $lvl . '"' . $sel . '>' . ucfirst($lvl) . '</option>';
    }
    $out .= '</select></div>';
    $out .= '</div>';

    $out .= '<div class="tg-divider"></div>';
    $out .= '<div class="tg-form-grid-2">';
    $out .= '<div class="tg-field"><label>Standalone Dashboard Bind Host (<code>ui_host</code>)</label>'
          . '<input type="text" name="ui_host" value="' . html_escape($cfg->{ui_host} // '127.0.0.1') . '" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Standalone Dashboard Port (<code>ui_port</code>)</label>'
          . '<input type="number" name="ui_port" min="1" max="65535" value="' . int($cfg->{ui_port} // 8282) . '" class="tg-input"></div>';
    $out .= '</div></div>';

    # Card 6: Central Master Server Reporting & Daily Rules Sync
    $out .= '<div class="tg-card">';
    $out .= '<h3>6. Central Master Server &amp; Daily Rules Sync</h3>';
    $out .= '<p class="tg-help">Forward every blocked IP to your central Master server (e.g. <code>https://trapguardfirewall.com</code>), register this server automatically around midnight UTC, and pull updated Master Rules daily without overwriting local rules.</p>';
    $out .= '<div class="tg-switch-grid tg-mb">'
          . _toggle_row('master_enabled',    $b->('master_enabled'),    'Enable Master Event Reporting &amp; Check-In', 'Stream blocked IPs and register this server at midnight UTC.')
          . _toggle_row('master_auto_register', $b->('master_auto_register'), 'Auto-Register Unique Token If Missing', 'Retry automatic registration hourly until Master issues a token.')
          . _toggle_row('master_rules_sync', $b->('master_rules_sync'), 'Auto-Sync Master Rules Daily',                 'Check Master rules feed daily and validate before applying.')
          . _toggle_row('master_blocklist_sync', $b->('master_blocklist_sync'), 'Also Pull Global Master Blocklist',      'Import the published fleet blocklist (validated) into local history.')
          . '</div>';
    $out .= '<div class="tg-form-grid">';
    $out .= '<div class="tg-field"><label>Master Server URL (<code>master_url</code>)</label>'
          . '<input type="text" name="master_url" value="' . html_escape($cfg->{master_url} // 'https://trapguardfirewall.com') . '" placeholder="https://trapguardfirewall.com" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Unique Server Token (<code>master_api_key</code>)</label>'
          . '<input type="password" name="master_api_key" value="' . html_escape($cfg->{master_api_key} // '') . '" placeholder="tgs_... unique token issued during install" class="tg-input tg-mono">'
          . (($cfg->{master_token_id} // '') ne ''
              ? '<div class="tg-help" style="margin:4px 0 0">Active Token ID: <code>' . html_escape($cfg->{master_token_id}) . '</code> · Tier: <strong>' . html_escape(uc($cfg->{master_trust_tier} || 'probation')) . '</strong></div>'
              : '')
          . '</div>';
    $out .= '<div class="tg-field"><label>HMAC Signing Secret (<code>master_signing_secret</code>)</label>'
          . '<input type="password" name="master_signing_secret" value="' . html_escape($cfg->{master_signing_secret} // '') . '" placeholder="Auto-provisioned with unique server token" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Master Rules Feed URL (<code>master_rules_url</code>)</label>'
          . '<input type="text" name="master_rules_url" value="' . html_escape($cfg->{master_rules_url} // 'https://trapguardfirewall.com/feeds/rules.txt') . '" placeholder="https://trapguardfirewall.com/feeds/rules.txt" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Server / Node Name (blank = hostname)</label>'
          . '<input type="text" name="master_node_name" value="' . html_escape($cfg->{master_node_name} // '') . '" placeholder="e.g. cpanel-us-east-1" class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Daily Check-In Hour (UTC, 0 = Midnight)</label>'
          . '<input type="number" name="master_checkin_hour_utc" min="0" max="23" value="' . int($cfg->{master_checkin_hour_utc} // 0) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Master HTTP Timeout (seconds)</label>'
          . '<input type="number" name="master_timeout_sec" min="1" max="30" value="' . int($cfg->{master_timeout_sec} // 6) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Alert Webhook URL (Slack / Discord / generic JSON)</label>'
          . '<input type="text" name="webhook_url" value="' . html_escape($cfg->{webhook_url} // '') . '" placeholder="https://hooks.slack.com/services/..." class="tg-input tg-mono"></div>';
    $out .= '<div class="tg-field"><label>Escalation Threshold (bans before permanent)</label>'
          . '<input type="number" name="escalation_threshold" min="2" max="50" value="' . int($cfg->{escalation_threshold} // 3) . '" class="tg-input"></div>';
    $out .= '<div class="tg-field"><label>Escalation Window (days)</label>'
          . '<input type="number" name="escalation_window_days" min="1" max="365" value="' . int($cfg->{escalation_window_days} // 30) . '" class="tg-input"></div>';
    $out .= '</div></div>';

    # Sticky Save Bar
    $out .= '<div class="tg-save-bar">';
    $out .= '<div class="tg-help" style="margin:0">Saving validates every setting atomically and sends <code>SIGHUP</code> to hot-reload the running daemon.</div>';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary tg-btn-lg">Save All Settings &amp; Reload</button>';
    $out .= '</div>';

    $out .= '</form>';

    # Separate Master Quick Actions (Register Unique Token / Test / Check In / Sync Rules) outside main form
    $out .= '<div class="tg-card tg-card-compact" style="margin-top:12px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">'
          . '<div class="tg-help" style="margin:0">Master quick actions (using saved Master URL):</div>'
          . '<div class="tg-btn-row">'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">' . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="settings"><input type="hidden" name="action" value="register_master">'
          . '<input type="password" name="enrollment_key" placeholder="Optional enrollment key" class="tg-input" style="max-width:190px;padding:6px 8px;font-size:12px">'
          . '<button type="submit" class="tg-btn tg-btn-primary">Generate Unique Token</button></form>'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">' . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="settings"><input type="hidden" name="action" value="test_master">'
          . '<button type="submit" class="tg-btn tg-btn-secondary">Test Connection</button></form>'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">' . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="settings"><input type="hidden" name="action" value="checkin_master">'
          . '<button type="submit" class="tg-btn tg-btn-secondary">Check In Now</button></form>'
          . '<form method="post" action="' . $action_u . '" class="tg-inline-form">' . $hid_auth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="settings"><input type="hidden" name="action" value="sync_master_rules">'
          . '<button type="submit" class="tg-btn tg-btn-secondary">Sync Master Rules</button></form>'
          . '</div></div>';
    return $out;
}

# WHM Reseller scoped read-only dashboard showing only domains owned by that reseller (#564, #1360)
sub render_reseller_scoped_dashboard {
    my ($reseller, $owned_domains, $blocks) = @_;
    my %dom = map { lc($_) => 1 } @{$owned_domains || []};
    my @mine = grep { $dom{lc($_->{domain} // '')} } @{$blocks || []};
    my $h = '<div class="tg-card"><h3>Reseller Security Summary: ' . html_escape($reseller // 'reseller') . '</h3>'
          . '<p>Owned Domains: <strong>' . scalar(keys %dom) . '</strong> &middot; Recent Blocks: <strong>' . scalar(@mine) . '</strong></p>'
          . '<ul>';
    for my $b (@mine[0 .. ($#mine < 19 ? $#mine : 19)]) {
        $h .= '<li><code>' . html_escape($b->{ip} // '') . '</code> &mdash; ' . html_escape($b->{domain} // '') . ' (' . html_escape($b->{rule} // '') . ')</li>';
    }
    $h .= '</ul></div>';
    return $h;
}

# DirectAdmin user/reseller read-only security widget filtered strictly to customer domains (#395, #1359)
sub render_directadmin_user_widget {
    my ($username, $user_domains, $blocks) = @_;
    return render_reseller_scoped_dashboard("DirectAdmin:$username", $user_domains, $blocks);
}

sub _render_system_tab {
    my ($st, $csrf, $action_u, $hid_auth) = @_;
    my $cfg  = $st->{config};
    my $det  = $st->{fw_detect} || {};
    my $tel  = $st->{status}{telemetry} || {};
    my $webs = $st->{webservers} || [];

    my $out = '<div class="tg-grid-2 tg-mb">';

    # Environment & Firewall Matrix
    $out .= '<div class="tg-card">';
    $out .= '<h3>Environment &amp; Firewall Detection</h3>';
    $out .= '<div class="tg-kv-list">';
    $out .= _kv_row('Platform',      $st->{is_cpanel} ? 'cPanel / WHM Server' : 'Standalone Linux Server');
    $out .= _kv_row('Hostname',      $st->{hostname});
    $out .= _kv_row('Web Servers',   (@{$webs} ? join(', ', @{$webs}) : 'None auto-detected (using configured paths)'));
    $out .= _kv_row('Configured Driver', uc($cfg->{driver} || 'auto'));
    $out .= _kv_row('Effective Backend', uc($st->{eff_driver} || 'noop'));
    $out .= '</div>';

    $out .= '<h4 class="tg-subhead">Firewall Backends (Priority: CSF &rarr; Imunify360 &rarr; fail2ban &rarr; iptables)</h4>';
    $out .= '<div class="tg-table-wrap"><table class="tg-table tg-table-tight">';
    $out .= '<thead><tr><th>Backend</th><th>Status</th><th>Binary &amp; Notes</th></tr></thead><tbody>';
    for my $name (qw(csf imunify360 fail2ban iptables)) {
        my $info = $det->{$name} || {};
        my $pill = $info->{usable}
            ? '<span class="tg-badge tg-badge-ok">Usable</span>'
            : ($info->{path}
                ? '<span class="tg-badge tg-badge-warn">Needs Setup</span>'
                : '<span class="tg-badge tg-badge-muted">Not Installed</span>');
        my $detail = ($info->{path} ? $info->{path} : '-') . ($info->{note} ? " ($info->{note})" : '');
        $out .= '<tr><td class="tg-mono"><strong>' . uc($name) . '</strong></td>'
              . '<td>' . $pill . '</td>'
              . '<td class="tg-mono tg-break">' . html_escape($detail) . '</td></tr>';
    }
    $out .= '</tbody></table></div></div>';

    # Daemon Telemetry & Watched Paths
    $out .= '<div class="tg-card">';
    $out .= '<h3>Daemon Telemetry &amp; Log Paths</h3>';
    my $started = $tel->{started_at} ? strftime('%Y-%m-%d %H:%M:%S UTC', gmtime($tel->{started_at})) : 'Not running';
    my $hb      = $tel->{last_heartbeat} ? strftime('%Y-%m-%d %H:%M:%S UTC', gmtime($tel->{last_heartbeat})) : '-';
    $out .= '<div class="tg-kv-list">';
    $out .= _kv_row('Process',          $st->{status}{running} ? "Running (PID $st->{status}{pid})" : 'Stopped');
    $out .= _kv_row('Started',          $started);
    $out .= _kv_row('Last Heartbeat',   $hb);
    $out .= _kv_row('Lines Processed',  int($tel->{processed_lines} || 0));
    $out .= _kv_row('Matches / Blocks', int($tel->{matched_lines} || 0) . ' matched · ' . int($tel->{blocked_count} || 0) . ' blocked · ' . int($tel->{protected_skips} || 0) . ' protected skips');
    $out .= _kv_row('Config File',      $st->{paths}{config_file});
    $out .= _kv_row('History File',     $st->{paths}{history_file});
    $out .= '</div>';

    $out .= '<h4 class="tg-subhead">Configured Watch Targets</h4>';
    $out .= '<div class="tg-watch-list">';
    for my $d (@{$cfg->{watch_dirs} || []}) {
        my $ex = -d $d;
        $out .= '<div class="tg-watch-item"><span class="tg-badge ' . ($ex ? 'tg-badge-ok' : 'tg-badge-warn') . '">' . ($ex ? 'DIR OK' : 'MISSING') . '</span> <code>' . html_escape($d) . '</code></div>';
    }
    for my $f (@{$cfg->{watch_files} || []}) {
        my $ex = -f $f;
        $out .= '<div class="tg-watch-item"><span class="tg-badge ' . ($ex ? 'tg-badge-ok' : 'tg-badge-muted') . '">' . ($ex ? 'FILE OK' : 'MISSING') . '</span> <code>' . html_escape($f) . '</code></div>';
    }
    $out .= '</div></div>';
    $out .= '</div>';

    # Cloudflare Real-IP Status Card in System & Logs too
    my $cf_block = _render_cf_realip_block($st, $csrf, $action_u, $hid_auth, 'system');
    if ($cf_block ne '') {
        $out .= '<div class="tg-card">';
        $out .= '<h3>Cloudflare Forwarded IP (<code>CF-Connecting-IP</code>) Status</h3>';
        $out .= $cf_block;
        $out .= '</div>';
    }

    # Daemon Log Viewer
    $out .= '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div><h3>Daemon Log Tail</h3>'
          . '<p class="tg-help">Latest entries from <code>' . html_escape($st->{paths}{log_file}) . '</code></p></div>'
          . '<a href="' . _tab_href($action_u, 'system', $st) . '" class="tg-btn tg-btn-secondary">Refresh Log</a></div>';
    my $lines = $st->{log_lines} || [];
    if (@{$lines}) {
        $out .= '<pre class="tg-terminal">' . html_escape(join("\n", @{$lines})) . '</pre>';
    }
    else {
        $out .= '<div class="tg-empty" style="padding:18px">No daemon log entries yet.</div>';
    }
    $out .= '</div>';

    return $out;
}

sub _kv_row {
    my ($k, $v) = @_;
    return '<div class="tg-kv-row"><span>' . html_escape($k) . '</span><strong class="tg-mono">' . html_escape($v) . '</strong></div>';
}

sub render_login_page {
    my (%opts) = @_;
    my $error = $opts{error} // '';
    my $err_html = $error ne ''
        ? '<div style="background:#7f1d1d;border:1px solid #dc2626;color:#fecaca;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px;text-align:left">' . html_escape($error) . '</div>'
        : '';
    my $shield = _shield_svg(44);

    return <<"HTML";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Sign In — TrapGuard Security Panel</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#1e293b 0%,#0f172a 60%,#020617 100%);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;color:#f8fafc;padding:20px}
.card{width:100%;max-width:410px;background:#0f172a;border:1px solid #334155;border-radius:14px;box-shadow:0 20px 50px rgba(0,0,0,.45);padding:34px 30px;text-align:center}
.brand{display:inline-flex;align-items:center;justify-content:center;margin-bottom:12px}
h1{margin:0 0 6px;font-size:22px;font-weight:700;letter-spacing:-0.02em;color:#fff}
p.sub{margin:0 0 22px;font-size:13.5px;color:#94a3b8;line-height:1.5}
label{display:block;text-align:left;font-size:12px;font-weight:600;color:#cbd5e1;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.04em}
input[type=password]{width:100%;padding:11px 13px;background:#020617;border:1px solid #334155;border-radius:8px;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13.5px;outline:none;margin-bottom:16px}
input[type=password]:focus{border-color:#3b82f6;box-shadow:0 0 0 3px rgba(59,130,246,.25)}
button{width:100%;padding:11px 16px;background:#2563eb;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#1d4ed8}
.hint{margin-top:18px;font-size:12px;color:#64748b;line-height:1.5}
code{background:#1e293b;color:#cbd5e1;padding:2px 6px;border-radius:4px;font-size:11.5px}
</style>
</head>
<body>
<div class="card">
  <div class="brand">$shield</div>
  <h1>TrapGuard Security Panel</h1>
  <p class="sub">Enter your server admin token to manage rules, blocks, honeypots, and firewall settings.</p>
  $err_html
  <form method="post" action="/login">
    <label for="token">Admin Access Token</label>
    <input id="token" type="password" name="token" placeholder="Paste 64-character admin token" required autofocus>
    <button type="submit">Sign In to Panel</button>
  </form>
  <p class="hint">Stored on your server at <code>/var/lib/trapguard/ui_token</code><br>Or open directly via <code>/?token=YOUR_TOKEN</code></p>
</div>
</body>
</html>
HTML
}

sub render_standalone_page {
    my ($st) = @_;
    my $mode  = $st->{mode} || 'whm';
    my $title = ($mode eq 'standalone')
        ? 'TrapGuard Security Panel'
        : 'TrapGuard CSF Blocker — WHM';
    my $body  = render_body($st);

    return <<"HTML";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>$title</title>
</head>
<body class="tg-standalone-body">
$body
</body>
</html>
HTML
}

sub _styles {
    return <<'CSS';
<style>
.tg-standalone-body {
  margin: 0;
  padding: 20px 24px 48px;
  background: #f1f5f9;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  color: #0f172a;
}
.tg-wrap {
  max-width: 1320px;
  margin: 8px auto 36px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  color: #0f172a;
  line-height: 1.45;
}
.tg-wrap *, .tg-wrap *::before, .tg-wrap *::after { box-sizing: border-box; }
.tg-wrap code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  background: #f1f5f9;
  color: #0f172a;
  padding: 1.5px 5px;
  border-radius: 4px;
  border: 1px solid #e2e8f0;
  overflow-wrap: anywhere;
}

/* Hero Command Header */
.tg-hero {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 18px;
  background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
  color: #f8fafc;
  border-radius: 12px;
  padding: 20px 24px;
  margin-bottom: 18px;
  box-shadow: 0 6px 20px rgba(15, 23, 42, .14);
}
.tg-hero-main { display: flex; flex-direction: column; gap: 12px; }
.tg-brand { display: flex; align-items: center; gap: 14px; }
.tg-logo { flex-shrink: 0; display: flex; align-items: center; justify-content: center; width: 44px; height: 44px; background: rgba(255,255,255,.07); border: 1px solid rgba(255,255,255,.12); border-radius: 10px; }
.tg-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.tg-title { margin: 0; font-size: 21px; font-weight: 700; letter-spacing: -0.02em; color: #ffffff; }
.tg-edition { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; padding: 3px 8px; border-radius: 999px; background: rgba(148,163,184,.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,.25); }
.tg-subtitle { margin: 3px 0 0; font-size: 13px; color: #94a3b8; }
.tg-status-strip { display: flex; flex-wrap: wrap; gap: 8px; }
.tg-hero-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.tg-inline-form { display: inline-block; margin: 0; }

/* Status Pills (in dark hero) */
.tg-pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.tg-pill-ok { background: rgba(16,185,129,.18); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }
.tg-pill-danger { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid rgba(239,68,68,.38); }
.tg-pill-active { background: rgba(220,38,38,.25); color: #fecaca; border: 1px solid rgba(248,113,113,.45); }
.tg-pill-warn { background: rgba(245,158,11,.2); color: #fcd34d; border: 1px solid rgba(245,158,11,.38); }
.tg-pill-info { background: rgba(59,130,246,.2); color: #93c5fd; border: 1px solid rgba(59,130,246,.38); }
.tg-pill-slate, .tg-pill-muted { background: rgba(148,163,184,.16); color: #cbd5e1; border: 1px solid rgba(148,163,184,.28); }
.tg-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
.tg-dot-ok { background: #10b981; box-shadow: 0 0 0 3px rgba(16,185,129,.25); }
.tg-dot-danger { background: #ef4444; box-shadow: 0 0 0 3px rgba(239,68,68,.25); }

/* Light Badges */
.tg-badges { display: flex; flex-wrap: wrap; gap: 6px; }
.tg-badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; letter-spacing: 0.01em; }
.tg-badge-ok { background: #dcfce7; color: #166534; }
.tg-badge-danger { background: #fee2e2; color: #991b1b; }
.tg-badge-warn { background: #fef3c7; color: #92400e; }
.tg-badge-info { background: #dbeafe; color: #1e40af; }
.tg-badge-muted { background: #f1f5f9; color: #475569; }
.tg-chip { display: inline-block; padding: 2px 7px; border-radius: 5px; background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155; font-size: 11px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.tg-country-chip { display: inline-flex; align-items: center; gap: 4px; padding: 2px 7px; border-radius: 5px; background: #eef2ff; border: 1px solid #c7d2fe; color: #3730a3; font-size: 11px; font-weight: 700; white-space: nowrap; }
.tg-rule-chip { display: inline-block; padding: 2px 7px; border-radius: 5px; background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }

/* Metrics Strip */
.tg-metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 18px; }
.tg-metric { background: #ffffff; border: 1px solid #e2e8f0; border-top: 3px solid #2563eb; border-radius: 10px; padding: 14px 16px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }
.tg-metric-danger { border-top-color: #dc2626; }
.tg-metric-warn { border-top-color: #d97706; }
.tg-metric-ok { border-top-color: #16a34a; }
.tg-metric-info { border-top-color: #0284c7; }
.tg-metric-slate { border-top-color: #475569; }
.tg-metric-label { font-size: 11px; font-weight: 700; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; }
.tg-metric-val { font-size: 28px; font-weight: 700; color: #0f172a; line-height: 1.15; margin: 4px 0 2px; font-variant-numeric: tabular-nums; }
.tg-metric-sub { font-size: 12px; color: #64748b; }

/* Tabs */
.tg-tabs { display: flex; flex-wrap: wrap; gap: 4px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 5px; margin-bottom: 18px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }
.tg-tab { display: inline-flex; align-items: center; gap: 6px; padding: 7px 12px; text-decoration: none; color: #475569; font-weight: 600; font-size: 13px; border-radius: 7px; white-space: nowrap; transition: background .12s, color .12s; }
.tg-tab:hover { background: #f1f5f9; color: #0f172a; text-decoration: none; }
.tg-tab-active { background: #0f172a; color: #ffffff !important; }
.tg-tab-count { font-size: 11px; padding: 1px 6px; border-radius: 999px; background: rgba(100,116,139,.15); color: inherit; font-weight: 700; }
.tg-tab-active .tg-tab-count { background: rgba(255,255,255,.18); color: #e2e8f0; }

/* Cards & Grids */
.tg-card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px 22px; margin-bottom: 16px; box-shadow: 0 1px 2px rgba(15,23,42,.04); min-width: 0; }
.tg-card-compact { padding: 14px 16px; margin-bottom: 0; }
.tg-card-kicker { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 8px; }
.tg-card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.tg-card h3 { margin: 0 0 6px; font-size: 16px; font-weight: 700; color: #0f172a; }
.tg-subhead { margin: 16px 0 8px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }
.tg-help { margin: 0 0 12px; font-size: 13px; color: #64748b; }
.tg-field-hint { font-size: 11.5px; color: #64748b; }
.tg-divider { height: 1px; background: #e2e8f0; margin: 16px 0 14px; }
.tg-mb { margin-bottom: 16px; }
.tg-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
.tg-grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
.tg-grid-2 > *, .tg-grid-3 > * { min-width: 0; }
.tg-subline { font-size: 12px; color: #64748b; margin-top: 2px; }

/* Alerts */
.tg-alert { padding: 12px 15px; border-radius: 8px; margin-bottom: 14px; font-size: 13.5px; border: 1px solid transparent; }
.tg-alert-success { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
.tg-alert-danger  { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
.tg-alert-warning { background: #fffbeb; border-color: #fde68a; color: #92400e; }
.tg-alert-info    { background: #eff6ff; border-color: #bfdbfe; color: #1e40af; }

/* Forms & Inputs */
.tg-row-form { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.tg-grow { flex: 1 1 220px; min-width: 180px; }
.tg-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px 18px; }
.tg-form-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px 14px; }
.tg-form-stack { display: flex; flex-direction: column; gap: 12px; }
.tg-field { display: flex; flex-direction: column; gap: 5px; }
.tg-field label { font-size: 12.5px; font-weight: 600; color: #334155; }
.tg-input, .tg-select {
  width: 100%;
  padding: 8px 11px;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font-size: 13.5px;
  background: #ffffff;
  color: #0f172a;
  transition: border-color .12s, box-shadow .12s;
}
.tg-row-form .tg-input, .tg-row-form .tg-select { width: auto; }
.tg-input:focus, .tg-select:focus, .tg-code-editor:focus {
  outline: none;
  border-color: #2563eb;
  box-shadow: 0 0 0 3px rgba(37, 99, 235, .15);
}
.tg-code-editor {
  width: 100%;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.55;
  padding: 12px 14px;
  border: 1px solid #334155;
  border-radius: 8px;
  background: #0f172a;
  color: #e2e8f0;
  resize: vertical;
}

/* Custom CSS Toggle Switches */
.tg-switch-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }
.tg-check-stack { display: flex; flex-direction: column; gap: 10px; }
.tg-switch {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 10px;
  cursor: pointer;
  font-size: 13px;
  color: #1e293b;
  user-select: none;
}
.tg-switch-block {
  align-items: flex-start;
  padding: 10px 12px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #f8fafc;
}
.tg-switch input { position: absolute; opacity: 0; width: 0; height: 0; }
.tg-slider {
  flex-shrink: 0;
  width: 36px;
  height: 20px;
  background: #cbd5e1;
  border-radius: 999px;
  position: relative;
  transition: background .15s;
  margin-top: 2px;
}
.tg-slider::after {
  content: "";
  position: absolute;
  top: 2px;
  left: 2px;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 1px 2px rgba(0,0,0,.25);
  transition: transform .15s;
}
.tg-switch input:checked + .tg-slider { background: #2563eb; }
.tg-switch input:checked + .tg-slider::after { transform: translateX(16px); }
.tg-switch-text { display: flex; flex-direction: column; gap: 1px; }
.tg-switch-text strong { font-size: 13px; color: #0f172a; }
.tg-switch-text small { font-size: 12px; color: #64748b; }

/* Buttons */
.tg-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px 14px;
  border: 1px solid transparent;
  border-radius: 7px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  line-height: 1.25;
  transition: background .12s, border-color .12s;
}
.tg-btn-lg { padding: 10px 20px; font-size: 14px; }
.tg-btn-xs { padding: 4px 9px; font-size: 11.5px; border-radius: 5px; }
.tg-btn-primary { background: #2563eb; color: #ffffff; }
.tg-btn-primary:hover { background: #1d4ed8; color: #ffffff; text-decoration: none; }
.tg-btn-secondary { background: #f8fafc; color: #1e293b; border-color: #cbd5e1; }
.tg-btn-secondary:hover { background: #e2e8f0; color: #0f172a; text-decoration: none; }
.tg-btn-danger { background: #dc2626; color: #ffffff; }
.tg-btn-danger:hover { background: #b91c1c; color: #ffffff; text-decoration: none; }
.tg-btn-amber { background: #d97706; color: #ffffff; }
.tg-btn-amber:hover { background: #b45309; color: #ffffff; text-decoration: none; }
.tg-btn-ok { background: #16a34a; color: #ffffff; }
.tg-btn-ok:hover { background: #15803d; color: #ffffff; text-decoration: none; }
.tg-btn-ghost { background: rgba(255,255,255,.09); color: #f8fafc; border-color: rgba(255,255,255,.18); }
.tg-btn-ghost:hover { background: rgba(255,255,255,.17); color: #ffffff; text-decoration: none; }
.tg-form-actions { margin-top: 14px; }
.tg-btn-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }

/* Sticky Save Footer */
.tg-save-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  padding: 14px 20px;
  box-shadow: 0 4px 12px rgba(15,23,42,.08);
}

/* Tables */
.tg-table-wrap { overflow-x: auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; }
.tg-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.tg-table th {
  text-align: left;
  padding: 10px 13px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #64748b;
}
.tg-table td { padding: 10px 13px; border-bottom: 1px solid #f1f5f9; vertical-align: middle; }
.tg-table tbody tr:hover { background: #f8fafc; }
.tg-table tr:last-child td { border-bottom: none; }
.tg-table-tight td, .tg-table-tight th { padding: 8px 10px; font-size: 12.5px; }
.tg-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12.5px; }
.tg-nowrap { white-space: nowrap; }
.tg-break { word-break: break-all; max-width: 340px; }
.tg-dim { color: #64748b; }
.tg-muted { color: #94a3b8; }
.tg-code-warn { color: #b45309; font-weight: 700; }
.tg-code-ok { color: #15803d; font-weight: 700; }
.tg-code-muted { color: #94a3b8; }

/* Empty state */
.tg-empty { background: #ffffff; border: 1px dashed #cbd5e1; border-radius: 10px; padding: 38px 24px; text-align: center; }
.tg-empty-title { font-size: 15px; font-weight: 700; color: #334155; margin-bottom: 6px; }
.tg-empty-sub { font-size: 13px; color: #64748b; max-width: 520px; margin: 0 auto; }

/* Shield Grid (Allowlist tab) */
.tg-shield-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 10px; }
.tg-shield-tile { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }
.tg-shield-num { font-size: 22px; font-weight: 700; color: #0f172a; line-height: 1.1; }
.tg-shield-name { font-size: 12.5px; font-weight: 600; color: #334155; margin-top: 4px; }
.tg-shield-note { font-size: 11.5px; color: #64748b; margin-top: 2px; }
.tg-cf-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }

/* Key-value & Diagnostics */
.tg-kv-box { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 10px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 13px; }
.tg-kv-list { display: flex; flex-direction: column; gap: 4px; }
.tg-kv-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; padding: 7px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; }
.tg-kv-row:last-child { border-bottom: none; }
.tg-kv-row span { color: #64748b; flex-shrink: 0; }
.tg-kv-row strong { text-align: right; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }
.tg-watch-list { display: flex; flex-direction: column; gap: 6px; }
.tg-watch-item { display: flex; align-items: center; gap: 8px; font-size: 12.5px; word-break: break-all; }

/* Decoy Preview */
.tg-decoy-preview {
  background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
  border-radius: 10px;
  padding: 26px 20px;
  display: flex;
  align-items: center;
  justify-content: center;
}
.tg-decoy-card {
  width: 240px;
  background: #ffffff;
  border-radius: 8px;
  padding: 22px 20px;
  text-align: center;
  box-shadow: 0 12px 28px rgba(0,0,0,.35);
}
.tg-decoy-title { font-size: 15px; font-weight: 700; color: #0f172a; }
.tg-decoy-sub { font-size: 11px; color: #64748b; margin: 3px 0 14px; }
.tg-decoy-input { text-align: left; padding: 7px 9px; border: 1px solid #cbd5e1; border-radius: 5px; font-size: 11.5px; color: #94a3b8; margin-bottom: 8px; }
.tg-decoy-btn { padding: 8px; border-radius: 5px; background: #1d4ed8; color: #ffffff; font-size: 12px; font-weight: 600; }
.tg-decoy-foot { margin-top: 12px; font-size: 10px; color: #94a3b8; }

/* Terminal Log Viewer */
.tg-terminal {
  margin: 0;
  padding: 14px 16px;
  background: #0f172a;
  color: #cbd5e1;
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
  max-height: 420px;
  overflow-y: auto;
}
/* Dark mode support inside WHM / DirectAdmin / Standalone UI */
.tg-dark, .tg-dark .tg-standalone-body { background: #0b1120 !important; color: #e2e8f0 !important; }
.tg-dark .tg-card, .tg-dark .tg-metric, .tg-dark .tg-tabs, .tg-dark .tg-table-wrap, .tg-dark .tg-save-bar, .tg-dark .tg-empty { background: #0f172a !important; border-color: #1e293b !important; color: #e2e8f0 !important; }
.tg-dark .tg-card h3, .tg-dark .tg-metric-val, .tg-dark .tg-shield-num, .tg-dark .tg-switch-text strong { color: #f8fafc !important; }
.tg-dark .tg-table th, .tg-dark .tg-shield-tile, .tg-dark .tg-kv-box, .tg-dark .tg-switch-block { background: #1e293b !important; border-color: #334155 !important; color: #cbd5e1 !important; }
.tg-dark .tg-table td { border-color: #1e293b !important; }
.tg-dark .tg-table tbody tr:hover { background: #1e293b !important; }
.tg-dark .tg-input, .tg-dark .tg-select { background: #0b1120 !important; border-color: #334155 !important; color: #f8fafc !important; }
.tg-dark .tg-chip { background: #1e293b !important; border-color: #334155 !important; color: #cbd5e1 !important; }
/* DirectAdmin Evolution skin CSS variable inheritance (#567) & WHM Jupiter dark auto-detection (#596) */
@media (prefers-color-scheme: dark) {
  .tg-auto-theme { background: var(--da-bg, #0b1120); color: var(--da-text, #e2e8f0); }
  .tg-auto-theme .tg-card { background: var(--da-surface, #0f172a); border-color: var(--da-border, #1e293b); }
}
</style>
CSS
}

1;
