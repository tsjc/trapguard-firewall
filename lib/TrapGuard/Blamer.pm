package TrapGuard::Blamer;

use strict;
use warnings;
use File::Find qw(find);
use File::Basename qw(basename dirname);
use Time::Local qw(timegm_nocheck);

use TrapGuard::LogParser ();
use TrapGuard::SemanticWAF ();

# TrapGuard v8.0.0 Post-Exploitation Runtime Defense ("TrapGuard Blamer")
#
# Combines the strongest post-compromise Linux hosting defenses:
#   1. Language-Agnostic Webshell & Polyglot Static/Heuristic Analyzer (PHP/Python/Node/JSP)
#   2. 60-Second Forensic Log-to-File-Drop Correlator (Imunify360 Blamer + BitNinja DefenseRobot)
#      -> traces a dropped webshell back to the exact uploader IP, URL, and User-Agent,
#         and auto-generates a ready-to-apply TrapGuard virtual-patch rule!
#   3. Outgoing Spam Monitor (OSM) (cPGuard OSM + CrowdSec "Am I Attacking" parity)
#      -> parses Exim & Postfix logs for minutely + hourly per-script-CWD / per-sender
#         send bursts with CWD-prefix allowlisting (WHMCS/billing cron safe).
#   4. CMS & Plugin Auto-Inventory + Targeted Virtual Patch Recommender (WordPress/Woo/Joomla/Drupal/Laravel/Magento)

my @WEBSHELL_PATTERNS = (
    { id => 'php-eval-b64',      score => 95, re => qr/\beval\s*\(\s*(?:gzinflate|gzuncompress|base64_decode|str_rot13)\s*\(/i },
    { id => 'php-assert-req',    score => 92, re => qr/\bassert\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b/i },
    { id => 'php-exec-req',      score => 95, re => qr/\b(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b/i },
    { id => 'php-preg-eval',     score => 88, re => qr/\bpreg_replace\s*\(\s*['"][^'"]*\/[imsxuADSUXJ]*e[imsxuADSUXJ]*['"]/i },
    { id => 'php-create-func',   score => 80, re => qr/\bcreate_function\s*\(\s*['"][^'"]*['"]\s*,\s*\$_(?:POST|GET|REQUEST)/i },
    { id => 'php-fileless-drop', score => 90, re => qr/\bfile_put_contents\s*\([^,]+,\s*(?:base64_decode|file_get_contents\s*\(\s*['"]php:\/\/input)/i },
    { id => 'php-dyn-call-req',  score => 85, re => qr/\$(?:_POST|_GET|_REQUEST|_COOKIE)\[[^\]]+\]\s*\(\s*\$(?:_POST|_GET|_REQUEST|_COOKIE)/i },
    { id => 'php-known-shell',   score => 98, re => qr/\b(?:WSO_VERSION|FilesMan|Alfa-Team|b374k|c99shell|r57shell|IndoXploit|Mini Shell|Leaf PHP Mailer)\b/i },
    { id => 'php-fsock-revshell',score => 92, re => qr/\bfsockopen\s*\([^)]+\).*?\b(?:\/bin\/sh|\/bin\/bash|proc_open)\b/si },
    { id => 'py-revshell',       score => 92, re => qr/\bsocket\.socket\b.*?\bos\.dup2\s*\([^,]+,\s*0\s*\).*?\b(?:pty\.spawn|subprocess\.call)\b/si },
    { id => 'node-child-req',    score => 88, re => qr/\brequire\s*\(\s*['"]child_process['"]\s*\).*?\bexec(?:Sync)?\s*\(\s*req\.(?:query|body|params)\b/si },
    { id => 'jsp-runtime-exec',  score => 94, re => qr/Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter/i },
);

my %MONTH_NUM = (
    Jan => 0, Feb => 1, Mar => 2, Apr => 3, May => 4, Jun => 5,
    Jul => 6, Aug => 7, Sep => 8, Oct => 9, Nov => 10, Dec => 11,
);

# 1. Analyze a single file for webshell / obfuscation / polyglot indicators
sub analyze_file {
    my ($path) = @_;
    return { ok => 0, error => "unreadable: $path" } unless defined $path && -f $path && -r $path;

    my @st = stat($path);
    my $size  = $st[7] || 0;
    my $mtime = $st[9] || 0;

    open my $fh, '<:raw', $path or return { ok => 0, error => "open failed: $!" };
    my $bytes = '';
    read($fh, $bytes, 131072);    # Cap read at 128 KiB
    close $fh;

    my $score = 0;
    my @hits;
    for my $p (@WEBSHELL_PATTERNS) {
        if ($bytes =~ $p->{re}) {
            push @hits, $p->{id};
            $score = $p->{score} if $p->{score} > $score;
        }
    }

    # Check polyglot magic-byte vs. extension mismatch
    my $poly = TrapGuard::SemanticWAF::inspect_file_content(basename($path), $bytes);
    if ($poly->{score} > 0) {
        push @hits, @{$poly->{reasons}};
        $score = $poly->{score} if $poly->{score} > $score;
    }

    # High-density long hex/chr/base64 obfuscation heuristic in PHP files
    if ($path =~ /\.(?:php[3-8]?|phtml|inc)\z/i) {
        my $chr_cnt = () = $bytes =~ /\bchr\s*\(\s*\d+\s*\)/gi;
        my $hex_cnt = () = $bytes =~ /\\x[0-9a-fA-F]{2}/g;
        if ($chr_cnt >= 25 || $hex_cnt >= 60) {
            push @hits, 'php-heavy-obfuscation';
            $score = 82 if $score < 82;
        }
    }

    $score = 100 if $score > 100;
    my $verdict = $score >= 70 ? 'malicious' : ($score >= 40 ? 'suspicious' : 'clean');
    return {
        ok         => 1,
        path       => $path,
        size       => $size,
        mtime      => $mtime,
        score      => $score,
        verdict    => $verdict,
        suspicious => ($score >= 70) ? 1 : 0,
        hits       => \@hits,
    };
}

# Parse Apache/NGINX Combined timestamp "19/Dec/2026:14:22:05 +0000" -> epoch seconds
sub parse_clf_timestamp {
    my ($ts) = @_;
    return undef unless defined $ts
        && $ts =~ m{\A(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+\-]\d{4})?\z};
    my ($d, $mon_s, $y, $H, $M, $S, $tz) = (int($1), $2, int($3), int($4), int($5), int($6), $7 // '+0000');
    my $mon = $MONTH_NUM{$mon_s};
    return undef unless defined $mon;
    my $epoch = eval { timegm_nocheck($S, $M, $H, $d, $mon, $y - 1900) };
    return undef if $@ || !defined $epoch;
    if ($tz =~ /\A([+\-])(\d{2})(\d{2})\z/) {
        my $off = (int($2) * 3600) + (int($3) * 60);
        $epoch -= ($1 eq '+') ? $off : -$off;
    }
    return $epoch;
}

# 2. Forensic Log-to-File-Drop Correlator ("TrapGuard Blamer" / DefenseRobot)
# Scans access logs in [mtime - window_sec, mtime + 5] to pinpoint the exact uploader IP & exploit URL,
# and generates a safe TrapGuard virtual-patch rule!
sub blame_file {
    my ($file_path, %opts) = @_;
    my $analysis = analyze_file($file_path);
    return $analysis unless $analysis->{ok};

    my $mtime     = defined $opts{mtime} ? int($opts{mtime}) : $analysis->{mtime};
    my $win_sec   = int($opts{window_sec} || 60);
    my $log_files = ref($opts{log_files}) eq 'ARRAY' ? $opts{log_files} : [];
    my $fname     = basename($file_path);

    my @candidates;
    for my $lf (@{$log_files}) {
        next unless defined $lf && -f $lf && -r $lf;
        open my $fh, '<', $lf or next;
        while (my $line = <$fh>) {
            my $ev = TrapGuard::LogParser::parse_line($line, $lf);
            next unless $ev && defined $ev->{ip};
            my $ts = parse_clf_timestamp($ev->{timestamp});
            next unless defined $ts;
            my $delta = $mtime - $ts;
            next if $delta < -5 || $delta > $win_sec;

            my $conf = 0;
            my @reasons;
            my $method = uc($ev->{method} // '');
            my $target = $ev->{target} // '';

            if ($method eq 'POST' || $method eq 'PUT') {
                $conf += 40;
                push @reasons, "write-method:$method";
            }
            if (index(lc($target), lc($fname)) >= 0) {
                $conf += 45;
                push @reasons, 'target-mentions-dropped-filename';
            }
            if ($target =~ m{/(?:upload|filemanager|wp-admin/admin-ajax|plugin-install|media-new|connector|ckfinder|elfinder|xmlrpc)}i) {
                $conf += 30;
                push @reasons, 'upload-or-admin-endpoint';
            }
            if (($ev->{status} || 0) >= 200 && ($ev->{status} || 0) < 300) {
                $conf += 15;
                push @reasons, 'http-2xx-success';
            }
            if ($delta >= 0 && $delta <= 10) {
                $conf += 15;
                push @reasons, "tight-mtime-delta:${delta}s";
            }

            next if $conf < 40;
            $conf = 100 if $conf > 100;
            push @candidates, {
                ip         => $ev->{ip},
                domain     => $ev->{domain},
                method     => $method,
                target     => $target,
                status     => $ev->{status},
                user_agent => $ev->{user_agent},
                delta_sec  => $delta,
                confidence => $conf,
                reasons    => \@reasons,
                log_file   => $lf,
            };
        }
        close $fh;
    }

    @candidates = sort { $b->{confidence} <=> $a->{confidence} || abs($a->{delta_sec}) <=> abs($b->{delta_sec}) } @candidates;
    my $top = $candidates[0];
    my $vpatch;
    if ($top && defined $top->{target}) {
        my ($p) = split /\?/, $top->{target}, 2;
        if (defined $p && $p ne '' && $p ne '/' && $p ne '/index.php') {
            $vpatch = "method=POST:exact:$p";
        }
    }

    return {
        ok              => 1,
        file            => $analysis,
        blamed          => ($top ? 1 : 0),
        primary_suspect => $top,
        candidates      => [ @candidates[0 .. ($#candidates < 9 ? $#candidates : 9)] ],
        virtual_patch   => $vpatch,
    };
}

# 3. Outgoing Spam Monitor (OSM) — Exim & Postfix log parser + minutely/hourly CWD burst caps
sub parse_mail_log_line {
    my ($line) = @_;
    return undef unless defined $line && $line ne '';

    # Exim outbound submission line:
    # 2026-12-22 10:14:02 1tXYZ-000123-AB <= spam@victim.com U=victim P=local S=1234 ... cwd=/home/victim/public_html/wp-content/uploads
    if ($line =~ /\A(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+<=\s+(\S+)/) {
        my ($d, $t, $sender) = ($1, $2, lc($3));
        return undef if $sender eq '<>';
        my $cwd  = ($line =~ /\bcwd=([^\s]+)/) ? $1 : '';
        my $user = ($line =~ /\bU=([^\s]+)/)   ? $1 : '';
        my $auth = ($line =~ /\bA=(?:dovecot_login|dovecot_plain|courier_login):([^\s]+)/) ? lc($1) : '';
        my $ip   = ($line =~ /\bH=[^\[]*\[([0-9a-fA-F:.]+)\]/) ? $1 : '';
        my $subj = ($line =~ /\bT="((?:\\.|[^"\\])*)"/) ? $1 : '';
        return {
            mta       => 'exim',
            timestamp => "$d $t",
            sender    => $sender,
            user      => $user,
            auth_user => $auth,
            cwd       => $cwd,
            ip        => $ip,
            subject   => $subj,
        };
    }

    # Postfix pickup/qmgr/smtpd outbound line
    if ($line =~ /\bpostfix\/(?:smtpd|qmgr|pickup)\[\d+\]:.*\bfrom=<([^>]+)>/i) {
        my $sender = lc($1);
        return undef if $sender eq '';
        my $auth = ($line =~ /\bsasl_username=([^\s,]+)/i) ? lc($1) : '';
        my $ip   = ($line =~ /\bclient=[^\[]*\[([0-9a-fA-F:.]+)\]/) ? $1 : '';
        return {
            mta       => 'postfix',
            sender    => $sender,
            user      => '',
            auth_user => $auth,
            cwd       => '',
            ip        => $ip,
            subject   => '',
        };
    }

    return undef;
}

sub evaluate_mail_log {
    my ($log_path_or_lines, %opts) = @_;
    my $min_cap  = int($opts{per_minute_limit} || 20);
    my $hour_cap = int($opts{per_hour_limit}   || 120);
    my $allow_cwds = ref($opts{allow_cwd_prefixes}) eq 'ARRAY' ? $opts{allow_cwd_prefixes} : [];

    my @lines;
    if (ref($log_path_or_lines) eq 'ARRAY') {
        @lines = @{$log_path_or_lines};
    }
    elsif (defined $log_path_or_lines && -f $log_path_or_lines && open(my $fh, '<', $log_path_or_lines)) {
        @lines = <$fh>;
        close $fh;
    }

    my (%by_min, %by_hour, %total_actor, %sample_meta);
    my $parsed = 0;

    for my $ln (@lines) {
        my $ev = parse_mail_log_line($ln);
        next unless $ev;
        $parsed++;

        # Respect CWD-prefix allowlist (e.g., WHMCS/billing crons)
        if ($ev->{cwd} ne '') {
            my $allowed = 0;
            for my $pfx (@{$allow_cwds}) {
                next unless defined $pfx && $pfx ne '';
                if (index($ev->{cwd}, $pfx) == 0) { $allowed = 1; last; }
            }
            next if $allowed;
        }

        my $actor = $ev->{cwd} ne ''       ? "cwd:$ev->{cwd}"
                  : $ev->{auth_user} ne '' ? "auth:$ev->{auth_user}"
                  : "sender:$ev->{sender}";

        my $ts = $ev->{timestamp} || '0000-00-00 00:00:00';
        my $min_key  = substr($ts, 0, 16) . "|$actor";
        my $hour_key = substr($ts, 0, 13) . "|$actor";
        $by_min{$min_key}++;
        $by_hour{$hour_key}++;
        $total_actor{$actor}++;
        $sample_meta{$actor} ||= $ev;
    }

    my (%flagged, @alerts);
    for my $mk (sort keys %by_min) {
        if ($by_min{$mk} >= $min_cap) {
            my ($win, $actor) = split /\|/, $mk, 2;
            $flagged{$actor} = 1;
            push @alerts, {
                severity => 'critical',
                type     => 'osm_minute_burst',
                actor    => $actor,
                window   => $win,
                count    => $by_min{$mk},
                limit    => $min_cap,
                meta     => $sample_meta{$actor},
            };
        }
    }
    for my $hk (sort keys %by_hour) {
        if ($by_hour{$hk} >= $hour_cap) {
            my ($win, $actor) = split /\|/, $hk, 2;
            $flagged{$actor} = 1;
            push @alerts, {
                severity => 'high',
                type     => 'osm_hour_burst',
                actor    => $actor,
                window   => $win,
                count    => $by_hour{$hk},
                limit    => $hour_cap,
                meta     => $sample_meta{$actor},
            };
        }
    }

    return {
        ok             => 1,
        parsed_events  => $parsed,
        flagged_actors => [ sort keys %flagged ],
        alerts         => \@alerts,
    };
}

# 4. CMS & Plugin Auto-Inventory + Targeted Virtual Patch Recommender
# Scans a webroot on disk (WordPress, WooCommerce, Joomla, Drupal, Laravel, Magento)
# without requiring Apache-only ModSecurity modules!
sub inventory_webroot {
    my ($root) = @_;
    return { ok => 0, error => 'directory not found' } unless defined $root && -d $root;

    my @cms;
    my @plugins;
    my @recommendations;

    # WordPress
    if (-f "$root/wp-config.php" || -f "$root/wp-includes/version.php") {
        my $ver = 'unknown';
        if (open my $fh, '<', "$root/wp-includes/version.php") {
            while (<$fh>) {
                if (/\$wp_version\s*=\s*'([^']+)'/) { $ver = $1; last; }
            }
            close $fh;
        }
        push @cms, { name => 'WordPress', version => $ver };
        push @recommendations, 'enable-category:wordpress_strict';
        push @recommendations, 'block-php-in:wp-content/uploads';

        if (-d "$root/wp-content/plugins" && opendir my $dh, "$root/wp-content/plugins") {
            for my $p (sort readdir($dh)) {
                next if $p =~ /\A\./;
                next unless -d "$root/wp-content/plugins/$p";
                push @plugins, $p;
                if ($p eq 'woocommerce') {
                    push @cms, { name => 'WooCommerce', version => 'detected' };
                    push @recommendations, 'enable:checkout_abuse_enabled';
                }
            }
            closedir $dh;
        }
    }

    # Laravel
    if (-f "$root/artisan" && -f "$root/composer.json") {
        push @cms, { name => 'Laravel', version => 'detected' };
        push @recommendations, 'enable-category:env_secrets';
        push @recommendations, 'enable-category:cve_webshells';
    }

    # Joomla
    if (-f "$root/configuration.php" && -d "$root/administrator") {
        push @cms, { name => 'Joomla', version => 'detected' };
        push @recommendations, 'enable-category:cms_backups';
    }

    # Drupal
    if (-f "$root/core/lib/Drupal.php" || -f "$root/includes/bootstrap.inc") {
        push @cms, { name => 'Drupal', version => 'detected' };
        push @recommendations, 'enable-category:cms_backups';
    }

    # Magento
    if (-f "$root/app/etc/env.php" || -f "$root/bin/magento") {
        push @cms, { name => 'Magento', version => 'detected' };
        push @recommendations, 'enable:checkout_abuse_enabled';
        push @recommendations, 'enable-category:api_abuse';
    }

    return {
        ok              => 1,
        root            => $root,
        cms             => \@cms,
        plugins         => \@plugins,
        recommendations => \@recommendations,
    };
}

1;
