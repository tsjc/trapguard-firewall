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

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 Quarantine Vault, PHP De-obfuscator, Hygiene Auditors & Kill-Chain (Domain 5)
# ---------------------------------------------------------------------------

use Digest::SHA qw(sha256_hex);
use File::Basename qw(basename dirname);
use File::Copy qw(move);
use File::Find ();
use File::Path qw(make_path);
use JSON::PP qw(encode_json decode_json);
use MIME::Base64 qw(decode_base64);

# Multi-layer PHP de-obfuscation unpacker (base64_decode / str_rot13 / hex escapes) (#1916)
sub deobfuscate_php {
    my ($src) = @_;
    return '' unless defined $src;
    my $out = $src;
    for my $pass (1 .. 3) {
        my $changed = 0;
        if ($out =~ s/base64_decode\s*\(\s*['"]([A-Za-z0-9+\/=]{16,})['"]\s*\)/eval { decode_base64($1) } || ''/gei) {
            $changed = 1;
        }
        if ($out =~ s/str_rot13\s*\(\s*['"]([^'"]{8,})['"]\s*\)/do { my $s=$1; $s =~ tr[a-zA-Z][n-za-mN-ZA-M]; $s }/gei) {
            $changed = 1;
        }
        if ($out =~ s/\\x([0-9a-fA-F]{2})/chr(hex($1))/ge) {
            $changed = 1;
        }
        last unless $changed;
    }
    return $out;
}

# Known Webshell Family Attribution (#1917)
sub identify_webshell_family {
    my ($src) = @_;
    return 'unknown' unless defined $src && length $src;
    my $plain = deobfuscate_php($src);
    return 'WSO/FilesMan'  if $plain =~ /FilesMan|WSO_VERSION|wsoEx|Web Shell by oRb/i;
    return 'AlfaShell'     if $plain =~ /Alfa-Team|solevisible|alfa_data/i;
    return 'b374k'         if $plain =~ /b374k/i;
    return 'c99/r57'       if $plain =~ /c99shell|r57shell|c99_buff_prepare/i;
    return 'ChinaChopper'  if $plain =~ /\@eval\s*\(\s*\$_(?:POST|REQUEST)\s*\[[^\]]+\]\s*\)/i;
    return 'IndoXploit'    if $plain =~ /IndoXploit/i;
    return 'GenericEval'   if $plain =~ /(?:eval|assert|system|shell_exec|passthru)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i;
    return 'unknown';
}

# Safe Quarantine Vault with chmod 0000 & Atomic Metadata Manifest (#1912)
sub quarantine_file {
    my ($file_path, %opts) = @_;
    return { ok => 0, error => "File not found: $file_path" } unless defined $file_path && -f $file_path;
    my $vault_dir = $opts{vault_dir} || '/var/lib/trapguard/quarantine';
    make_path($vault_dir, { mode => 0700 }) unless -d $vault_dir;

    my @st = stat($file_path);
    my $orig_mode = @st ? ($st[2] & 07777) : 0644;
    my $bytes = '';
    if (open my $rfh, '<:raw', $file_path) {
        local $/;
        $bytes = <$rfh> // '';
        close $rfh;
    }
    my $sha = sha256_hex($bytes);
    my $id  = time() . '-' . substr($sha, 0, 12);
    my $dst = "$vault_dir/$id.quarantined";
    my $meta_file = "$vault_dir/$id.json";

    move($file_path, $dst) or return { ok => 0, error => "Failed to move $file_path to $dst: $!" };
    chmod(0000, $dst);

    my $meta = {
        id             => $id,
        original_path  => $file_path,
        original_mode  => sprintf('%04o', $orig_mode),
        sha256         => $sha,
        size           => length($bytes),
        reason         => $opts{reason} || 'webshell_detected',
        quarantined_at => time(),
        vault_file     => $dst,
    };
    if (open my $mfh, '>', $meta_file) {
        print $mfh encode_json($meta) . "\n";
        close $mfh;
        chmod(0600, $meta_file);
    }
    return { ok => 1, %$meta };
}

# Safe Quarantine Restore with Mandatory Malware Recheck (#1913)
sub restore_quarantined_file {
    my ($id, %opts) = @_;
    my $vault_dir = $opts{vault_dir} || '/var/lib/trapguard/quarantine';
    my $meta_file = "$vault_dir/$id.json";
    return { ok => 0, error => "Quarantine ID not found: $id" } unless -f $meta_file;

    open my $mfh, '<', $meta_file or return { ok => 0, error => "Cannot read $meta_file: $!" };
    local $/;
    my $meta = eval { decode_json(<$mfh>) };
    close $mfh;
    return { ok => 0, error => 'Corrupt quarantine metadata' } unless ref($meta) eq 'HASH';

    my $qfile = $meta->{vault_file};
    return { ok => 0, error => "Vault file missing: $qfile" } unless defined $qfile && -f $qfile;

    chmod(0400, $qfile);
    my $recheck = analyze_file($qfile);
    if ($recheck->{suspicious} && !$opts{force}) {
        chmod(0000, $qfile);
        return {
            ok      => 0,
            blocked => 1,
            error   => 'Refusing restore: file still triggers webshell analyzer (pass force => 1 to override)',
            verdict => $recheck->{verdict},
            score   => $recheck->{score},
        };
    }

    my $orig = $opts{restore_to} || $meta->{original_path};
    my $parent = dirname($orig);
    make_path($parent) unless -d $parent;
    move($qfile, $orig) or return { ok => 0, error => "Failed to restore to $orig: $!" };
    chmod(oct($meta->{original_mode} || '0644'), $orig);
    unlink $meta_file;
    return { ok => 1, restored_to => $orig, id => $id };
}

# Webroot Security Hygiene Auditor: .htaccess, .user.ini, Exposed Secrets, WP Hardening (#1920-#1924)
sub audit_webroot_hygiene {
    my ($root) = @_;
    return { ok => 0, error => 'directory not found', findings => [] } unless defined $root && -d $root;
    my @findings;

    # 1. Malicious .htaccess / .user.ini directives (#1920, #1921)
    for my $f ('.htaccess', '.user.ini', 'php.ini') {
        my $p = "$root/$f";
        next unless -f $p && -r $p;
        if (open my $fh, '<', $p) {
            local $/;
            my $txt = <$fh> // '';
            close $fh;
            if ($txt =~ /(?:auto_prepend_file|auto_append_file)\s*=?\s*\S+/i) {
                push @findings, { severity => 'critical', file => $p, check => 'php_auto_prepend_hijack',
                                  detail => "$f contains auto_prepend_file/auto_append_file persistence" };
            }
            if ($txt =~ /Add(?:Type|Handler)\s+application\/x-httpd-php.*\.(?:jpg|jpeg|png|gif|ico|txt)/i) {
                push @findings, { severity => 'critical', file => $p, check => 'htaccess_polyglot_handler',
                                  detail => "$f executes image/text extensions as PHP" };
            }
            if ($txt =~ /RewriteRule\s+.*\s+https?:\/\/[^\s]+\s+\[[^\]]*R=30[12]/i && $txt =~ /HTTP_REFERER.*google|bing/i) {
                push @findings, { severity => 'high', file => $p, check => 'htaccess_seo_spam_redirect',
                                  detail => "$f contains search-engine referer hijacking redirect" };
            }
        }
    }

    # 2. Publicly exposed sensitive dotfiles & DB dumps (#1922)
    for my $bad ('.env', '.git/config', 'backup.sql', 'dump.sql', 'database.sql', 'wp-config.php.bak', 'wp-config.php~') {
        if (-f "$root/$bad") {
            push @findings, { severity => 'high', file => "$root/$bad", check => 'exposed_sensitive_file',
                              detail => "Sensitive file '$bad' is present inside webroot" };
        }
    }

    # 3. WordPress Hardening checks (#1923, #1924)
    if (-f "$root/wp-config.php" && open my $wfh, '<', "$root/wp-config.php") {
        local $/;
        my $wpc = <$wfh> // '';
        close $wfh;
        if ($wpc !~ /DISALLOW_FILE_EDIT['"]\s*,\s*true/i) {
            push @findings, { severity => 'medium', file => "$root/wp-config.php", check => 'wp_file_edit_enabled',
                              detail => 'WordPress DISALLOW_FILE_EDIT is not enabled' };
        }
    }
    if (-d "$root/wp-content/uploads") {
        if (opendir my $udh, "$root/wp-content/uploads") {
            for my $entry (readdir($udh)) {
                if ($entry =~ /\.php[3-8]?\z/i && -f "$root/wp-content/uploads/$entry") {
                    push @findings, { severity => 'critical', file => "$root/wp-content/uploads/$entry",
                                      check => 'php_in_uploads', detail => 'PHP script found inside wp-content/uploads' };
                }
            }
            closedir $udh;
        }
    }

    return { ok => 1, root => $root, findings_count => scalar(@findings), findings => \@findings };
}

# Persistence Auditor for Cron & SSH authorized_keys (#1926, #1927)
sub audit_persistence {
    my (%opts) = @_;
    my @findings;
    for my $f (@{ $opts{cron_files} || [] }) {
        next unless -f $f && -r $f && open my $fh, '<', $f;
        while (my $line = <$fh>) {
            next if $line =~ /^\s*#/;
            if ($line =~ /(?:curl|wget)[^\n]*\|\s*(?:ba)?sh|\/dev\/tcp\/|base64\s+-d[^\n]*\|/i) {
                push @findings, { severity => 'critical', file => $f, check => 'suspicious_cron_payload',
                                  detail => 'Cron entry pipes remote/base64 payload to shell' };
            }
        }
        close $fh;
    }
    for my $ak (@{ $opts{authorized_keys_files} || [] }) {
        next unless -f $ak && -r $ak && open my $fh, '<', $ak;
        while (my $line = <$fh>) {
            if ($line =~ /command="[^"]*(?:bash|sh|nc|python|curl)/i) {
                push @findings, { severity => 'high', file => $ak, check => 'ssh_forced_command_key',
                                  detail => 'SSH authorized_keys contains forced shell/network command' };
            }
        }
        close $fh;
    }
    return { ok => 1, findings_count => scalar(@findings), findings => \@findings };
}

# Known High-Risk CMS & Plugin CVE Matcher (#1932)
sub match_cms_cves {
    my ($inv) = @_;
    return [] unless ref($inv) eq 'HASH';
    my @advisories;
    my %risky_plugins = (
        'wp-file-manager'   => 'CVE-2020-25213 (RCE in old wp-file-manager — verify >= 6.9)',
        'bricks'            => 'CVE-2024-25600 (Bricks Builder RCE — verify >= 1.9.6.1)',
        'litespeed-cache'   => 'CVE-2024-28000 (LiteSpeed Cache priv-esc — verify >= 6.4)',
        'really-simple-ssl' => 'CVE-2024-10924 (Auth bypass — verify >= 9.1.2)',
        'give'              => 'CVE-2024-5932 (GiveWP PHP object injection — verify >= 3.14.2)',
        'elementor'         => 'Review Elementor & Pro patch level against recent RCE/XSS advisories',
    );
    for my $p (@{ $inv->{plugins} || [] }) {
        if (exists $risky_plugins{$p}) {
            push @advisories, { component => $p, advisory => $risky_plugins{$p} };
        }
    }
    return \@advisories;
}

# Memory-Bounded Streaming Webroot Scanner + Per-Account Risk Score (#1930, #1938)
sub scan_webroot_streaming {
    my ($root, %opts) = @_;
    return { ok => 0, error => 'directory not found' } unless defined $root && -d $root;
    my $max_files = int($opts{max_files} // 5000);
    my $scanned   = 0;
    my @malicious;

    File::Find::find({
        no_chdir => 1,
        wanted   => sub {
            return if $scanned >= $max_files;
            return unless -f $_ && /\.(?:php[3-8]?|phtml|phar|py|js|jsp|jspx)\z/i;
            $scanned++;
            my $res = analyze_file($_);
            if ($res->{suspicious}) {
                my $raw = '';
                if (open my $fh, '<:raw', $_) { read($fh, $raw, 65536); close $fh; }
                $res->{family} = identify_webshell_family($raw);
                push @malicious, $res;
            }
        },
    }, $root);

    my $hygiene = audit_webroot_hygiene($root);
    my $risk = scalar(@malicious) * 35 + scalar(@{ $hygiene->{findings} || [] }) * 15;
    $risk = 100 if $risk > 100;

    return {
        ok                 => 1,
        root               => $root,
        files_scanned      => $scanned,
        malicious_files    => \@malicious,
        hygiene_findings   => $hygiene->{findings},
        account_risk_score => $risk,
    };
}

# O(log N) Binary Search Log Seek Near Epoch Timestamp (#1943, #2347)
sub seek_log_near_timestamp {
    my ($fh, $target_epoch) = @_;
    return 0 unless defined $fh && defined $target_epoch && $target_epoch > 0;
    seek($fh, 0, 2);
    my $size = tell($fh);
    if ($size < 262144) {
        seek($fh, 0, 0);
        return 0;
    }
    my ($lo, $hi, $best) = (0, $size, 0);
    for (1 .. 24) {
        my $mid = int(($lo + $hi) / 2);
        seek($fh, $mid, 0);
        <$fh> if $mid > 0; # align to next line boundary
        my $pos  = tell($fh);
        my $line = <$fh>;
        last unless defined $line;
        my $ts;
        if ($line =~ /\[(\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+\-]\d{4})\]/) {
            $ts = parse_clf_timestamp($1);
        }
        if (!defined $ts) {
            $lo = $pos;
            next;
        }
        if ($ts < $target_epoch) {
            $best = $pos;
            $lo   = $pos + 1;
        } else {
            $hi = $mid;
        }
        last if ($hi - $lo) < 8192;
    }
    seek($fh, $best, 0);
    return $best;
}

# Export Structured Incident Bundle (JSON + Markdown Summary) (#1939)
sub export_incident_bundle {
    my ($blame, %opts) = @_;
    $blame = {} unless ref($blame) eq 'HASH';
    my $md = join("\n",
        '# TrapGuard Forensic Blamer Incident Report',
        '',
        '- **File:** `' . ($blame->{file} // 'unknown') . '`',
        '- **Suspect IP:** `' . ($blame->{blamed_ip} // 'unattributed') . '`',
        '- **Upload Endpoint:** `' . ($blame->{blamed_path} // 'n/a') . '`',
        '- **Confidence:** `' . ($blame->{confidence} // 'low') . '`',
        '- **Virtual Patch:** `' . ($blame->{virtual_patch} // 'none') . '`',
        '',
    );
    return { ok => 1, json => encode_json($blame), markdown => $md };
}

# Autonomous Post-Exploitation Kill-Chain: Analyze -> Blame -> Quarantine -> VirtualPatch (#1949)
sub execute_kill_chain {
    my ($file_path, %opts) = @_;
    my $analysis = analyze_file($file_path);
    return { ok => 1, triggered => 0, analysis => $analysis } unless $analysis->{suspicious};

    my $blame = blame_file($file_path, log_files => ($opts{log_files} || []), window_sec => ($opts{window_sec} || 120));
    my $quar;
    if ($opts{quarantine} && !$opts{dry_run}) {
        $quar = quarantine_file($file_path, vault_dir => $opts{vault_dir}, reason => 'blamer_kill_chain');
    }
    return {
        ok            => 1,
        triggered     => 1,
        analysis      => $analysis,
        blame         => $blame,
        quarantined   => ($quar && $quar->{ok} ? 1 : 0),
        quarantine    => $quar,
        virtual_patch => $blame->{virtual_patch},
        blamed_ip     => $blame->{blamed_ip},
    };
}

# =========================================================================
# Wave 3 (v8.2.0) — Crypto-Miner & Memfd Process Scanner, CMS DB Backdoor
# & Mail Queue Auditors, Sudoers/SUID Check, Webshell C2 IOC Extractor &
# Auto-Clean Safety Gate (#1912..#1938)
# =========================================================================

# Crypto-Miner (xmrig/Stratum) & Fileless memfd:/(deleted) Process Detector (#1912, #1924)
sub detect_crypto_miner_process {
    my ($procs) = @_;
    return { suspicious => 0, findings => [] } unless ref($procs) eq 'ARRAY';
    my @findings;
    for my $p (@$procs) {
        next unless ref($p) eq 'HASH';
        my $cmd = $p->{cmdline} // '';
        my $exe = $p->{exe}     // '';
        my $pid = int($p->{pid} || 0);
        my $uid = int($p->{uid} // -1);
        if ($cmd =~ /\b(?:xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|nanominer)\b/i
            || $cmd =~ /stratum\+(?:tcp|ssl):\/\//i
            || $cmd =~ /--donate-level=\d+.*(?:pool\.|monero|randomx)/i)
        {
            push @findings, { pid => $pid, uid => $uid, type => 'crypto_miner', detail => substr($cmd, 0, 180) };
        }
        if ($exe =~ /\Amemfd:/i || $exe =~ /\(deleted\)\z/ && ($p->{parent_comm} // '') =~ /\A(?:php-fpm|httpd|apache2|nginx|lsphp)\z/i) {
            push @findings, { pid => $pid, uid => $uid, type => 'fileless_memfd_exec', detail => $exe };
        }
    }
    return { suspicious => (@findings ? 1 : 0), count => scalar(@findings), findings => \@findings };
}

# WordPress / CMS Database Backdoor, Rogue mu-plugins & Adminer Drop Auditor (#1928, #1930, #1931, #1933)
sub audit_database_and_cms_backdoors {
    my (%opts) = @_;
    my $sql_text = $opts{sql_text} // '';
    my $webroot  = $opts{webroot}  // '';
    my @findings;

    if ($sql_text ne '') {
        if ($sql_text =~ /INSERT\s+INTO\s+[`"]?\w*users[`"]?.*(?:wp_capabilities|administrator|s:13:"administrator")/is
            && $sql_text =~ /(?:sysadmin_bak|wp_support_admin|1337|eval\()/i)
        {
            push @findings, { type => 'rogue_wp_admin_user', severity => 'critical', detail => 'Suspicious rogue WordPress admin user record' };
        }
        if ($sql_text =~ /(?:siteurl|home|active_plugins|cron).*?(?:<script|base64_decode|eval\(|http:\/\/\d+\.\d+\.\d+\.\d+)/is) {
            push @findings, { type => 'wp_options_hijack', severity => 'high', detail => 'Malicious script or payload in wp_options/cron' };
        }
    }
    if ($webroot ne '' && -d $webroot) {
        for my $bad (qw(adminer.php adminer-4.8.1.php pma.php phpmyadmin.php)) {
            if (-f "$webroot/$bad") {
                push @findings, { type => 'exposed_db_admin_tool', severity => 'high', file => "$webroot/$bad" };
            }
        }
        my $mu = "$webroot/wp-content/mu-plugins";
        if (-d $mu && opendir(my $dh, $mu)) {
            while (my $f = readdir($dh)) {
                next unless $f =~ /\.php\z/i && -f "$mu/$f";
                my $r = analyze_file("$mu/$f");
                if ($r->{suspicious}) {
                    push @findings, { type => 'malicious_mu_plugin', severity => 'critical', file => "$mu/$f", score => $r->{score} };
                }
            }
            closedir($dh);
        }
    }
    return { clean => (@findings ? 0 : 1), count => scalar(@findings), findings => \@findings };
}

# Outbound Mail Queue, Compromised SMTP-AUTH Multi-Country & Bounce Storm Auditor (#1917, #1918, #1919)
sub audit_mail_queue_anomaly {
    my ($events, %opts) = @_;
    return { alert => 0, alerts => [] } unless ref($events) eq 'ARRAY';
    my (%auth_countries, %cwd_counts);
    my ($sent, $bounced) = (0, 0);
    for my $e (@$events) {
        next unless ref($e) eq 'HASH';
        $sent++;
        $bounced++ if ($e->{status} // '') =~ /\A(?:bounced|deferred|rejected)\z/i;
        if (($e->{auth_user} // '') ne '' && ($e->{country} // '') ne '') {
            $auth_countries{ $e->{auth_user} }{ uc($e->{country}) } = 1;
        }
        if (($e->{cwd} // '') ne '') {
            $cwd_counts{ $e->{cwd} }++;
        }
    }
    my @alerts;
    for my $u (sort keys %auth_countries) {
        my $nc = scalar(keys %{ $auth_countries{$u} });
        if ($nc >= int($opts{max_countries_per_auth} || 3)) {
            push @alerts, { type => 'compromised_smtp_auth_multi_country', user => $u, countries => $nc };
        }
    }
    for my $c (sort keys %cwd_counts) {
        if ($cwd_counts{$c} >= int($opts{max_php_mail_per_cwd} || 30)) {
            push @alerts, { type => 'php_mail_script_spike', cwd => $c, count => $cwd_counts{$c} };
        }
    }
    if ($sent >= 20 && ($bounced / $sent) >= ($opts{max_bounce_ratio} || 0.40)) {
        push @alerts, { type => 'mail_bounce_storm', sent => $sent, bounced => $bounced,
                        bounce_ratio => sprintf('%.2f', $bounced / $sent) + 0 };
    }
    return { alert => (@alerts ? 1 : 0), alerts => \@alerts };
}

# Sudoers NOPASSWD & Unexpected Web/Tmp SUID Persistence Auditor (#1922, #1923)
sub audit_sudoers_and_suid {
    my (%opts) = @_;
    my @findings;
    for my $line (@{ $opts{sudoers_lines} || [] }) {
        next if $line =~ /^\s*#/;
        if ($line =~ /\b(www-data|nobody|apache|nginx|lsadm)\b.*NOPASSWD\s*:\s*ALL/i) {
            push @findings, { type => 'sudoers_web_user_root', severity => 'critical', detail => $line };
        }
    }
    for my $p (@{ $opts{suid_paths} || [] }) {
        if ($p =~ m{^/(?:tmp|var/tmp|dev/shm|home/[^/]+/public_html)/}) {
            push @findings, { type => 'unexpected_suid_binary', severity => 'critical', path => $p };
        }
    }
    return { clean => (@findings ? 0 : 1), findings => \@findings };
}

# Automated Attacker C2 IOC Extractor from Captured Webshells (#1936)
sub extract_c2_iocs_from_webshell {
    my ($content) = @_;
    return { ips => [], urls => [], webhooks => [] } unless defined $content && $content ne '';
    my (%ips, %urls, %hooks);
    while ($content =~ /\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g) {
        my $ip = $1;
        next if $ip =~ /\A(?:127\.|10\.|0\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;
        $ips{$ip} = 1;
    }
    while ($content =~ m{(https?://[^\s"'<>]{8,160})}gi) {
        my $u = $1;
        if ($u =~ m{api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/}i) {
            $hooks{$u} = 1;
        } else {
            $urls{$u} = 1;
        }
    }
    return {
        ips      => [sort keys %ips],
        urls     => [sort keys %urls],
        webhooks => [sort keys %hooks],
    };
}

# Auto-Clean vs Manual-Clean Safety Gate (#1938)
sub evaluate_auto_clean_safety {
    my ($file_path, $content) = @_;
    $file_path //= '';
    $content   //= '';
    my $is_cms_core = ($file_path =~ m{(?:^|/)(?:wp-config\.php|wp-settings\.php|wp-load\.php|index\.php|configuration\.php|settings\.php|\.htaccess)\z}i) ? 1 : 0;
    if ($is_cms_core) {
        return { safe_auto_quarantine => 0, action => 'manual_surgical_clean', reason => 'CMS core or routing file' };
    }
    if (length($content) <= 16384 && $content =~ /\b(?:eval|assert|system|shell_exec|passthru)\s*\(\s*\$(?:_POST|_GET|_REQUEST|_COOKIE)/i) {
        return { safe_auto_quarantine => 1, action => 'auto_quarantine', reason => 'Standalone unreferenced webshell drop' };
    }
    return { safe_auto_quarantine => 0, action => 'review_before_quarantine', reason => 'Mixed or large file requires verification' };
}

1;
