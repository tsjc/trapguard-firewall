#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(time sleep);
use IO::Socket::INET;
use HTTP::Tiny;
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Real-netfilter-faithful iptables mock: -C and -D MUST match exact comment!
# ---------------------------------------------------------------------------
my $ipt_dir   = File::Spec->catdir($tmp, 'ipt_bin');
my $ipt_table = File::Spec->catfile($tmp, 'ipt_rules.db');
make_path($ipt_dir);

my $strict_ipt = File::Spec->catfile($ipt_dir, 'iptables');
_write($strict_ipt, <<'SH');
#!/usr/bin/env perl
use strict; use warnings;
my $db = $ENV{MOCK_IPT_DB};
my @a = @ARGV;
# Normalize away -w 5 and -I INPUT 1 vs -C/-D INPUT
my $op = shift @a;
shift @a; # INPUT
shift @a if $op eq '-I' && $a[0] =~ /^\d+$/;
my @spec;
for (my $i = 0; $i < @a; $i++) {
    if ($a[$i] eq '-w') { $i++; next; }
    push @spec, $a[$i];
}
my $key = join("\x1f", @spec);
my @rules;
if (-f $db) { open my $f, '<', $db; @rules = map { chomp; $_ } <$f>; close $f; }

if ($op eq '-C') {
    exit((grep { $_ eq $key } @rules) ? 0 : 1);
}
elsif ($op eq '-I') {
    unshift @rules, $key;
    open my $f, '>', $db; print {$f} "$_\n" for @rules; close $f;
    exit 0;
}
elsif ($op eq '-D') {
    my $removed = 0;
    my @keep;
    for my $r (@rules) {
        if (!$removed && $r eq $key) { $removed = 1; next; }
        push @keep, $r;
    }
    if (!$removed) {
        print STDERR "iptables: Bad rule (does a matching rule exist in that chain?).\n";
        exit 1;
    }
    open my $f, '>', $db; print {$f} "$_\n" for @keep; close $f;
    exit 0;
}
exit 2;
SH
chmod 0755, $strict_ipt;

{
    local $ENV{PATH}        = "$ipt_dir:$ENV{PATH}";
    local $ENV{MOCK_IPT_DB} = $ipt_table;

    my $cfg = TrapGuard::Config::defaults();
    $cfg->{driver}       = 'iptables';
    $cfg->{ban_mode}     = 'temporary';
    $cfg->{temp_ban_ttl} = 60;
    $cfg->{cooldown_sec} = 0;

    my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp, history_file => File::Spec->catfile($tmp, 'h.jsonl'));
    my $t0 = time();

    my $b1 = $fw->ban_ip(ip => '203.0.113.5', domain => 'shop.com', path => '/.env', rule => '.env', now => $t0);
    is($b1->{status}, 'blocked', 'strict iptables inserted rule with comment');

    # Re-banning same IP must detect exact comment rule via -C (NO duplicate!)
    my $b2 = $fw->ban_ip(ip => '203.0.113.5', domain => 'shop.com', path => '/backup.zip', rule => 'backup.zip', now => $t0 + 1);
    is($b2->{status}, 'already_blocked', 'strict iptables -C matched exact stored comment rule');

    # Expiry sweep MUST actually delete the commented rule
    my $swept = $fw->sweep_expired($t0 + 120);
    is($swept, 1, 'strict iptables expiry sweep deleted exact commented rule');
    is(TrapGuard::Config::read_text_file($ipt_table), '', 'kernel rule table is now empty after expiry');

    # Permanent ban + explicit unban MUST delete exact commented rule
    $cfg->{ban_mode} = 'permanent';
    my $fw_p = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp, history_file => File::Spec->catfile($tmp, 'h.jsonl'));
    $fw_p->ban_ip(ip => '203.0.113.6', domain => 'a.com', path => '/passwords.txt', rule => 'passwords.txt', now => $t0);
    my $ub = $fw_p->unban_ip('203.0.113.6');
    ok($ub->{ok}, 'strict iptables permanent unban deleted exact commented rule');
    is(TrapGuard::Config::read_text_file($ipt_table), '', 'kernel rule table empty after unban');
}

# ---------------------------------------------------------------------------
# 2. fail2ban socket-down returns undef (not falsely usable!)
# ---------------------------------------------------------------------------
my $f2b_down = File::Spec->catfile($ipt_dir, 'fail2ban-client');
_write($f2b_down, "#!/usr/bin/env bash\necho 'ERROR Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?'\nexit 255\n");
chmod 0755, $f2b_down;
is(TrapGuard::Firewall::_probe_fail2ban_jail($f2b_down, 'trapguard'), undef, 'fail2ban socket error returns undef');

# ---------------------------------------------------------------------------
# 3. RuleEngine: ReDoS nested quantifier & suicidal catch-all rejection + 50KB URL speed
# ---------------------------------------------------------------------------
for my $bad ('*', '/*', '/', '**', 'exact:/', 'regex:.*', 'regex:^/', 'regex:(a+)+', 'regex:([a-z]+)*$') {
    my ($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text($bad);
    ok(!$ok, "rejects dangerous/catch-all rule: $bad");
}

my $re_eng = TrapGuard::RuleEngine->new(
    rules_file      => File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'),
    exclusions_file => File::Spec->catfile($RealBin, '..', 'config', 'exclusions.conf'),
);
my $t_start = time();
my $huge = '/' . ('a' x 50000) . '?q=' . ('b' x 50000);
$re_eng->explain($huge, 'example.com', 'Mozilla/5.0 ' . ('x' x 10000));
my $elapsed = time() - $t_start;
cmp_ok($elapsed, '<', 0.5, '50KB hostile URL evaluated rapidly without ReDoS stall');

# ---------------------------------------------------------------------------
# 4. LogParser: unencoded literal spaces in SQLi request line
# ---------------------------------------------------------------------------
my $sqli_line = '203.0.113.40 - - [01/Dec/2026:12:00:00 +0000] "GET /products.php?id=1 UNION SELECT password FROM users HTTP/1.1" 200 500 "-" "Mozilla/5.0"';
my $parsed = TrapGuard::LogParser::parse_line($sqli_line, '/var/log/nginx/access.log');
ok(defined $parsed, 'parses request line with unencoded spaces');
like($parsed->{target}, qr/UNION SELECT password/, 'extracted full target with spaces');
my $m_sqli = $re_eng->match($parsed->{target}, $parsed->{domain}, $parsed->{user_agent});
ok(defined $m_sqli, 'shipped SQLi query rule catches literal-space UNION SELECT');

# ---------------------------------------------------------------------------
# 5. Daemon: Ban Rate Circuit Breaker + Live csf.allow mtime Auto-Reload
# ---------------------------------------------------------------------------
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
make_path($cfg_dir, $data_dir, $log_dir);

my $csf_ok = File::Spec->catfile($ipt_dir, 'csf');
my $csf_log = File::Spec->catfile($tmp, 'csf_cb.log');
_write($csf_ok, "#!/usr/bin/env bash\necho \"\$*\" >> \"$csf_log\"\necho \"Adding \$2 to csf.deny\"\nexit 0\n");
chmod 0755, $csf_ok;

my $csf_allow = File::Spec->catfile($tmp, 'csf.allow');
_write($csf_allow, "# initial empty\n");

my $d_paths = {
    config_dir      => $cfg_dir,
    data_dir        => $data_dir,
    log_dir         => $log_dir,
    pid_file        => File::Spec->catfile($tmp, 'cb.pid'),
    config_file     => File::Spec->catfile($cfg_dir, 'config.json'),
    rules_file      => File::Spec->catfile($cfg_dir, 'rules.conf'),
    allowlist_file  => File::Spec->catfile($cfg_dir, 'allowlist.conf'),
    exclusions_file => File::Spec->catfile($cfg_dir, 'exclusions.conf'),
    history_file    => File::Spec->catfile($data_dir, 'blocks.jsonl'),
    status_file     => File::Spec->catfile($data_dir, 'status.json'),
    secret_file     => File::Spec->catfile($data_dir, 'ui_secret'),
    cloudflare_file => File::Spec->catfile($data_dir, 'cloudflare_ips.conf'),
    log_file        => File::Spec->catfile($log_dir,  'trapguard.log'),
};

my $dcfg = TrapGuard::Config::defaults();
$dcfg->{driver}              = 'csf';
$dcfg->{csf_bin}             = $csf_ok;
$dcfg->{max_bans_per_minute} = 3;
$dcfg->{watch_dirs}          = [];
$dcfg->{watch_files}         = [];
$dcfg->{csf_list_files}      = [$csf_allow];
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});
# Save a second time to verify config.json.bak auto-backup
$dcfg->{max_bans_per_minute} = 3;
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});
ok(-f "$d_paths->{config_file}.bak", 'save_config creates automatic config.json.bak backup');

_write($d_paths->{rules_file},      "passwords.txt\n");
_write($d_paths->{allowlist_file},  "");
_write($d_paths->{exclusions_file}, "");

my $daemon = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
my $now = time();

# 5 distinct attackers in 1 second with max_bans_per_minute = 3
my @statuses;
for my $i (1 .. 5) {
    my $r = $daemon->process_line(qq{203.0.113.$i - - [01/Dec/2026:12:00:00 +0000] "GET /passwords.txt HTTP/1.1" 404 0 "-" "Bot"}, '/tmp/a', $now);
    push @statuses, $r->{status};
}
is_deeply(\@statuses, [qw(blocked blocked blocked rate_limited rate_limited)],
    'ban rate circuit breaker caps bans at max_bans_per_minute=3 and throttles overflow');

# Live csf.allow file change auto-reload (simulates WHM -> CSF -> Quick Allow without manual SIGHUP!)
my ($prot_before) = $daemon->{ip_guard}->is_protected('203.0.113.210');
ok(!$prot_before, '203.0.113.210 not yet in csf.allow');
_write($csf_allow, "203.0.113.210 # added via WHM CSF Quick Allow\n");
ok($daemon->_check_ip_file_changes(), 'daemon detected csf.allow change on disk');
my ($prot_after, $why) = $daemon->{ip_guard}->is_protected('203.0.113.210');
ok($prot_after && $why eq 'csf_allow_ignore', '203.0.113.210 immediately protected without manual SIGHUP');

# ---------------------------------------------------------------------------
# 6. trapguard-ctl --json monitoring output (status & doctor)
# ---------------------------------------------------------------------------
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
    local $ENV{TRAPGUARD_PID_FILE}   = $d_paths->{pid_file};
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');

    my $st_json = `$^X "$ctl" status --json`;
    my $st_obj  = eval { JSON::PP->new->utf8->decode($st_json) };
    is(ref($st_obj), 'HASH', 'trapguard-ctl status --json outputs valid JSON');
    is($st_obj->{driver}, 'csf', 'status --json includes driver');

    my $doc_json = `$^X "$ctl" doctor --json`;
    my $doc_obj  = eval { JSON::PP->new->utf8->decode($doc_json) };
    is(ref($doc_obj), 'HASH', 'trapguard-ctl doctor --json outputs valid JSON');
    ok(ref($doc_obj->{checks}) eq 'ARRAY' && @{$doc_obj->{checks}} >= 5, 'doctor --json returns structured checks');
}

# ---------------------------------------------------------------------------
# 7. trapguard-web: per-IP /login brute-force rate limit (429) & HTTPS Secure cookie
# ---------------------------------------------------------------------------
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $web_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-web');
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
    local $ENV{TRAPGUARD_PID_FILE}   = $d_paths->{pid_file};

    system(qq{"$^X" "$web_bin" --host 127.0.0.1 --port $port >/dev/null 2>&1 &});
    my $up = 0;
    for (1 .. 40) {
        my $r = HTTP::Tiny->new(timeout => 1)->get("http://127.0.0.1:$port/healthz");
        if ($r->{success}) { $up = 1; last; }
        sleep(0.1);
    }
    ok($up, 'trapguard-web started for rate-limit & proxy tests');

    my $tok = TrapGuard::Config::read_text_file(File::Spec->catfile($data_dir, 'ui_token'));
    $tok =~ s/\s+//g;

    my $nr = HTTP::Tiny->new(timeout => 3, max_redirect => 0);

    # HTTPS reverse-proxy sets Secure attribute on cookie
    my $r_tls = $nr->post_form("http://127.0.0.1:$port/login", { token => $tok }, {
        headers => { 'X-Forwarded-Proto' => 'https' },
    });
    is($r_tls->{status}, 302, 'login via HTTPS proxy succeeds');
    like(($r_tls->{headers}{'set-cookie'} // ''), qr/;\s*Secure\b/i, 'sets Secure cookie flag behind X-Forwarded-Proto: https');

    # 10 failed logins trigger 429 Too Many Requests on attempt 11
    for (1 .. 10) {
        my $bad = $nr->post_form("http://127.0.0.1:$port/login", { token => 'wrong' });
        is($bad->{status}, 401, "failed login attempt $_ returns 401") if $_ == 1 || $_ == 10;
    }
    my $r_429 = $nr->post_form("http://127.0.0.1:$port/login", { token => 'wrong' });
    is($r_429->{status}, 429, '11th rapid failed login returns 429 Too Many Requests');

    system("pkill -f 'trapguard-web --host 127.0.0.1 --port $port' >/dev/null 2>&1");
}

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
