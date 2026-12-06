#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(sleep);
use IO::Socket::INET;
use HTTP::Tiny;
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::RuleEngine ();
use TrapGuard::MasterStore ();
use TrapGuard::MasterClient ();
use TrapGuard::Honeypot ();

my $tmp         = tempdir(CLEANUP => 1);
my $master_data = File::Spec->catdir($tmp, 'master_data');
my $agent_etc   = File::Spec->catdir($tmp, 'agent_etc');
my $agent_data  = File::Spec->catdir($tmp, 'agent_data');
make_path($master_data, $agent_etc, $agent_data);

# ---------------------------------------------------------------------------
# 1. Start live Master Server -> publish Master Rules -> Agent Check-In & Sync
# ---------------------------------------------------------------------------
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $master_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-master');
system(qq{"$^X" "$master_bin" --host 127.0.0.1 --port $port --data-dir "$master_data" >/dev/null 2>&1 &});

my $http = HTTP::Tiny->new(timeout => 4);
my $base = "http://127.0.0.1:$port";
my $up = 0;
for (1 .. 50) {
    my $r = $http->get("$base/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'trapguard-master started');

my $admin_tok = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'admin_token'));
my $agent_key = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'agent_key'));
$admin_tok =~ s/\s+//g;
$agent_key =~ s/\s+//g;

# Publish updated Master Rules including a brand-new 2026 signature
my $store = TrapGuard::MasterStore->new(data_dir => $master_data);
my ($orig_txt) = $store->get_master_rules();
my ($pub_ok, $pub_msg) = $store->save_master_rules($orig_txt . "\nzero-day-probe-2026.php\n");
ok($pub_ok, 'MasterStore::save_master_rules published updated list') or diag($pub_msg);

my $r_feed = $http->get("$base/feeds/rules.txt");
is($r_feed->{status}, 200, 'GET /feeds/rules.txt returns 200');
like($r_feed->{content}, qr/zero-day-probe-2026\.php/, '/feeds/rules.txt serves newly published Master rule');

my $r_rjson = $http->get("$base/feeds/rules.json");
is($r_rjson->{status}, 200, 'GET /feeds/rules.json returns 200');
my $rj = JSON::PP->new->utf8->decode($r_rjson->{content});
ok(length($rj->{sha256}) == 64 && $rj->{rule_count} > 10, '/feeds/rules.json includes SHA-256 and rule count');

# Agent checks in (midnight registration) & syncs Master Rules
my $mc = TrapGuard::MasterClient->new(
    config => {
        master_enabled          => 1,
        master_rules_sync       => 1,
        master_url              => $base,
        master_rules_url        => "$base/feeds/rules.txt",
        master_api_key          => $agent_key,
        master_node_name        => 'da-server-01',
        master_checkin_hour_utc => 0,
        master_timeout_sec      => 4,
    },
    queue_file        => File::Spec->catfile($agent_data, 'queue.jsonl'),
    master_rules_file => File::Spec->catfile($agent_data, 'master_rules.conf'),
    meta_file         => File::Spec->catfile($agent_data, 'master_sync.json'),
);

my ($chk_ok, $chk_msg, $chk_resp) = $mc->checkin(
    platform       => 'DirectAdmin (NGINX)',
    panel          => 'DirectAdmin',
    driver         => 'imunify360',
    rules_count    => 133,
    watched_logs   => 48,
    blocked_24h    => 12,
    total_blocked  => 240,
    honeypot_sites => 19,
);
ok($chk_ok, 'Agent POST /api/v1/checkin registered server') or diag($chk_msg);
is($chk_resp->{rules_sha256}, $rj->{sha256}, 'check-in returns current Master rules SHA-256');

# Verify midnight daily window logic: already checked in today -> not due again today; due tomorrow at 00:20 UTC!
my $today_midday = time();
ok(!$mc->is_daily_window_due($today_midday), 'daily window not re-triggered on same UTC date');
my $tomorrow_after_jitter = $today_midday + 86400 + 1800;
ok($mc->is_daily_window_due($tomorrow_after_jitter), 'daily window due next UTC day after midnight + jitter');

# Sync Master Rules to agent and verify merged RuleEngine keeps local custom rules too!
my ($s_ok, $changed, $s_msg, $s_cnt) = $mc->sync_rules();
ok($s_ok && $changed && $s_cnt > 10, 'Agent synced and validated Master Rules') or diag($s_msg);

# Second sync is a clean no-op (SHA-256 unchanged)
my ($s_ok2, $changed2) = $mc->sync_rules();
ok($s_ok2 && !$changed2, 'Second sync detects unchanged SHA-256');

# Corrupt HTML response from rules URL must be rejected without clobbering existing rules
my ($bad_ok) = $mc->sync_rules(fetcher => sub { return (1, '<html>502 Error</html>', 'OK'); });
ok(!$bad_ok, 'sync_rules rejects HTML error page without clobbering synced rules');

# Merged RuleEngine matches BOTH Master rule AND local custom rule
my $local_rules = File::Spec->catfile($agent_etc, 'rules.conf');
_write($local_rules, "my-local-only-trap.txt\n");
my $eng = TrapGuard::RuleEngine->new(
    rules_file        => $local_rules,
    master_rules_file => File::Spec->catfile($agent_data, 'master_rules.conf'),
);
ok(defined $eng->match('/zero-day-probe-2026.php', 'a.com'), 'RuleEngine enforces synced Master rule');
ok(defined $eng->match('/my-local-only-trap.txt',  'a.com'), 'RuleEngine preserves local custom rule alongside Master rules');

# Master Admin Panel displays registered server & Master Rules editor
my $r_fleet = $http->get("$base/?tab=fleet&token=$admin_tok");
is($r_fleet->{status}, 200, 'Master Admin Panel tab=fleet returns 200');
like($r_fleet->{content}, qr/da-server-01/,       'Registered server shown in Admin Panel');
like($r_fleet->{content}, qr/ONLINE/,             'Recently checked-in server shown ONLINE');
like($r_fleet->{content}, qr/DirectAdmin/,        'Registered server platform displayed');

my $r_rules = $http->get("$base/?tab=rules&token=$admin_tok");
is($r_rules->{status}, 200, 'Master Admin Panel tab=rules returns 200');
like($r_rules->{content}, qr/zero-day-probe-2026\.php/, 'Master Rules tab shows editable rules');

system("pkill -f 'trapguard-master --host 127.0.0.1 --port $port' >/dev/null 2>&1");

# ---------------------------------------------------------------------------
# 2. DirectAdmin Native Plugin (CGI runner + DirectAdmin Honeypot vhost discovery)
# ---------------------------------------------------------------------------
my $da_etc  = File::Spec->catdir($tmp, 'da_etc');
my $da_data = File::Spec->catdir($tmp, 'da_data');
my $da_log  = File::Spec->catdir($tmp, 'da_log');
make_path($da_etc, $da_data, $da_log);
TrapGuard::Config::save_config(TrapGuard::Config::defaults(), File::Spec->catfile($da_etc, 'config.json'));
_write(File::Spec->catfile($da_etc, 'rules.conf'), "passwords.txt\n");
_write(File::Spec->catfile($da_etc, 'allowlist.conf'), "");
_write(File::Spec->catfile($da_etc, 'exclusions.conf'), "");

{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $da_etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = $da_data;
    local $ENV{TRAPGUARD_LOG_DIR}    = $da_log;
    local $ENV{QUERY_STRING}         = 'tab=settings';
    local $ENV{USERNAME}             = 'admin';
    local $ENV{SESSION_ID}           = 'da-sess-999';
    my $da_cgi = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-da-cgi');
    my $out = `$^X "$da_cgi"`;
    like($out, qr/DirectAdmin Plugin/,                          'trapguard-da-cgi renders DirectAdmin edition badge');
    like($out, qr/\/CMD_PLUGINS_ADMIN\/trapguard\/index\.html/, 'trapguard-da-cgi uses DirectAdmin plugin URL');
    unlike($out, qr/\AContent-type:/i,                          'trapguard-da-cgi omits HTTP headers for DirectAdmin skin wrapper');
}

# DirectAdmin Honeypot discovery & single login.php decoy deployment (skipping real WP!)
my $da_users = File::Spec->catdir($tmp, 'da_users');
my $da_home  = File::Spec->catdir($tmp, 'da_home');
my $da_site1 = File::Spec->catdir($da_home, 'alice', 'domains', 'static.example.com', 'public_html');
my $da_site2 = File::Spec->catdir($da_home, 'bob',   'domains', 'wp.example.com',     'public_html');
make_path(File::Spec->catdir($da_users, 'alice'), File::Spec->catdir($da_users, 'bob'), $da_site1, $da_site2);
_write(File::Spec->catfile($da_users, 'alice', 'domains.list'), "static.example.com\n");
_write(File::Spec->catfile($da_users, 'bob',   'domains.list'), "wp.example.com\n");
_write(File::Spec->catfile($da_site2, 'wp-config.php'), "<?php // WordPress ?>\n");

my $hp_paths = {
    userdata_dir  => File::Spec->catdir($tmp, 'no_cp'),
    da_users_dir  => $da_users,
    home_prefix   => $da_home,
    manifest_file => File::Spec->catfile($tmp, 'da_hp.json'),
};
my ($dep, $skip, $err) = TrapGuard::Honeypot::deploy(
    paths  => $hp_paths,
    config => { web_roots => [] },
    marker => 'tgdecoyda12345',
    skip_imunify_ignore => 1,
);
ok(!$err, 'DirectAdmin honeypot deploy cleanly completed');
is($dep, 1, 'deployed to exactly 1 DirectAdmin domain (WP site skipped)');
ok(-f File::Spec->catfile($da_site1, 'login.php'),   'non-WP DirectAdmin site got flat login.php decoy');
ok(!-e File::Spec->catfile($da_site1, 'admin'),      'no /admin directory created');
ok(!-e File::Spec->catfile($da_site1, 'wp-admin'),   'no /wp-admin directory created');
ok(!-e File::Spec->catfile($da_site2, 'login.php'),  'WP site with wp-config.php did NOT get login.php decoy');

# ---------------------------------------------------------------------------
# 3. PHP drop-in website files exist and contain zero hardcoded credentials
# ---------------------------------------------------------------------------
for my $wf (qw(website/.htaccess website/index.php website/lib/Store.php website/lib/PortalViews.php website/lib/AdminViews.php website/data/rules.conf)) {
    my $full = File::Spec->catfile($RealBin, '..', $wf);
    ok(-f $full, "website file exists: $wf");
    unlike(TrapGuard::Config::read_text_file($full), qr/(?:admin_token|agent_key|password)\s*=\s*['"][0-9a-f]{20,}['"]/i, "$wf contains zero hardcoded credentials");
}

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
