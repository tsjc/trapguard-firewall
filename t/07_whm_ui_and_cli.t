#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Test::More;

use TrapGuard::Config ();
use TrapGuard::CSF ();
use TrapGuard::UI ();

my $tmp       = tempdir(CLEANUP => 1);
my $cfg_dir   = File::Spec->catdir($tmp, 'etc');
my $data_dir  = File::Spec->catdir($tmp, 'data');
my $log_dir   = File::Spec->catdir($tmp, 'log');
my $pid_file  = File::Spec->catfile($tmp, 'trapguard.pid');
my $mock_csf  = File::Spec->catfile($tmp, 'mock_csf');
my $csf_calls = File::Spec->catfile($tmp, 'csf_calls.log');

make_path($cfg_dir, $data_dir, $log_dir);

open my $mfh, '>', $mock_csf or die $!;
print {$mfh} <<"SH";
#!/usr/bin/env bash
echo "\$*" >> "$csf_calls"
echo "OK \$*"
exit 0
SH
close $mfh;
chmod 0755, $mock_csf;

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = $pid_file;

my $paths = TrapGuard::Config::default_paths();

my $cfg = TrapGuard::Config::defaults();
$cfg->{csf_bin}        = $mock_csf;
$cfg->{csf_list_files} = [];
TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file},      "passwords.txt\nbackup.zip\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file},  "198.51.100.10 # admin\n",     0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "/.well-known/acme-challenge/*\n", 0640);

# Seed a block event with an XSS payload in path to test HTML escaping
my $csf = TrapGuard::CSF->new(csf_bin => $mock_csf, history_file => $paths->{history_file});
$csf->ban_ip(
    ip     => '203.0.113.44',
    domain => 'victim.example.com',
    path   => '/passwords.txt?<script>alert(1)</script>',
    rule   => 'passwords.txt',
);

# 1. CGI ACL refusal outside WHM (without TRAPGUARD_ALLOW_STANDALONE)
my $cgi = File::Spec->catfile($RealBin, '..', 'whm', 'cgi', 'trapguard', 'index.cgi');
{
    local $ENV{TRAPGUARD_ALLOW_STANDALONE};
    delete $ENV{TRAPGUARD_ALLOW_STANDALONE};
    my $out = `$^X "$cgi"`;
    like($out, qr/Status: 403 Forbidden/, 'CGI refuses access with 403 outside WHM');
}

# 2. CGI standalone render works when explicitly permitted in test env
{
    local $ENV{TRAPGUARD_ALLOW_STANDALONE}  = 1;
    local $ENV{TRAPGUARD_STANDALONE_RENDER} = 1;
    local $ENV{REQUEST_METHOD}    = 'GET';
    local $ENV{QUERY_STRING}      = 'tab=activity';
    local $ENV{cp_security_token} = '/cpsess9876543210';
    my $out = `$^X "$cgi"`;
    like($out, qr/Content-type: text\/html/i, 'CGI outputs HTML content-type');
    like($out, qr/TrapGuard CSF Blocker/,      'CGI renders dashboard title');
    like($out, qr/\/cpsess9876543210\/cgi\/trapguard\/index\.cgi/, 'CGI preserves WHM cp_security_token in form/tab URLs');
    like($out, qr/203\.0\.113\.44/,            'CGI renders blocked IP');
    unlike($out, qr/<script>alert\(1\)<\/script>/, 'Stored XSS payload is HTML-escaped');
    like($out, qr/&lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'Escaped HTML entities present');
}

# 3. CSRF protection on POST
my $bad_post = TrapGuard::UI::handle_request(
    paths        => $paths,
    method       => 'POST',
    body         => 'action=toggle_dry_run&csrf_token=wrongtoken',
    session_key  => 'cpsess123',
);
is($bad_post->{alerts}[0]{type}, 'danger', 'POST with invalid CSRF token is rejected');
ok(!TrapGuard::Config::to_bool(TrapGuard::Config::load_config($paths->{config_file})->{dry_run}), 'dry_run unchanged after rejected CSRF');

# 4. Valid POST actions: toggle_dry_run, add_rule, test_probe, allow_and_unban, save_settings
my $tok = TrapGuard::UI::csrf_token($paths, 'cpsess123');

my $st1 = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=toggle_dry_run&csrf_token=$tok",
    session_key => 'cpsess123',
);
is($st1->{alerts}[0]{type}, 'success', 'toggle_dry_run accepted with valid CSRF');
ok(TrapGuard::Config::to_bool(TrapGuard::Config::load_config($paths->{config_file})->{dry_run}), 'dry_run toggled ON');

# Live probe tester
my $st_probe = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=test_probe&tab=rules&csrf_token=$tok&probe_input=%2Fsub%2Fpasswords.txt",
    session_key => 'cpsess123',
);
is($st_probe->{test_result}{verdict}, 'DRY_RUN_MATCH', 'probe tester detects match in dry-run mode');
is($st_probe->{test_result}{matched_rule}, 'passwords.txt', 'probe tester reports matched rule');

# Reject invalid regex when saving rules
my $st_bad_rule = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=save_rules&tab=rules&csrf_token=$tok&rules_text=regex%3A(%3F%7Bsystem(1)%7D)",
    session_key => 'cpsess123',
);
is($st_bad_rule->{alerts}[0]{type}, 'danger', 'UI rejects dangerous regex rule');

# Allow & Unban IP via UI
my $st_unban = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=allow_and_unban&tab=activity&csrf_token=$tok&ip=203.0.113.44",
    session_key => 'cpsess123',
);
is($st_unban->{alerts}[0]{type}, 'success', 'allow_and_unban succeeded');
like(TrapGuard::Config::read_text_file($paths->{allowlist_file}), qr/203\.0\.113\.44/, 'IP appended to allowlist.conf');

# Render all 6 tabs cleanly
for my $tab (qw(activity rules allowlist honeypot settings system)) {
    my $st = TrapGuard::UI::handle_request(
        paths        => $paths,
        method       => 'GET',
        query_string => "tab=$tab",
        session_key  => 'cpsess123',
    );
    my $html = TrapGuard::UI::render_body($st);
    like($html, qr/tg-wrap/, "rendered tab '$tab' cleanly");
}

# Full settings round-trip (verifying ALL config keys save & validate cleanly)
my $save_body = join('&',
    "action=save_settings",
    "tab=settings",
    "csrf_token=$tok",
    "enabled=1",
    "case_insensitive=1",
    "ignore_private_ips=1",
    "respect_csf_lists=1",
    "protect_cloudflare_ips=1",
    "burst_scan_enabled=1",
    "honeypot_enabled=1",
    "driver=csf",
    "ban_mode=temporary",
    "temp_ban_ttl=7200",
    "hit_threshold=2",
    "hit_window_sec=90",
    "cooldown_sec=1800",
    "csf_bin=$mock_csf",
    "csf_timeout_sec=20",
    "f2b_jail=custom_jail",
    "burst_scan_threshold=25",
    "burst_scan_window_sec=45",
    "burst_scan_status_codes=403%2C404",
    "ignore_status_codes=304",
    "honeypot_marker=tgdecoytest99",
    "poll_interval_ms=150",
    "rescan_interval_sec=10",
    "max_open_files=2048",
    "max_history_entries=2500",
    "log_level=debug",
    "ui_host=0.0.0.0",
    "ui_port=9090",
    "watch_dirs=%2Fvar%2Flog%2Fnginx",
    "watch_files=%2Fvar%2Flog%2Fnginx%2Faccess.log",
    "csf_list_files=%2Fetc%2Fcsf%2Fcsf.allow",
    "web_roots=%2Fvar%2Fwww%2Fsite1%0Ashop.example.com%3D%2Fvar%2Fwww%2Fshop",
);
my $st_save = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => $save_body,
    session_key => 'cpsess123',
);
is($st_save->{alerts}[0]{type}, 'success', 'full save_settings succeeded');
my $saved = TrapGuard::Config::load_config($paths->{config_file});
is($saved->{driver},               'csf',         'saved driver');
is($saved->{ban_mode},             'temporary',   'saved ban_mode');
is($saved->{temp_ban_ttl},         7200,          'saved temp_ban_ttl');
is($saved->{f2b_jail},             'custom_jail', 'saved f2b_jail');
is($saved->{csf_timeout_sec},      20,            'saved csf_timeout_sec');
is($saved->{max_open_files},       2048,          'saved max_open_files');
is($saved->{max_history_entries},  2500,          'saved max_history_entries');
is($saved->{ui_host},              '0.0.0.0',     'saved ui_host');
is($saved->{ui_port},              9090,          'saved ui_port as int');
is($saved->{honeypot_marker},      'tgdecoytest99','saved honeypot_marker');
is_deeply($saved->{burst_scan_status_codes}, [403, 404], 'saved burst_scan_status_codes');
is_deeply($saved->{ignore_status_codes},     [304],      'saved ignore_status_codes');
is_deeply($saved->{web_roots}, ['/var/www/site1', { domain => 'shop.example.com', docroot => '/var/www/shop' }], 'saved web_roots (string + domain=path)');

# Probe tester detects honeypot marker & User-Agent rules too
my $st_hp_probe = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=test_probe&tab=rules&csrf_token=$tok&probe_input=%2Fadmin%2Ftgdecoytest99",
    session_key => 'cpsess123',
);
is($st_hp_probe->{test_result}{verdict},      'WOULD_BLOCK',          'probe tester catches honeypot marker');
is($st_hp_probe->{test_result}{matched_rule}, 'honeypot-decoy-login', 'probe tester identifies honeypot rule');

TrapGuard::Config::write_file_atomic($paths->{rules_file}, "passwords.txt\nbackup.zip\nua:artex\n", 0640);
my $st_ua_probe = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=test_probe&tab=rules&csrf_token=$tok&probe_input=%2F&probe_ua=artex-enrich%2F1.0",
    session_key => 'cpsess123',
);
is($st_ua_probe->{test_result}{verdict},      'WOULD_BLOCK', 'probe tester catches scanner User-Agent');
is($st_ua_probe->{test_result}{matched_rule}, 'ua:artex',    'probe tester identifies UA rule');

# 5. CLI tool (bin/trapguard-ctl)
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $val_out = `$^X "$ctl" validate`;
is($? >> 8, 0, 'trapguard-ctl validate exits 0');
like($val_out, qr/^OK:/, 'trapguard-ctl validate prints OK');

my $st_out = `$^X "$ctl" status`;
is($? >> 8, 0, 'trapguard-ctl status exits 0');
like($st_out, qr/TrapGuard Status/, 'trapguard-ctl status prints summary');

my $tu_out = `$^X "$ctl" test-url /old/backup.zip`;
like($tu_out, qr/Verdict:\s+MATCH/, 'trapguard-ctl test-url detects backup.zip');

my $mode_out = `$^X "$ctl" mode active`;
is($? >> 8, 0, 'trapguard-ctl mode active exits 0');
ok(!TrapGuard::Config::to_bool(TrapGuard::Config::load_config($paths->{config_file})->{dry_run}), 'CLI switched dry_run back OFF');

done_testing();
